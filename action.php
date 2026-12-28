<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\Form\Form;
use dokuwiki\plugin\mcp\McpServer;
use dokuwiki\plugin\mcp\OAuthException;
use dokuwiki\plugin\mcp\OAuthServer;

/**
 * DokuWiki Plugin mcp (Action Component)
 *
 * Renders the interactive OAuth 2.1 consent UI inside DokuWiki (`do=mcp_oauth`)
 * and prefixes revision summaries for page saves originating from MCP requests.
 *
 * @license GPL 2 http://www.gnu.org/licenses/gpl-2.0.html
 */
class action_plugin_mcp extends ActionPlugin
{
    protected const ACTION_NAME = 'mcp_oauth';
    protected const PENDING_SESSION_KEY = 'mcp_oauth_pending';
    protected const PENDING_TTL = 300;
    protected const OAUTH_PARAM_KEYS = [
        'response_type', 'client_id', 'redirect_uri', 'scope',
        'state', 'code_challenge', 'code_challenge_method', 'resource',
    ];

    /** @var array|null */
    protected $validatedRequest = null;

    /** @var string|null */
    protected $errorMessage = null;

    /** @var bool */
    protected $isOAuthAction = false;

    /** @inheritdoc */
    public function register(EventHandler $controller)
    {
        global $conf;

        if ((int)($conf['userewrite'] ?? 0) === 1) {
            $controller->register_hook('DOKUWIKI_STARTED', 'BEFORE', $this, 'handleWellKnown', null, -100);
        }

        $controller->register_hook('ACTION_ACT_PREPROCESS', 'BEFORE', $this, 'handlePreprocess');
        $controller->register_hook('ACTION_ACT_PREPROCESS', 'AFTER', $this, 'handleResumePending');
        $controller->register_hook('ACTION_HEADERS_SEND', 'BEFORE', $this, 'handleHeaders');
        $controller->register_hook('TPL_ACT_UNKNOWN', 'BEFORE', $this, 'handleConsentView');
        $controller->register_hook('COMMON_WIKIPAGE_SAVE', 'BEFORE', $this, 'handleWikiPageSave');
    }

    /**
     * Serve OAuth 2.1 `.well-known` discovery JSON when nice URLs route those paths to `doku.php`
     *
     * @param Event $event
     * @return void
     */
    public function handleWellKnown(Event $event)
    {
        $requestUri = (string)($_SERVER['REQUEST_URI'] ?? '');
        if (!str_contains($requestUri, '/.well-known/')) return;

        global $conf;
        global $INPUT;

        /** @var helper_plugin_mcp|null $helper */
        $helper = plugin_load('helper', 'mcp');
        if (empty($conf['remote']) || !$helper || !$helper->isOAuthEnabled()) return;

        $oauth = $helper->getOAuthServer();
        $action = $oauth->resolveWellKnownPath($requestUri, defined('DOKU_REL') ? DOKU_REL : '/');
        if ($action === null) return;

        session_write_close();

        $method = strtoupper($INPUT->server->str('REQUEST_METHOD'));
        if (!empty($conf['remotecors'])) {
            header('Access-Control-Allow-Origin: ' . $conf['remotecors']);
            if (trim((string)$conf['remotecors']) !== '*') header('Vary: Origin');
            header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
            header('Access-Control-Allow-Headers: Content-Type, Authorization, MCP-Protocol-Version');
            if ($method === 'OPTIONS') {
                header('X-Content-Type-Options: nosniff');
                http_status(204);
                exit;
            }
        }

        header('Content-Type: application/json; charset=utf-8');
        header('X-Content-Type-Options: nosniff');

        if ($method !== 'GET' && $method !== 'HEAD') {
            http_status(405);
            header('Allow: GET, HEAD');
            echo json_encode(
                ['error' => 'invalid_request', 'error_description' => 'Method not allowed'],
                JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
            );
            exit;
        }

        $payload = $action === 'resource-metadata'
            ? $oauth->getResourceMeta()
            : $oauth->getAuthServerMeta($helper->isDcrAllowed());

        http_status(200);
        if ($method !== 'HEAD') {
            echo json_encode(
                $payload,
                JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
            );
        }
        exit;
    }

    /**
     * Prefix page edit summaries when a save originates from an MCP request
     *
     * @param Event $event
     * @return void
     */
    public function handleWikiPageSave(Event $event)
    {
        if (!McpServer::isActive()) return;

        /** @var helper_plugin_mcp|null $helper */
        $helper = plugin_load('helper', 'mcp');
        if (!$helper) return;

        $prefix = $helper->getSummaryPrefix();
        if ($prefix === '') return;

        $event->data['summary'] = $helper->formatSummary((string)($event->data['summary'] ?? ''), $prefix);
    }

    /**
     * Replace DokuWiki's default Referrer-Policy and add anti-clickjacking headers on consent pages
     *
     * @param Event $event
     * @return void
     */
    public function handleHeaders(Event $event)
    {
        if (!$this->isOAuthAction || !is_array($event->data)) return;

        $event->data = array_values(array_filter(
            $event->data,
            static fn($hdr) => !is_string($hdr) || stripos($hdr, 'Referrer-Policy:') !== 0
        ));
        $event->data[] = 'Referrer-Policy: no-referrer';
        $event->data[] = 'X-Frame-Options: DENY';
        $event->data[] = "Content-Security-Policy: frame-ancestors 'none'";
        $event->data[] = 'Cache-Control: no-store';
        $event->data[] = 'Pragma: no-cache';
    }

    /**
     * Resume pending OAuth consent only after login and any 2FA/interstitial steps complete
     *
     * @param Event $event
     * @return void
     */
    public function handleResumePending(Event $event)
    {
        global $INPUT;

        if (act_clean($event->data) !== 'show') return;
        if ($INPUT->server->str('REMOTE_USER') === '') return;

        $pending = $this->popPending();
        if ($pending !== null) {
            send_redirect(wl('', array_merge(['do' => self::ACTION_NAME], $pending), true, '&'));
        }
    }

    /**
     * Process `do=mcp_oauth` authorization and consent requests
     *
     * @param Event $event
     * @return void
     */
    public function handlePreprocess(Event $event)
    {
        global $INPUT;
        global $conf;

        $act = act_clean($event->data);
        if ($act !== self::ACTION_NAME) return;

        $user = $INPUT->server->str('REMOTE_USER');

        $event->preventDefault();
        $this->isOAuthAction = true;

        if (!headers_sent()) {
            header('X-Frame-Options: DENY');
            header("Content-Security-Policy: frame-ancestors 'none'");
            header('Referrer-Policy: no-referrer');
            header('Cache-Control: no-store');
            header('Pragma: no-cache');
        }

        /** @var helper_plugin_mcp|null $helper */
        $helper = plugin_load('helper', 'mcp');
        if (!$conf['remote'] || !$helper || !$helper->isOAuthEnabled()) {
            $this->errorMessage = $this->getLang('oauth_disabled');
            return;
        }

        if (empty($conf['useacl'])) {
            $this->errorMessage = $this->getLang('oauth_no_acl');
            return;
        }

        $oauth = $helper->getOAuthServer();
        $isPost = strtoupper($INPUT->server->str('REQUEST_METHOD')) === 'POST';
        $params = $this->extractParams($isPost);

        try {
            $this->validatedRequest = $oauth->validateAuthRequest($params);
        } catch (OAuthException $e) {
            $safeRedirect = $e->getRedirectUri();
            if (
                $e->canRedirect()
                && $safeRedirect !== null
                && $safeRedirect !== ''
                && $oauth->mayRedirectErrors($params['client_id'] ?? '')
            ) {
                $errorParams = [
                    'error' => $e->getOAuthError(),
                    'error_description' => $e->getMessage(),
                ];
                $state = $params['state'] ?? '';
                if (
                    $state !== ''
                    && strlen($state) <= OAuthServer::MAX_STATE_LENGTH
                    && !preg_match('/[\x00-\x1F\x7F]/', $state)
                ) {
                    $errorParams['state'] = $state;
                }
                send_redirect($oauth->buildRedirectUrl($safeRedirect, $errorParams));
                return;
            }

            $this->errorMessage = $e->getMessage();
            return;
        }

        if ($user === '') {
            $this->storePending($this->buildForwardParams($this->validatedRequest));
            msg($this->getLang('oauth_login_required'), 0);
            send_redirect(wl('', ['do' => 'login'], true, '&'));
            return;
        }

        $this->popPending();

        global $USERINFO;
        if (!$oauth->userHasApiAccess($user, (array)($USERINFO['grps'] ?? []))) {
            $this->errorMessage = $this->getLang('oauth_no_api_access');
            return;
        }

        if (!$isPost || !$INPUT->post->has('mcp_oauth_decision')) return;
        if (!checkSecurityToken()) return;

        $decision = $INPUT->post->str('mcp_oauth_decision');
        $redirectUri = $this->validatedRequest['redirect_uri'];
        $state = $this->validatedRequest['state'];

        if ($decision === 'approve') {
            try {
                $code = $oauth->createAuthCode($user, $this->validatedRequest);
            } catch (OAuthException $e) {
                $this->errorMessage = $e->getMessage();
                return;
            }

            send_redirect($oauth->buildRedirectUrl($redirectUri, ['code' => $code, 'state' => $state]));
            return;
        }

        send_redirect($oauth->buildRedirectUrl($redirectUri, [
            'error' => 'access_denied',
            'error_description' => 'The user denied the authorization request',
            'state' => $state,
        ]));
    }

    /**
     * Render the native DokuWiki OAuth consent screen or error banner
     *
     * @param Event $event
     * @return void
     */
    public function handleConsentView(Event $event)
    {
        if ($event->data !== self::ACTION_NAME) return;

        $event->preventDefault();

        echo '<div class="plugin_mcp_oauth">';
        echo '<h1>' . hsc($this->getLang('oauth_title')) . '</h1>';

        if ($this->errorMessage !== null) {
            echo '<div class="error">' . hsc($this->errorMessage) . '</div>';
            echo '</div>';
            return;
        }

        if ($this->validatedRequest === null) {
            echo '<div class="error">' . hsc($this->getLang('oauth_invalid_request')) . '</div>';
            echo '</div>';
            return;
        }

        global $INPUT;
        global $conf;

        /** @var helper_plugin_mcp $helper */
        $helper = plugin_load('helper', 'mcp');

        $user = $INPUT->server->str('REMOTE_USER');
        $client = $this->validatedRequest['client'];
        $clientName = (string)($client['client_name'] ?? 'MCP Client');
        $redirectUri = (string)$this->validatedRequest['redirect_uri'];
        $target = $helper->getOAuthServer()->getRedirectTarget($redirectUri);

        echo '<p>' . sprintf(
            hsc($this->getLang('oauth_intro')),
            '<strong>' . hsc($clientName) . '</strong>',
            '<strong>' . hsc($conf['title']) . '</strong>'
        ) . '</p>';

        if (empty($client['static'])) {
            echo '<div class="info">' . hsc($this->getLang('oauth_dcr_unverified_notice')) . '</div>';
        }

        echo '<dl class="plugin_mcp_oauth_details">';
        echo '<dt>' . hsc($this->getLang('oauth_label_user')) . '</dt>';
        echo '<dd><code>' . hsc($user) . '</code></dd>';
        echo '<dt>' . hsc($this->getLang('oauth_label_client')) . '</dt>';
        echo '<dd>' . hsc($clientName) . ' (<code>' . hsc($this->validatedRequest['client_id']) . '</code>)</dd>';
        echo '<dt>' . hsc($this->getLang('oauth_label_redirect')) . '</dt>';
        echo '<dd><strong class="plugin_mcp_oauth_target">' . hsc($target) . '</strong><br />'
            . '<code>' . hsc($redirectUri) . '</code></dd>';
        echo '<dt>' . hsc($this->getLang('oauth_label_scope')) . '</dt>';
        echo '<dd><code>' . hsc($this->validatedRequest['scope']) . '</code></dd>';
        echo '</dl>';

        if (auth_isadmin()) {
            echo '<div class="notify">' . hsc($this->getLang('oauth_admin_warning')) . '</div>';
        }

        echo '<p class="plugin_mcp_oauth_notice">' . hsc($this->getLang('oauth_permissions_notice')) . '</p>';

        $form = new Form([
            'id' => 'plugin_mcp_oauth_form',
            'action' => wl('', ['do' => self::ACTION_NAME], false, '&'),
            'method' => 'post',
        ]);

        foreach ($this->buildForwardParams($this->validatedRequest) as $key => $val) {
            $form->setHiddenField($key, $val);
        }

        $form->addTagOpen('div')->addClass('plugin_mcp_oauth_actions');
        $form->addButton('mcp_oauth_decision', $this->getLang('oauth_btn_approve'))
            ->val('approve')
            ->attr('type', 'submit')
            ->addClass('primary');
        $form->addButton('mcp_oauth_decision', $this->getLang('oauth_btn_deny'))
            ->val('deny')
            ->attr('type', 'submit');
        $form->addTagClose('div');

        echo $form->toHTML();
        echo '</div>';
    }

    /**
     * @param array $validatedRequest
     * @return array<string, string>
     */
    protected function buildForwardParams(array $validatedRequest)
    {
        $forward = ['response_type' => 'code'];
        foreach (self::OAUTH_PARAM_KEYS as $key) {
            if ($key === 'response_type') continue;
            if (isset($validatedRequest[$key]) && is_string($validatedRequest[$key]) && $validatedRequest[$key] !== '') {
                $forward[$key] = $validatedRequest[$key];
            }
        }
        return $forward;
    }

    /**
     * @param bool $fromPost
     * @return array<string, string>
     */
    protected function extractParams($fromPost)
    {
        global $INPUT;

        $source = $fromPost ? $INPUT->post : $INPUT->get;
        $params = [];
        foreach (self::OAUTH_PARAM_KEYS as $key) {
            $value = $source->str($key);
            if ($value !== '') $params[$key] = $value;
        }
        return $params;
    }

    /**
     * @param array<string, string> $params
     * @return void
     */
    protected function storePending(array $params)
    {
        $reopened = false;
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
            $reopened = true;
        }
        $_SESSION[DOKU_COOKIE][self::PENDING_SESSION_KEY] = [
            'params' => $params,
            'expires_at' => time() + self::PENDING_TTL,
        ];
        if ($reopened) @session_write_close();
    }

    /** @return array<string, string>|null */
    protected function popPending()
    {
        if (empty($_SESSION[DOKU_COOKIE][self::PENDING_SESSION_KEY])) return null;

        $reopened = false;
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
            $reopened = true;
        }
        $entry = $_SESSION[DOKU_COOKIE][self::PENDING_SESSION_KEY] ?? null;
        unset($_SESSION[DOKU_COOKIE][self::PENDING_SESSION_KEY]);
        if ($reopened) @session_write_close();

        if (!is_array($entry) || (int)($entry['expires_at'] ?? 0) < time()) return null;
        $params = $entry['params'] ?? null;
        return is_array($params) ? $params : null;
    }
}
