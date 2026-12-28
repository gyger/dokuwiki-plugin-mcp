<?php

namespace dokuwiki\plugin\mcp;

use dokuwiki\Logger;
use dokuwiki\Remote\AccessDeniedException;
use dokuwiki\Remote\JsonRpcServer;
use dokuwiki\Remote\RemoteException;

/**
 * Implementation of the Model Context Protocol (MCP) server
 *
 * This assumes the streaming HTTP transport. It's a thin wrapper around the JsonRpcServer
 */
class McpServer extends JsonRpcServer
{
    protected const LEGACY_CATEGORY = 'legacy';

    private const METHOD_SKILLS_LIST = 'skills/list';
    private const METHOD_SKILLS_GET = 'skills/get';
    private const METHOD_RES_LIST = 'resources/list';
    private const METHOD_RES_READ = 'resources/read';
    private const METHOD_DIR_READ = 'resources/directory/read';
    private const ERR_INVALID_PARAMS = -32602;

    /** @var string|int|null The id of the current request, kept to correlate error responses with it */
    protected $requestId = null;

    /** @var int Nesting depth of active MCP requests (for edit summary attribution) */
    protected static $activeDepth = 0;

    /**
     * Check whether an MCP request is currently being processed
     *
     * @return bool
     */
    public static function isActive()
    {
        return self::$activeDepth > 0;
    }

    /** @inheritdoc */
    public function serve($body = '')
    {
        global $conf;
        global $INPUT;
        global $USERINFO;

        if (!$conf['remote']) {
            http_status(404);
            throw new RemoteException('JSON-RPC server not enabled.', -32605);
        }

        if (!empty($conf['remotecors'])) {
            header('Access-Control-Allow-Origin: ' . $conf['remotecors']);
            if (trim((string)$conf['remotecors']) !== '*') header('Vary: Origin');
            header('Access-Control-Allow-Methods: POST, OPTIONS');
            header('Access-Control-Allow-Headers: Content-Type, Authorization, X-DOKUWIKI-TOKEN, Mcp-Session-Id, MCP-Protocol-Version');
            header('Access-Control-Expose-Headers: WWW-Authenticate, Mcp-Session-Id');
            if (strtoupper($INPUT->server->str('REQUEST_METHOD')) === 'OPTIONS') {
                http_status(204);
                return null;
            }
        }

        $helper = $this->getHelper();
        $user = $INPUT->server->str('REMOTE_USER');

        if (!empty($conf['useacl'])) {
            if ($user === '' && ($helper === null || $helper->isOAuthRequired())) {
                throw new AccessDeniedException('Authentication required to access the MCP server', -32604);
            }
            if (
                $user !== ''
                && $helper !== null
                && !$helper->getOAuthServer()->userHasApiAccess($user, (array)($USERINFO['grps'] ?? []))
            ) {
                http_status(403);
                throw new RemoteException('User is not permitted to access the Remote API', -32604);
            }
        }

        self::$activeDepth++;
        try {
            return parent::serve($body);
        } finally {
            self::$activeDepth--;
        }
    }

    /** @inheritdoc */
    public function call($methodname, $args)
    {
        switch ($methodname) {
            case 'initialize':
                return $this->mcpInitialize();
            case 'tools/list':
                return $this->mcpToolsList();
            case 'tools/call':
                if (!is_array($args)) {
                    throw new RemoteException('Tool call parameters must be an object', -32602);
                }
                return $this->mcpToolsCall($args);
            case self::METHOD_SKILLS_LIST:
            case self::METHOD_SKILLS_GET:
            case self::METHOD_RES_LIST:
            case self::METHOD_RES_READ:
            case self::METHOD_DIR_READ:
                return $this->dispatchSkill($methodname, $args);
            case 'ping':
                return $this->mcpNOP();
            default:
                if (!is_array($args)) {
                    throw new RemoteException('Method arguments must be an array or object', -32602);
                }
                if (!isset($this->remote->getMethods()[$methodname])) {
                    $this->logAudit($methodname, $args, 'error', 'Unknown method');
                    throw new RemoteException('Method does not exist', -32603);
                }
                $this->assertAllowed($methodname, $args);
                try {
                    $result = parent::call($methodname, $args);
                } catch (\Throwable $e) {
                    $this->logAudit($methodname, $args, 'error', $e->getMessage());
                    throw $e;
                }
                $this->logAudit($methodname, $args, 'ok');
                return $result;
        }
    }

    /**
     * @inheritdoc
     * @return array|null The response, null when the request was a notification
     * @throws RemoteException when a request comes without an id
     */
    protected function createResponse($data)
    {
        if (!is_array($data)) {
            throw new RemoteException('Invalid JSON-RPC request', -32600);
        }

        $method = $data['method'] ?? '';
        if (!is_string($method)) {
            throw new RemoteException('Request method must be a string', -32600);
        }

        if (str_starts_with($method, 'notifications/')) return null;

        if (!isset($data['id'])) {
            throw new RemoteException('Only a notification may omit the id', -32600);
        }

        $this->requestId = $data['id'];
        return parent::createResponse($data);
    }

    /**
     * Create an error response
     *
     * Every error is correlated with the request it belongs to (if possible)
     * An access error only ever gets here when nobody is authenticated, because a tool call
     * handles a denied user itself, so it explains the state and challenges the client.
     *
     * @param \Throwable $exception
     * @return array
     */
    public function returnError($exception)
    {
        global $conf;

        if ($exception instanceof AccessDeniedException) {
            http_status(401);
            $helper = $this->getHelper();
            if ($helper !== null) {
                $challenge = $helper->getOAuthServer()->buildChallenge(
                    (string)$conf['title'],
                    $helper->isOAuthEnabled(),
                    $this->hasAuthHeader()
                );
            } else {
                $safeRealm = str_replace(['\\', '"', "\r", "\n"], '', (string)$conf['title']);
                $challenge = 'Bearer realm="' . $safeRealm . '"';
            }
            header('WWW-Authenticate: ' . $challenge);

            $exception = new RemoteException(
                $this->explain($exception->getMessage()),
                $exception->getCode() ?: -32604,
                $exception
            );
        } elseif (http_response_code() === 200) {
            http_status($exception instanceof RemoteException ? 400 : 500);
        }

        $return = parent::returnError($exception);
        $return['jsonrpc'] = '2.0';
        // MCP spec says omit ID when not available (JSON-RPC would set it to null)
        if ($this->requestId !== null) $return['id'] = $this->requestId;
        return $return;
    }

    /**
     * Handle the MCP call `initialize`
     *
     * @link https://modelcontextprotocol.io/specification/2025-03-26/basic/lifecycle#initialization
     * @return array
     */
    protected function mcpInitialize()
    {
        global $conf;
        /** @var \helper_plugin_mcp $helper */
        $helper = plugin_load('helper', 'mcp');
        $info = $helper->getInfo();

        $capabilities = [
            "tools" => ["listChanged" => false],
        ];

        if ($this->getSkillProvider()->isConfigured()) {
            $capabilities["resources"] = ["listChanged" => false];
            $capabilities["extensions"] = [
                SkillProvider::EXTENSION_ID => ["directoryRead" => true],
            ];
        }

        return [
            "protocolVersion" => "2025-03-26",
            "capabilities" => $capabilities,
            "serverInfo" => [
                "name" => "DokuWiki MCP",
                "version" => $info['date'],
            ],
            "instructions" => sprintf(
                "Access and interact with the DokuWiki instance called '%s'. %s",
                $conf['title'],
                $this->authStatus()
            ),
        ];
    }

    /**
     * Handle the MCP call `tools/list`
     *
     * @link https://modelcontextprotocol.io/specification/2025-03-26/server/tools#listing-tools
     * @return array
     */
    protected function mcpToolsList()
    {
        return [
            "tools" => (new SchemaGenerator($this->getToolFilter()))->getTools()
        ];
    }

    /**
     * Handle the MCP call `tools/call`
     *
     * A tool that fails is reported as a tool result, so the model sees what went wrong and
     * can act on it. Only a request the server cannot make sense of raises a protocol error.
     *
     * @link https://modelcontextprotocol.io/specification/2025-03-26/server/tools#calling-tools
     * @param array $args
     * @return array
     * @throws AccessDeniedException when no user is authenticated
     * @throws RemoteException when no such tool exists
     */
    protected function mcpToolsCall($args)
    {
        global $INPUT;
        $name = $args['name'] ?? '';
        if (!is_string($name) || $name === '') {
            throw new RemoteException('Tool name must be a non-empty string', -32602);
        }

        // Some LLMs (e.g. Claude) don't allow underscores in method names, so we replace them with dots.
        // We have to convert them back to underscores for the actual call.
        $method = str_replace('_', '.', $name);

        if (array_key_exists('arguments', $args) && $args['arguments'] !== null && !is_array($args['arguments'])) {
            throw new RemoteException('Tool arguments must be an object', -32602);
        }
        $toolArgs = is_array($args['arguments'] ?? null) ? $args['arguments'] : [];

        if (!isset($this->remote->getMethods()[$method])) {
            $this->logAudit($method, $toolArgs, 'error', 'Unknown tool');
            throw new RemoteException(sprintf('There is no tool called %s', $name), -32602);
        }

        $this->assertAllowed($method, $toolArgs, $name);

        try {
            $result = $this->remote->call($method, $toolArgs);
        } catch (\Throwable $e) {
            // missing credentials are for the client to fix, anything else the model can work around
            if ($e instanceof AccessDeniedException && $INPUT->server->str('REMOTE_USER') === '') throw $e;
            $this->logAudit($method, $toolArgs, 'error', $e->getMessage());
            return $this->mcpToolResult($this->explain($e->getMessage()), true);
        }

        $this->logAudit($method, $toolArgs, 'ok');
        return $this->mcpToolResult($result);
    }

    /**
     * Wrap the outcome of a tool call as an MCP tool result
     *
     * @param mixed $value The value the tool returned or, for a failure, the reason it failed
     * @param bool $isError Whether the call failed
     * @return array
     */
    protected function mcpToolResult($value, $isError = false)
    {
        # MCP only supports Text, Image and Audio. Complex types will be returned as JSON.
        // FIXME: we could support image and audio in the core.getMedia call
        return [
            "content" => [
                [
                    "type" => "text",
                    "text" => is_scalar($value)
                        ? (string)$value
                        : json_encode($value, JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE)
                ]
            ],
            "isError" => $isError,
        ];
    }

    /**
     * Handle an MCP call that has no data to return
     *
     * The empty object is what such a call is defined to result in. It has to be an object,
     * because an empty array would be encoded as a JSON list.
     *
     * @return object
     */
    protected function mcpNOP()
    {
        return (object)[];
    }

    /**
     * Describe the authentication state of the current request
     *
     * DokuWiki authenticates a request once while initializing, long before any MCP method is
     * dispatched. This only reports the outcome, so a caller can say whether credentials were
     * rejected or never sent in the first place.
     *
     * @return string
     */
    public function authStatus()
    {
        global $INPUT;

        $user = $INPUT->server->str('REMOTE_USER');
        if ($user !== '') return sprintf("You are authenticated as '%s'.", $user);

        // the token login prefers the custom header over the Authorization one
        $header = '';
        if ($this->getAuthorizationHeader() !== '') $header = 'Authorization';
        if ($INPUT->server->str('HTTP_X_DOKUWIKI_TOKEN') !== '') $header = 'X-DOKUWIKI-TOKEN';

        if ($header !== '') {
            return sprintf(
                'The credentials sent in the %s header were not accepted. Any tool call that needs ' .
                'a user will fail.',
                $header
            );
        }

        return 'No API token was sent and no other credentials were accepted. Any tool call that ' .
            'needs a user will fail. Send a token in either an "Authorization: Bearer <token>" or ' .
            'an "X-DOKUWIKI-TOKEN: <token>" header.';
    }

    /**
     * Amend the reason a call failed with the authentication state when that may be the cause
     *
     * @param string $message The reason reported by the failing call
     * @return string
     */
    protected function explain($message)
    {
        global $INPUT;

        if ($INPUT->server->str('REMOTE_USER') !== '') return $message;
        return rtrim($message, '.') . '. ' . $this->authStatus();
    }

    /**
     * Ensure a Remote API method is not legacy and is permitted by the configured tool policy
     *
     * @param string $method
     * @param array $args
     * @param string|null $displayName
     * @return void
     * @throws RemoteException
     */
    protected function assertAllowed($method, array $args = [], $displayName = null)
    {
        $methods = $this->remote->getMethods();
        if (isset($methods[$method]) && $methods[$method]->getCategory() === self::LEGACY_CATEGORY) {
            $this->logAudit($method, $args, 'denied', 'Legacy XML-RPC API method is disabled');
            throw new RemoteException(
                sprintf('Tool %s is disabled by server policy', $displayName ?? $method),
                -32602
            );
        }

        if (!$this->getToolFilter()->isAllowed($method)) {
            $this->logAudit($method, $args, 'denied', 'Disabled by tool policy');
            throw new RemoteException(
                sprintf('Tool %s is disabled by server policy', $displayName ?? $method),
                -32602
            );
        }
    }

    /**
     * Record an MCP tool invocation in DokuWiki's `mcp` log facility
     *
     * Logs metadata only (user, method, status, IP, user agent, target IDs, sanitized error);
     * never page content or credentials.
     *
     * @param string $method
     * @param array $args
     * @param string $status
     * @param string|null $error
     * @return void
     */
    protected function logAudit($method, array $args, $status, $error = null)
    {
        $helper = $this->getHelper();
        if ($helper !== null && !$helper->isAuditLogEnabled()) return;

        global $INPUT;
        $user = $INPUT->server->str('REMOTE_USER') ?: 'anonymous';
        $safeMethod = $this->sanitizeLog($method, 128);
        $safeUser = $this->sanitizeLog($user, 128);

        $details = [
            'user' => $safeUser,
            'method' => $safeMethod,
            'status' => $status,
            'ip' => $this->sanitizeLog($INPUT->server->str('REMOTE_ADDR'), 64),
            'user_agent' => $this->sanitizeLog($INPUT->server->str('HTTP_USER_AGENT'), 256),
        ];

        foreach (['page', 'media', 'namespace', 'uri'] as $key) {
            if (isset($args[$key]) && is_scalar($args[$key])) {
                $details[$key] = $this->sanitizeLog((string)$args[$key], 256);
            }
        }

        if ($error !== null && $error !== '') {
            $details['error'] = $this->sanitizeLog($error, 512);
        }

        Logger::getInstance('mcp')->log(
            sprintf('MCP %s by %s [%s]', $safeMethod, $safeUser, $status),
            $details
        );
    }

    /**
     * Strip ASCII control characters and bound length for safe single-line log entries
     *
     * @param string $value
     * @param int $maxLen
     * @return string
     */
    protected function sanitizeLog($value, $maxLen)
    {
        $clean = preg_replace('/[\x00-\x1F\x7F]+/', ' ', $value) ?? '';
        $clean = trim($clean);
        if (strlen($clean) > $maxLen) $clean = substr($clean, 0, $maxLen) . '...';
        return $clean;
    }

    /** @return string */
    protected function getAuthorizationHeader()
    {
        global $INPUT;

        $auth = $INPUT->server->str('HTTP_AUTHORIZATION')
            ?: $INPUT->server->str('REDIRECT_HTTP_AUTHORIZATION');
        if ($auth === '' && function_exists('getallheaders')) {
            $headers = getallheaders();
            if (is_array($headers)) {
                $headers = array_change_key_case($headers);
                $auth = (string)($headers['authorization'] ?? '');
            }
        }
        return $auth;
    }

    /** @return bool */
    protected function hasAuthHeader()
    {
        global $INPUT;
        return $this->getAuthorizationHeader() !== ''
            || $INPUT->server->str('HTTP_X_DOKUWIKI_TOKEN') !== '';
    }

    /** @return \helper_plugin_mcp|null */
    protected function getHelper()
    {
        /** @var \helper_plugin_mcp|null $helper */
        $helper = plugin_load('helper', 'mcp');
        return $helper;
    }

    /** @return ToolFilter */
    protected function getToolFilter()
    {
        $helper = $this->getHelper();
        return $helper !== null ? $helper->getToolFilter() : new ToolFilter();
    }

    /**
     * Dispatch a skills or resources request to SkillProvider with audit logging
     *
     * @param string $method
     * @param mixed $args
     * @return array<string, mixed>
     * @throws RemoteException
     */
    private function dispatchSkill(string $method, mixed $args): array
    {
        if ($args !== null && !is_array($args)) {
            throw new RemoteException('Request parameters must be an object', self::ERR_INVALID_PARAMS);
        }

        $params = is_array($args) ? $args : [];
        $provider = $this->getSkillProvider();

        try {
            $result = match ($method) {
                self::METHOD_SKILLS_LIST => $provider->listSkills($params),
                self::METHOD_SKILLS_GET => $provider->getSkill($params),
                self::METHOD_RES_LIST => $provider->listResources($params),
                self::METHOD_RES_READ => $provider->readResource($params),
                self::METHOD_DIR_READ => $provider->readDir($params),
            };
        } catch (\Throwable $e) {
            $this->logAudit($method, $params, 'error', $e->getMessage());
            throw $e;
        }

        $this->logAudit($method, $params, 'ok');

        return $result;
    }

    private function getSkillProvider(): SkillProvider
    {
        $helper = $this->getHelper();

        return $helper !== null ? $helper->getSkillProvider() : new SkillProvider();
    }
}
