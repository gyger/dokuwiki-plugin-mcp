<?php

/**
 * OAuth 2.1 HTTP entrypoint for DokuWiki MCP
 *
 * Routes:
 * - GET  ?action=resource-metadata | /resource-metadata  (RFC 9728)
 * - GET  (default) | /.well-known/oauth-authorization-server | /.well-known/openid-configuration
 * - GET  ?action=jwks              | /jwks               (OIDC Discovery)
 * - POST ?action=register          | /register           (RFC 7591)
 * - GET  ?action=authorize         | /authorize          (redirects to doku.php?do=mcp_oauth)
 * - POST ?action=token             | /token              (Auth Code + PKCE S256)
 */

use dokuwiki\ErrorHandler;
use dokuwiki\Logger;
use dokuwiki\plugin\mcp\OAuthException;

if (!defined('DOKU_INC')) define('DOKU_INC', __DIR__ . '/../../../');

require_once(DOKU_INC . 'inc/init.php');
session_write_close();  //close session

global $conf;
global $INPUT;

const MCP_OAUTH_MAX_BODY_BYTES = 65536;

/**
 * Emit a JSON HTTP response and exit
 *
 * @param array $payload
 * @param int $status
 * @param array $extraHeaders
 * @return never
 */
$sendJson = static function (array $payload, $status = 200, array $extraHeaders = []): never {
    http_status($status);
    header('Content-Type: application/json; charset=utf-8');
    header('X-Content-Type-Options: nosniff');
    foreach ($extraHeaders as $name => $value) {
        header($name . ': ' . $value);
    }
    echo json_encode(
        $payload,
        JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE
    );
    exit;
};

/** @return string */
$readBody = static function () {
    $raw = file_get_contents('php://input', false, null, 0, MCP_OAUTH_MAX_BODY_BYTES + 1);
    if ($raw === false) return '';
    if (strlen($raw) > MCP_OAUTH_MAX_BODY_BYTES) {
        throw new OAuthException('invalid_request', 'Request body exceeds maximum allowed size', 413);
    }
    return $raw;
};

/** @var helper_plugin_mcp|null $helper */
$helper = plugin_load('helper', 'mcp');
if (!$conf['remote'] || !$helper || !$helper->isOAuthEnabled()) {
    $sendJson([
        'error' => 'invalid_request',
        'error_description' => 'MCP OAuth endpoints are disabled in DokuWiki configuration',
    ], 404);
}

$oauth = $helper->getOAuthServer();
$method = strtoupper($INPUT->server->str('REQUEST_METHOD'));
$resolved = $oauth->resolveAction($INPUT->get->str('action'), $INPUT->server->str('PATH_INFO'));
$action = $resolved['action'];
$extraParams = $resolved['extraParams'];

// CORS applies to API/discovery endpoints only, never browser authorize navigations
if (!empty($conf['remotecors']) && $action !== 'authorize') {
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

Logger::debug('MCP OAuth Request', [
    'method' => $method,
    'action' => $action,
    'path_info' => $INPUT->server->str('PATH_INFO'),
]);

$authHeader = '';
$noStoreHeaders = ['Cache-Control' => 'no-store', 'Pragma' => 'no-cache'];

try {
    switch ($action) {
        case 'resource-metadata':
            if ($method !== 'GET' && $method !== 'HEAD') {
                $sendJson(['error' => 'invalid_request', 'error_description' => 'Method not allowed'], 405, ['Allow' => 'GET, HEAD']);
            }
            $sendJson($oauth->getResourceMeta());

        case 'jwks':
            if ($method !== 'GET' && $method !== 'HEAD') {
                $sendJson(['error' => 'invalid_request', 'error_description' => 'Method not allowed'], 405, ['Allow' => 'GET, HEAD']);
            }
            $sendJson($oauth->getJwks());

        case 'metadata':
        case '':
            if ($method !== 'GET' && $method !== 'HEAD') {
                $sendJson(['error' => 'invalid_request', 'error_description' => 'Method not allowed'], 405, ['Allow' => 'GET, HEAD']);
            }
            $sendJson($oauth->getAuthServerMeta($helper->isDcrAllowed()));

        case 'authorize':
            if ($method !== 'GET') {
                $sendJson(['error' => 'invalid_request', 'error_description' => 'Authorization endpoint requires GET'], 405, ['Allow' => 'GET']);
            }

            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            header("Content-Security-Policy: frame-ancestors 'none'");
            header('Referrer-Policy: no-referrer');
            header('Cache-Control: no-store');
            header('Pragma: no-cache');

            $allowedKeys = [
                'response_type', 'client_id', 'redirect_uri', 'scope',
                'state', 'code_challenge', 'code_challenge_method', 'resource',
            ];
            $forward = ['do' => 'mcp_oauth'];
            foreach ($allowedKeys as $key) {
                $val = $INPUT->get->str($key);
                if ($val === '' && isset($extraParams[$key])) $val = $extraParams[$key];
                if ($val !== '') $forward[$key] = $val;
            }
            send_redirect(wl('', $forward, true, '&'));
            exit;

        case 'register':
            if ($method !== 'POST') {
                $sendJson(['error' => 'invalid_request', 'error_description' => 'Registration endpoint requires POST'], 405, ['Allow' => 'POST']);
            }
            if (!$helper->isDcrAllowed()) {
                $sendJson(['error' => 'access_denied', 'error_description' => 'Dynamic Client Registration is disabled'], 403);
            }

            $rawBody = $readBody();
            try {
                $body = $rawBody !== '' ? json_decode($rawBody, true, 64, JSON_THROW_ON_ERROR) : [];
            } catch (\JsonException) {
                throw new OAuthException('invalid_client_metadata', 'Request body must be valid JSON', 400);
            }
            if (!is_array($body)) {
                throw new OAuthException('invalid_client_metadata', 'Request body must be a JSON object', 400);
            }
            $sendJson($oauth->registerClient($body), 201, $noStoreHeaders);

        case 'token':
            if ($method !== 'POST') {
                $sendJson(['error' => 'invalid_request', 'error_description' => 'Token endpoint requires POST'], 405, ['Allow' => 'POST']);
            }

            [$contentType] = explode(';', $INPUT->server->str('CONTENT_TYPE'), 2);
            if (strtolower(trim($contentType)) === 'application/json') {
                $rawBody = $readBody();
                try {
                    $tokenInput = $rawBody !== '' ? json_decode($rawBody, true, 64, JSON_THROW_ON_ERROR) : [];
                } catch (\JsonException) {
                    throw new OAuthException('invalid_request', 'Invalid JSON body', 400);
                }
                if (!is_array($tokenInput)) {
                    throw new OAuthException('invalid_request', 'Token request body must be an object', 400);
                }
            } else {
                $tokenInput = $_POST;
            }

            $authHeader = $INPUT->server->str('HTTP_AUTHORIZATION')
                ?: $INPUT->server->str('REDIRECT_HTTP_AUTHORIZATION');
            if ($authHeader === '' && function_exists('getallheaders')) {
                $allHeaders = getallheaders();
                if (is_array($allHeaders)) {
                    $allHeaders = array_change_key_case($allHeaders);
                    $authHeader = (string)($allHeaders['authorization'] ?? '');
                }
            }

            $tokenResponse = $oauth->exchangeAuthCode($tokenInput, $authHeader !== '' ? $authHeader : null);
            $sendJson($tokenResponse, 200, $noStoreHeaders);

        default:
            $sendJson(['error' => 'invalid_request', 'error_description' => 'Unknown OAuth endpoint'], 404);
    }
} catch (OAuthException $e) {
    $headers = $noStoreHeaders;
    // RFC 6749 Section 5.2: only send Basic challenge if client attempted Authorization header auth
    if ($e->getHttpStatus() === 401 && $authHeader !== '') {
        $safeRealm = str_replace(['\\', '"', "\r", "\n"], '', (string)$conf['title']);
        $headers['WWW-Authenticate'] = 'Basic realm="' . $safeRealm . '"';
    }
    $sendJson($e->toArray(), $e->getHttpStatus(), $headers);
} catch (\Throwable $e) {
    ErrorHandler::logException($e);
    $sendJson(['error' => 'server_error', 'error_description' => 'Internal server error'], 500, $noStoreHeaders);
}
