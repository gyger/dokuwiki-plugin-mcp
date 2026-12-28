<?php

namespace dokuwiki\plugin\mcp;

use dokuwiki\JWT;

/**
 * OAuth 2.1 authorization server and RFC 9728 metadata service for DokuWiki MCP
 *
 * Flow:
 *   MCP Client --(1) POST mcp.php---------> 401 + resource_metadata
 *   MCP Client --(2) GET resource/AS meta-> endpoints + PKCE S256
 *   MCP Client --(3) POST register--------> client_id (or pre-registered)
 *   Browser    --(4) GET authorize--------> doku.php?do=mcp_oauth -> code
 *   MCP Client --(5) POST token (+PKCE)---> DokuWiki user JWT
 */
class OAuthServer
{
    public const DEFAULT_SCOPE = 'mcp';
    public const MAX_STATE_LENGTH = 4096;

    protected const SUPPORTED_SCOPES = [self::DEFAULT_SCOPE];
    protected const SUPPORTED_AUTH_METHODS = ['none', 'client_secret_post', 'client_secret_basic'];
    protected const ALLOWED_NATIVE_SCHEMES = [
        'cursor', 'vscode', 'vscode-insiders', 'windsurf', 'claude', 'chatgpt', 'antigravity',
    ];
    protected const RESERVED_REDIRECT_PARAMS = [
        'code', 'state', 'error', 'error_description', 'error_uri', 'iss',
    ];

    /** @var OAuthStorage */
    protected $storage;

    /** @var string Base URL pointing to lib/plugins/mcp/ */
    protected $pluginBaseUrl;

    /** @var array<string, array> Pre-registered clients keyed by client_id */
    protected $staticClients = [];

    /**
     * @param OAuthStorage|null $storage
     * @param string|null $pluginBaseUrl
     * @param string $staticClientsConfig
     */
    public function __construct(?OAuthStorage $storage = null, $pluginBaseUrl = null, $staticClientsConfig = '')
    {
        $this->storage = $storage ?? new OAuthStorage();
        if ($pluginBaseUrl !== null) {
            $this->pluginBaseUrl = rtrim($pluginBaseUrl, '/') . '/';
        } else {
            $dokuUrl = defined('DOKU_URL') ? DOKU_URL : '';
            $this->pluginBaseUrl = rtrim($dokuUrl, '/') . '/lib/plugins/mcp/';
        }
        $this->staticClients = $this->parseStaticClients($staticClientsConfig);
    }

    /** @return string */
    public function getMcpUrl()
    {
        return $this->pluginBaseUrl . 'mcp.php';
    }

    /** @return string */
    public function getIssuerUrl()
    {
        return $this->pluginBaseUrl . 'oauth.php';
    }

    /** @return string */
    public function getResourceMetaUrl()
    {
        return $this->pluginBaseUrl . 'oauth.php?action=resource-metadata';
    }

    /** @return string */
    public function getAuthEndpoint()
    {
        return $this->pluginBaseUrl . 'oauth.php?action=authorize';
    }

    /** @return string */
    public function getTokenEndpoint()
    {
        return $this->pluginBaseUrl . 'oauth.php?action=token';
    }

    /** @return string */
    public function getRegisterEndpoint()
    {
        return $this->pluginBaseUrl . 'oauth.php?action=register';
    }

    /** @return string */
    public function getJwksUrl()
    {
        return $this->pluginBaseUrl . 'oauth.php?action=jwks';
    }

    /**
     * Empty JWKS required by OIDC Discovery validators; no ID tokens are issued
     *
     * @return array
     */
    public function getJwks()
    {
        return ['keys' => []];
    }

    /**
     * Build a WWW-Authenticate Bearer challenge header value
     *
     * @param string $realm
     * @param bool $includeResourceMeta
     * @param bool $invalidToken
     * @return string
     */
    public function buildChallenge($realm, $includeResourceMeta = true, $invalidToken = false)
    {
        $safeRealm = str_replace(['\\', '"', "\r", "\n"], '', $realm);
        $parts = ['realm="' . $safeRealm . '"'];
        if ($invalidToken) $parts[] = 'error="invalid_token"';
        if ($includeResourceMeta) $parts[] = 'resource_metadata="' . $this->getResourceMetaUrl() . '"';
        return 'Bearer ' . implode(', ', $parts);
    }

    /**
     * RFC 9728 OAuth 2.0 Protected Resource Metadata document
     *
     * @param string|null $resourceName Optional display name (defaults to $conf['title'])
     * @return array
     */
    public function getResourceMeta($resourceName = null)
    {
        global $conf;

        $meta = [
            'resource' => $this->getMcpUrl(),
            'authorization_servers' => [$this->getIssuerUrl()],
            'bearer_methods_supported' => ['header'],
            'scopes_supported' => self::SUPPORTED_SCOPES,
        ];

        $name = $this->sanitizeName((string)($resourceName ?? ($conf['title'] ?? '')));
        if ($name !== '') $meta['resource_name'] = $name;

        return $meta;
    }

    /**
     * RFC 8414 / OIDC Discovery compatible Authorization Server Metadata document
     *
     * @param bool $allowDcr
     * @return array
     */
    public function getAuthServerMeta($allowDcr = true)
    {
        $metadata = [
            'issuer' => $this->getIssuerUrl(),
            'authorization_endpoint' => $this->getAuthEndpoint(),
            'token_endpoint' => $this->getTokenEndpoint(),
            'response_types_supported' => ['code'],
            'response_modes_supported' => ['query'],
            'grant_types_supported' => ['authorization_code'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => self::SUPPORTED_AUTH_METHODS,
            'scopes_supported' => self::SUPPORTED_SCOPES,
            'authorization_response_iss_parameter_supported' => true,
            // required by strict OIDC Discovery clients such as the MCP TypeScript SDK
            'jwks_uri' => $this->getJwksUrl(),
            'subject_types_supported' => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
        ];
        if ($allowDcr) $metadata['registration_endpoint'] = $this->getRegisterEndpoint();
        return $metadata;
    }

    /**
     * Resolve action from `?action=...` or `PATH_INFO` (including `.well-known` paths)
     *
     * @param string $queryAction
     * @param string $pathInfo
     * @return array{action: string, extraParams: array<string, string>}
     */
    public function resolveAction($queryAction, $pathInfo = '')
    {
        $extraParams = [];
        if ($queryAction !== '') {
            if (str_contains($queryAction, '?')) {
                [$queryAction, $trailing] = explode('?', $queryAction, 2);
                parse_str($trailing, $parsed);
                foreach ($parsed as $key => $val) {
                    if (is_string($key) && is_string($val)) $extraParams[$key] = $val;
                }
            }
            return ['action' => strtolower(trim($queryAction)), 'extraParams' => $extraParams];
        }

        $path = trim($pathInfo, '/');
        if (
            $path === ''
            || $path === '.well-known/oauth-authorization-server'
            || $path === '.well-known/openid-configuration'
        ) {
            return ['action' => 'metadata', 'extraParams' => []];
        }

        if ($path === 'resource-metadata' || str_starts_with($path, '.well-known/oauth-protected-resource')) {
            return ['action' => 'resource-metadata', 'extraParams' => []];
        }

        return ['action' => strtolower($path), 'extraParams' => []];
    }

    /**
     * Match an exact OAuth 2.1 / OIDC `.well-known` discovery request path
     *
     * @param string $requestPath Request URI or path (query string is ignored)
     * @param string $dokuRel DokuWiki relative base path (e.g. `/` or `/wiki/`)
     * @return string|null `'resource-metadata'`, `'metadata'`, or null if unrelated
     */
    public function resolveWellKnownPath($requestPath, $dokuRel = '/')
    {
        $path = parse_url((string)$requestPath, PHP_URL_PATH);
        if (!is_string($path) || $path === '') return null;

        $path = rtrim($path, '/');
        if ($path === '') $path = '/';
        if (!str_starts_with($path, '/')) $path = '/' . $path;

        $rel = trim((string)$dokuRel, '/');
        $prefix = $rel === '' ? '' : '/' . $rel;

        $resourcePaths = [
            '/.well-known/oauth-protected-resource',
            '/.well-known/oauth-protected-resource' . $prefix . '/lib/plugins/mcp/mcp.php',
        ];
        $metadataPaths = [
            '/.well-known/oauth-authorization-server',
            '/.well-known/oauth-authorization-server' . $prefix . '/lib/plugins/mcp/oauth.php',
            '/.well-known/openid-configuration',
            '/.well-known/openid-configuration' . $prefix . '/lib/plugins/mcp/oauth.php',
            $prefix . '/lib/plugins/mcp/oauth.php/.well-known/oauth-authorization-server',
            $prefix . '/lib/plugins/mcp/oauth.php/.well-known/openid-configuration',
        ];

        if ($prefix !== '') {
            $resourcePaths[] = $prefix . '/.well-known/oauth-protected-resource';
            $resourcePaths[] = $prefix . '/.well-known/oauth-protected-resource/lib/plugins/mcp/mcp.php';
            $metadataPaths[] = $prefix . '/.well-known/oauth-authorization-server';
            $metadataPaths[] = $prefix . '/.well-known/oauth-authorization-server/lib/plugins/mcp/oauth.php';
            $metadataPaths[] = $prefix . '/.well-known/openid-configuration';
            $metadataPaths[] = $prefix . '/.well-known/openid-configuration/lib/plugins/mcp/oauth.php';
        }

        if (in_array($path, $resourcePaths, true)) return 'resource-metadata';
        if (in_array($path, $metadataPaths, true)) return 'metadata';

        return null;
    }

    /**
     * Dynamically register a client (RFC 7591)
     *
     * @param array $input
     * @return array
     * @throws OAuthException
     */
    public function registerClient(array $input)
    {
        $validatedUris = $this->validateRedirectUris($input['redirect_uris'] ?? null);

        $grantTypes = $input['grant_types'] ?? ['authorization_code'];
        if (!is_array($grantTypes) || !in_array('authorization_code', $grantTypes, true)) {
            throw new OAuthException('invalid_client_metadata', 'grant_types must include authorization_code', 400);
        }

        $responseTypes = $input['response_types'] ?? ['code'];
        if (!is_array($responseTypes) || !in_array('code', $responseTypes, true)) {
            throw new OAuthException('invalid_client_metadata', 'response_types must include code', 400);
        }

        $authMethod = $input['token_endpoint_auth_method'] ?? 'none';
        if (!is_string($authMethod) || !in_array($authMethod, self::SUPPORTED_AUTH_METHODS, true)) {
            throw new OAuthException('invalid_client_metadata', 'Unsupported token_endpoint_auth_method', 400);
        }

        $clientName = 'MCP Client';
        if (isset($input['client_name'])) {
            if (!is_string($input['client_name'])) {
                throw new OAuthException('invalid_client_metadata', 'client_name must be a string', 400);
            }
            $sanitized = $this->sanitizeName($input['client_name']);
            if ($sanitized !== '') $clientName = $sanitized;
        }

        $clientUri = null;
        if (isset($input['client_uri']) && $input['client_uri'] !== '') {
            if (!is_string($input['client_uri']) || !$this->isHttpsUrl($input['client_uri'])) {
                throw new OAuthException('invalid_client_metadata', 'client_uri must be a valid https URL', 400);
            }
            $clientUri = $input['client_uri'];
        }

        $clientId = 'mcp_' . bin2hex(random_bytes(16));
        $issuedAt = time();

        $record = [
            'client_id' => $clientId,
            'client_name' => $clientName,
            'redirect_uris' => $validatedUris,
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $authMethod,
            'client_id_issued_at' => $issuedAt,
            'static' => false,
        ];
        if ($clientUri !== null) $record['client_uri'] = $clientUri;

        $plainSecret = null;
        if ($authMethod !== 'none') {
            $plainSecret = bin2hex(random_bytes(32));
            $record['client_secret_hash'] = hash('sha256', $plainSecret);
            $record['client_secret_expires_at'] = 0;
        }

        $this->storage->saveClient($record);

        $response = [
            'client_id' => $clientId,
            'client_id_issued_at' => $issuedAt,
            'client_name' => $clientName,
            'redirect_uris' => $validatedUris,
            'grant_types' => ['authorization_code'],
            'response_types' => ['code'],
            'token_endpoint_auth_method' => $authMethod,
        ];
        if ($clientUri !== null) $response['client_uri'] = $clientUri;
        if ($plainSecret !== null) {
            $response['client_secret'] = $plainSecret;
            $response['client_secret_expires_at'] = 0;
        }

        return $response;
    }

    /**
     * Validate an authorization request; checks client_id and redirect_uri first
     * with canRedirect=false to prevent open redirects.
     *
     * @param array $params
     * @return array
     * @throws OAuthException
     */
    public function validateAuthRequest(array $params)
    {
        $clientId = $this->readString($params, 'client_id', false);
        $redirectUri = $this->readString($params, 'redirect_uri', false);

        if ($clientId === '') {
            throw new OAuthException('invalid_request', 'Missing required parameter: client_id', 400, false);
        }

        $client = $this->findClient($clientId);
        if ($client === null) {
            throw new OAuthException('invalid_client', 'Unknown client_id. Register the client first.', 400, false);
        }

        if ($redirectUri === '') {
            throw new OAuthException('invalid_request', 'Missing required parameter: redirect_uri', 400, false);
        }

        $registered = (array)($client['redirect_uris'] ?? []);
        if (!$this->isValidRedirectUri($redirectUri) || !$this->matchesRedirectUri($redirectUri, $registered)) {
            throw new OAuthException('invalid_request', 'redirect_uri is not registered for this client', 400, false);
        }

        $responseType = $this->readString($params, 'response_type', true, $redirectUri);
        if ($responseType !== 'code') {
            throw new OAuthException('unsupported_response_type', 'Only response_type=code is supported', 400, true, $redirectUri);
        }

        [$codeChallenge, $codeMethod] = $this->validatePkce($params, $client, $redirectUri);

        $resource = $this->readString($params, 'resource', true, $redirectUri);
        if ($resource !== '' && !$this->isAllowedResource($resource)) {
            throw new OAuthException('invalid_target', 'Requested resource does not match this MCP server', 400, true, $redirectUri);
        }

        $rawState = $params['state'] ?? '';
        if (!is_string($rawState)) {
            throw new OAuthException('invalid_request', 'state must be a string', 400, true, $redirectUri);
        }
        if (strlen($rawState) > self::MAX_STATE_LENGTH || preg_match('/[\x00-\x1F\x7F]/', $rawState)) {
            throw new OAuthException('invalid_request', 'Invalid state parameter', 400, true, $redirectUri);
        }

        $rawScope = $this->readString($params, 'scope', true, $redirectUri);
        $scope = $this->validateScope($rawScope, $redirectUri);

        return [
            'client' => $client,
            'client_id' => $clientId,
            'redirect_uri' => $redirectUri,
            'code_challenge' => $codeChallenge,
            'code_challenge_method' => $codeMethod,
            'state' => $rawState,
            'scope' => $scope,
            'resource' => $resource,
        ];
    }

    /**
     * Only pre-registered clients may auto-redirect errors (RFC 9700 Section 4.11.2)
     *
     * @param string $clientId
     * @return bool
     */
    public function mayRedirectErrors($clientId)
    {
        return isset($this->staticClients[$clientId]);
    }

    /**
     * Extract receiver host (or `scheme:` for native apps) for consent display
     *
     * @param string $redirectUri
     * @return string
     */
    public function getRedirectTarget($redirectUri)
    {
        $parts = parse_url($redirectUri);
        if ($parts === false) return $redirectUri;

        $scheme = strtolower($parts['scheme'] ?? '');
        if ($scheme !== 'https' && $scheme !== 'http') return $scheme . ':';

        $port = isset($parts['port']) ? ':' . $parts['port'] : '';
        return strtolower($parts['host'] ?? '') . $port;
    }

    /**
     * Approve the client and store a single-use authorization code (username only, never the JWT)
     *
     * @param string $user
     * @param array $validatedRequest
     * @return string
     * @throws OAuthException
     */
    public function createAuthCode($user, array $validatedRequest)
    {
        if ($user === '') {
            throw new OAuthException(
                'access_denied',
                'User must be authenticated',
                403,
                true,
                (string)($validatedRequest['redirect_uri'] ?? '')
            );
        }

        // promote dynamically registered client out of expiring pending storage
        if (empty($validatedRequest['client']['static'])) {
            if (!$this->storage->approveClient((string)$validatedRequest['client_id'])) {
                throw new OAuthException(
                    'invalid_client',
                    'Client registration expired or was removed. Please try connecting again.',
                    400,
                    false
                );
            }
        }

        $code = bin2hex(random_bytes(32));
        $this->storage->saveAuthCode($code, [
            'user' => $user,
            'client_id' => $validatedRequest['client_id'],
            'redirect_uri' => $validatedRequest['redirect_uri'],
            'code_challenge' => $validatedRequest['code_challenge'],
            'code_challenge_method' => $validatedRequest['code_challenge_method'],
            'scope' => $validatedRequest['scope'] ?? self::DEFAULT_SCOPE,
            'resource' => $validatedRequest['resource'] ?? '',
        ]);

        return $code;
    }

    /**
     * Build authorization callback URL with RFC 9207 `iss`
     *
     * @param string $redirectUri
     * @param array $queryParams
     * @return string
     */
    public function buildRedirectUrl($redirectUri, array $queryParams)
    {
        $queryParams['iss'] = $this->getIssuerUrl();
        if (isset($queryParams['state']) && $queryParams['state'] === '') unset($queryParams['state']);

        $glue = str_contains($redirectUri, '?') ? '&' : '?';
        return $redirectUri . $glue . http_build_query($queryParams, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Exchange an authorization code for the user's DokuWiki Bearer JWT
     *
     * @param array $input
     * @param string|null $authHeader
     * @param callable|null $tokenIssuer
     * @param callable|null $accessChecker
     * @return array
     * @throws OAuthException
     */
    public function exchangeAuthCode(
        array $input,
        $authHeader = null,
        ?callable $tokenIssuer = null,
        ?callable $accessChecker = null
    ) {
        $grantType = $this->readString($input, 'grant_type', false);
        if ($grantType !== 'authorization_code') {
            throw new OAuthException('unsupported_grant_type', 'Only grant_type=authorization_code is supported', 400);
        }

        $code = $this->readString($input, 'code', false);
        if ($code === '') throw new OAuthException('invalid_request', 'Missing required parameter: code', 400);

        $redirectUri = $this->readString($input, 'redirect_uri', false);
        if ($redirectUri === '') throw new OAuthException('invalid_request', 'Missing required parameter: redirect_uri', 400);

        // authenticate client before consuming the single-use code
        [$clientId, $client] = $this->verifyClientAuth($input, $authHeader);

        $isStaticConfidential = !empty($client['static']) && !empty($client['client_secret_hash']);
        $codeVerifier = $this->readString($input, 'code_verifier', false);
        if ($codeVerifier === '' && !$isStaticConfidential) {
            throw new OAuthException('invalid_request', 'Missing required parameter: code_verifier', 400);
        }
        if ($codeVerifier !== '' && !preg_match('/^[A-Za-z0-9\-._~]{43,128}$/', $codeVerifier)) {
            throw new OAuthException('invalid_grant', 'Invalid PKCE code_verifier format', 400);
        }

        $codeData = $this->storage->consumeAuthCode($code);
        if ($codeData === null) throw new OAuthException('invalid_grant', 'Invalid or expired authorization code', 400);

        if (($codeData['client_id'] ?? '') !== $clientId) {
            throw new OAuthException('invalid_grant', 'Authorization code was not issued to this client', 400);
        }
        if (($codeData['redirect_uri'] ?? '') !== $redirectUri) {
            throw new OAuthException('invalid_grant', 'redirect_uri does not match authorization request', 400);
        }

        $this->verifyPkceExchange($codeData, $codeVerifier, $isStaticConfidential);
        $this->verifyResourceExchange($input, $codeData);

        $user = (string)($codeData['user'] ?? '');
        if ($user === '') throw new OAuthException('invalid_grant', 'Authorization code has no associated user', 400);

        $hasAccess = $accessChecker !== null
            ? (bool)$accessChecker($user)
            : $this->userHasApiAccessByName($user);
        if (!$hasAccess) {
            throw new OAuthException('access_denied', 'User is not authorized to access the DokuWiki Remote API', 403);
        }

        $accessToken = $tokenIssuer !== null
            ? (string)$tokenIssuer($user)
            : JWT::fromUser($user)->getToken();

        return [
            'access_token' => $accessToken,
            'token_type' => 'Bearer',
            'scope' => (string)($codeData['scope'] ?? self::DEFAULT_SCOPE),
        ];
    }

    /**
     * Check Remote API eligibility, mirroring dokuwiki\Remote\Api
     *
     * @param string $user
     * @param array $groups
     * @return bool
     */
    public function userHasApiAccess($user, array $groups = [])
    {
        global $conf;

        if (empty($conf['remote']) || trim((string)($conf['remoteuser'] ?? '')) === '!!not set!!') return false;
        if (empty($conf['useacl'])) return true;
        if ($user === '') return false;
        if (trim((string)($conf['remoteuser'] ?? '')) === '') return true;
        if (function_exists('auth_isMember')) return auth_isMember($conf['remoteuser'], $user, $groups);
        return false;
    }

    /**
     * @param string $user
     * @return bool
     */
    public function userHasApiAccessByName($user)
    {
        global $auth;
        global $conf;

        if (empty($conf['remote']) || trim((string)($conf['remoteuser'] ?? '')) === '!!not set!!') return false;
        if (empty($conf['useacl'])) return true;
        if ($user === '') return false;
        if (!$auth || !method_exists($auth, 'getUserData')) return false;

        $userData = $auth->getUserData($user);
        if ($userData === false) return false;
        return $this->userHasApiAccess($user, (array)($userData['grps'] ?? []));
    }

    /**
     * Validate redirect URI: printable ASCII, no userinfo/backslashes/fragments,
     * valid RFC 1123/IP host (https), loopback (http), or allowed native scheme.
     *
     * @param string $uri
     * @return bool
     */
    public function isValidRedirectUri($uri)
    {
        if ($uri === '' || strlen($uri) > 2048) return false;
        // printable ASCII prevents IDN homograph/bidi spoofing; backslash causes parser differentials
        if (preg_match('/[^\x21-\x7E]|\\\\/', $uri)) return false;
        if (str_contains($uri, '#')) return false;

        $parts = parse_url($uri);
        if ($parts === false || empty($parts['scheme'])) return false;
        if (array_key_exists('user', $parts) || array_key_exists('pass', $parts)) return false;
        if (preg_match('/^[a-z][a-z0-9+.\-]*:\/\/[^\/?]*@/i', $uri)) return false;
        if (isset($parts['port']) && ($parts['port'] < 1 || $parts['port'] > 65535)) return false;

        if (isset($parts['query']) && $parts['query'] !== '') {
            parse_str($parts['query'], $queryKeys);
            foreach (self::RESERVED_REDIRECT_PARAMS as $reserved) {
                if (array_key_exists($reserved, $queryKeys)) return false;
            }
        }

        $scheme = strtolower($parts['scheme']);
        if (!preg_match('/^[a-z][a-z0-9+.\-]*$/', $scheme)) return false;
        if ($scheme === 'https') return !empty($parts['host']) && $this->isValidHost((string)$parts['host']);
        if ($scheme === 'http') return $this->isLoopbackHost(strtolower($parts['host'] ?? ''));

        $isKnownNative = in_array($scheme, self::ALLOWED_NATIVE_SCHEMES, true);
        $isReverseDns = (bool)preg_match('/^[a-z][a-z0-9\-]*(\.[a-z0-9\-]+)+$/', $scheme);
        if (!$isKnownNative && !$isReverseDns) return false;

        return !empty($parts['host']) || !empty($parts['path']);
    }

    /**
     * Match requested redirect_uri against registered URIs (with RFC 8252 loopback port flexibility)
     *
     * @param string $requested
     * @param array $registered
     * @return bool
     */
    public function matchesRedirectUri($requested, array $registered)
    {
        foreach ($registered as $candidate) {
            if (!is_string($candidate)) continue;
            if ($requested === $candidate) return true;
            if ($this->matchesLoopbackUri($requested, $candidate)) return true;
        }
        return false;
    }

    /**
     * @param string $codeVerifier
     * @return string
     */
    public function computeS256($codeVerifier)
    {
        return rtrim(strtr(base64_encode(hash('sha256', $codeVerifier, true)), '+/', '-_'), '=');
    }

    /**
     * Look up a client in pre-registered config first, then DCR storage
     *
     * @param string $clientId
     * @return array|null
     */
    public function findClient($clientId)
    {
        if (isset($this->staticClients[$clientId])) return $this->staticClients[$clientId];
        return $this->storage->getClient($clientId);
    }

    /**
     * @param mixed $redirectUris
     * @return string[]
     * @throws OAuthException
     */
    protected function validateRedirectUris($redirectUris)
    {
        if (!is_array($redirectUris) || count($redirectUris) === 0) {
            throw new OAuthException('invalid_redirect_uri', 'redirect_uris must be a non-empty array of valid URIs', 400);
        }
        if (count($redirectUris) > 10) {
            throw new OAuthException('invalid_redirect_uri', 'Too many redirect_uris (maximum 10)', 400);
        }

        $validated = [];
        foreach ($redirectUris as $uri) {
            if (!is_string($uri) || !$this->isValidRedirectUri($uri)) {
                $preview = is_string($uri)
                    ? mb_substr(preg_replace('/[\x00-\x1F\x7F]/', '', $uri) ?? '', 0, 80)
                    : gettype($uri);
                throw new OAuthException('invalid_redirect_uri', 'Invalid redirect_uri: ' . $preview, 400);
            }
            $validated[] = $uri;
        }

        return array_values(array_unique($validated));
    }

    /**
     * @param array $params
     * @param array $client
     * @param string $redirectUri
     * @return array{0: string, 1: string}
     * @throws OAuthException
     */
    protected function validatePkce(array $params, array $client, $redirectUri)
    {
        $isStaticConfidential = !empty($client['static']) && !empty($client['client_secret_hash']);
        $challenge = $this->readString($params, 'code_challenge', true, $redirectUri);
        $method = $this->readString($params, 'code_challenge_method', true, $redirectUri);

        if ($challenge === '') {
            // public and DCR clients require PKCE S256; pre-registered confidential connectors may omit it
            if (!$isStaticConfidential) {
                throw new OAuthException('invalid_request', 'PKCE code_challenge is required', 400, true, $redirectUri);
            }
            return ['', ''];
        }

        if ($method !== 'S256') {
            throw new OAuthException('invalid_request', 'PKCE code_challenge_method must be S256', 400, true, $redirectUri);
        }
        if (!preg_match('/^[A-Za-z0-9\-_]{43}$/', $challenge)) {
            throw new OAuthException('invalid_request', 'Invalid PKCE code_challenge format', 400, true, $redirectUri);
        }

        return [$challenge, $method];
    }

    /**
     * Authenticate the token endpoint caller via HTTP Basic, POST body, or public client_id
     *
     * @param array $input
     * @param string|null $authHeader
     * @return array{0: string, 1: array}
     * @throws OAuthException
     */
    protected function verifyClientAuth(array $input, $authHeader)
    {
        $basicUrlId = null;
        $basicUrlSecret = null;
        $basicRawId = null;
        $basicRawSecret = null;

        if ($authHeader !== null && trim($authHeader) !== '') {
            if (!preg_match('/^Basic\s+/i', trim($authHeader))) {
                throw new OAuthException('invalid_client', 'Unsupported Authorization scheme', 401);
            }
            [$basicUrlId, $basicUrlSecret, $basicRawId, $basicRawSecret] = $this->extractBasicAuth($authHeader);
            if ($basicUrlId === null || $basicUrlSecret === null) {
                throw new OAuthException('invalid_client', 'Malformed Basic Authorization header', 401);
            }
        }

        $postClientId = $this->readString($input, 'client_id', false);
        $rawPostSecret = $input['client_secret'] ?? '';
        if (!is_string($rawPostSecret)) {
            throw new OAuthException('invalid_request', 'client_secret must be a string', 400);
        }

        // RFC 6749 Section 2.3: reject requests mixing Basic and POST client authentication
        if ($basicUrlId !== null && $rawPostSecret !== '') {
            throw new OAuthException('invalid_request', 'Multiple client authentication methods used', 400);
        }

        [$basicClientId, $client] = $this->resolveBasicClient($basicUrlId, $basicRawId);
        if ($basicClientId !== null && $postClientId !== '' && $basicClientId !== $postClientId) {
            throw new OAuthException('invalid_client', 'Conflicting client_id credentials', 401);
        }

        $clientId = $basicClientId ?? $postClientId;
        if ($clientId === '') throw new OAuthException('invalid_client', 'Missing client_id', 401);

        if ($client === null) $client = $this->findClient($clientId);
        if ($client === null) throw new OAuthException('invalid_client', 'Unknown client_id', 401);

        $authMethod = (string)($client['token_endpoint_auth_method'] ?? 'none');
        if ($authMethod === 'client_secret_basic') {
            if ($basicClientId === null || !$this->verifyBasicSecret($client, $basicUrlSecret, $basicRawSecret)) {
                throw new OAuthException('invalid_client', 'Invalid client authentication', 401);
            }
            return [$clientId, $client];
        }

        if ($authMethod === 'client_secret_post') {
            if ($basicClientId !== null || $rawPostSecret === '' || !$this->verifySecret($client, $rawPostSecret)) {
                throw new OAuthException('invalid_client', 'Invalid client authentication', 401);
            }
            return [$clientId, $client];
        }

        if ($authMethod === 'client_secret_any') {
            $basicOk = $basicClientId !== null && $this->verifyBasicSecret($client, $basicUrlSecret, $basicRawSecret);
            $postOk = $basicClientId === null && $rawPostSecret !== '' && $this->verifySecret($client, $rawPostSecret);
            if (!$basicOk && !$postOk) {
                throw new OAuthException('invalid_client', 'Invalid client authentication', 401);
            }
            return [$clientId, $client];
        }

        if ($basicClientId !== null || $rawPostSecret !== '') {
            throw new OAuthException('invalid_client', 'Public client must not send client_secret', 401);
        }

        return [$clientId, $client];
    }

    /**
     * Resolve Basic client_id supporting both RFC 6749 URL-encoded and RFC 7617 raw IDs
     *
     * @param string|null $urlId
     * @param string|null $rawId
     * @return array{0: string|null, 1: array|null}
     */
    protected function resolveBasicClient($urlId, $rawId)
    {
        if ($urlId === null) return [null, null];

        $client = $this->findClient($urlId);
        if ($client !== null) return [$urlId, $client];

        if ($rawId !== null && $rawId !== $urlId) {
            $rawClient = $this->findClient($rawId);
            if ($rawClient !== null) return [$rawId, $rawClient];
        }

        return [$urlId, null];
    }

    /**
     * @param array $codeData
     * @param string $codeVerifier
     * @param bool $isStaticConfidential
     * @return void
     * @throws OAuthException
     */
    protected function verifyPkceExchange(array $codeData, $codeVerifier, $isStaticConfidential)
    {
        $storedChallenge = (string)($codeData['code_challenge'] ?? '');
        if ($storedChallenge === '') {
            if (!$isStaticConfidential) throw new OAuthException('invalid_grant', 'PKCE verification failed', 400);
            return;
        }

        if ($codeVerifier === '') {
            throw new OAuthException('invalid_request', 'Missing required parameter: code_verifier', 400);
        }
        if (!hash_equals($storedChallenge, $this->computeS256($codeVerifier))) {
            throw new OAuthException('invalid_grant', 'PKCE verification failed', 400);
        }
    }

    /**
     * @param array $input
     * @param array $codeData
     * @return void
     * @throws OAuthException
     */
    protected function verifyResourceExchange(array $input, array $codeData)
    {
        $requested = $this->readString($input, 'resource', false);
        if ($requested === '') return;

        if (!$this->isAllowedResource($requested)) {
            throw new OAuthException('invalid_target', 'Requested resource does not match this MCP server', 400);
        }

        $bound = (string)($codeData['resource'] ?? '');
        if ($bound !== '' && $this->normalizeUri($requested) !== $this->normalizeUri($bound)) {
            throw new OAuthException('invalid_grant', 'resource does not match authorization request', 400);
        }
    }

    /**
     * @param array $params
     * @param string $key
     * @param bool $canRedirect
     * @param string|null $redirectUri
     * @return string
     * @throws OAuthException
     */
    protected function readString(array $params, $key, $canRedirect, $redirectUri = null)
    {
        if (!array_key_exists($key, $params) || $params[$key] === null) return '';
        if (!is_string($params[$key])) {
            throw new OAuthException(
                'invalid_request',
                sprintf('Parameter %s must be a string', $key),
                400,
                $canRedirect,
                $redirectUri
            );
        }
        return trim($params[$key]);
    }

    /**
     * @param string $rawScope
     * @param string $redirectUri
     * @return string
     * @throws OAuthException
     */
    protected function validateScope($rawScope, $redirectUri)
    {
        if ($rawScope === '') return self::DEFAULT_SCOPE;
        if (strlen($rawScope) > 256) {
            throw new OAuthException('invalid_scope', 'Requested scope is too long', 400, true, $redirectUri);
        }

        $requested = preg_split('/\s+/', $rawScope, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $valid = [];
        foreach ($requested as $token) {
            if (!in_array($token, self::SUPPORTED_SCOPES, true)) {
                throw new OAuthException(
                    'invalid_scope',
                    'Unsupported scope requested. Supported scopes: ' . implode(' ', self::SUPPORTED_SCOPES),
                    400,
                    true,
                    $redirectUri
                );
            }
            $valid[] = $token;
        }

        return implode(' ', array_values(array_unique($valid)));
    }

    /** @param string $name @return string */
    protected function sanitizeName($name)
    {
        $cleaned = preg_replace('/[\x00-\x1F\x7F]+|\p{Cf}|\p{Zl}|\p{Zp}/u', ' ', $name) ?? '';
        $cleaned = trim(preg_replace('/\s+/', ' ', $cleaned) ?? '');
        return mb_substr($cleaned, 0, 128);
    }

    /** @param array $client @param string $secret @return bool */
    protected function verifySecret(array $client, $secret)
    {
        $storedHash = (string)($client['client_secret_hash'] ?? '');
        if ($storedHash === '') return false;
        return hash_equals($storedHash, hash('sha256', $secret));
    }

    /**
     * Match either RFC 6749 form-URL-decoded or RFC 7617 raw Basic secret
     *
     * @param array $client
     * @param string|null $urlSecret
     * @param string|null $rawSecret
     * @return bool
     */
    protected function verifyBasicSecret(array $client, $urlSecret, $rawSecret)
    {
        if ($urlSecret !== null && $this->verifySecret($client, $urlSecret)) return true;
        if ($rawSecret !== null && $rawSecret !== $urlSecret && $this->verifySecret($client, $rawSecret)) return true;
        return false;
    }

    /**
     * @param string|null $authHeader
     * @return array{0: string|null, 1: string|null, 2: string|null, 3: string|null}
     */
    protected function extractBasicAuth($authHeader)
    {
        if ($authHeader === null || $authHeader === '') return [null, null, null, null];
        if (!preg_match('/^Basic\s+([A-Za-z0-9+\/=]+)$/i', trim($authHeader), $matches)) return [null, null, null, null];

        $decoded = base64_decode($matches[1], true);
        if ($decoded === false || !str_contains($decoded, ':')) return [null, null, null, null];

        [$rawId, $rawSecret] = explode(':', $decoded, 2);
        return [urldecode($rawId), urldecode($rawSecret), $rawId, $rawSecret];
    }

    /**
     * @param string $requested
     * @param string $registered
     * @return bool
     */
    protected function matchesLoopbackUri($requested, $registered)
    {
        if (str_contains($requested, '\\') || str_contains($registered, '\\')) return false;

        $req = parse_url($requested);
        $reg = parse_url($registered);
        if ($req === false || $reg === false) return false;
        if (
            array_key_exists('user', $req) || array_key_exists('pass', $req)
            || array_key_exists('user', $reg) || array_key_exists('pass', $reg)
        ) {
            return false;
        }

        if (strtolower($req['scheme'] ?? '') !== 'http' || strtolower($reg['scheme'] ?? '') !== 'http') return false;

        $reqHost = strtolower($req['host'] ?? '');
        $regHost = strtolower($reg['host'] ?? '');
        if ($reqHost !== $regHost || !$this->isLoopbackHost($reqHost)) return false;

        return ($req['path'] ?? '') === ($reg['path'] ?? '') && ($req['query'] ?? '') === ($reg['query'] ?? '');
    }

    /** @param string $host @return bool */
    protected function isLoopbackHost($host)
    {
        return $host === 'localhost' || $host === '127.0.0.1' || $host === '[::1]' || $host === '::1';
    }

    /** @param string $host @return bool */
    protected function isValidHost($host)
    {
        if ($host === '' || strlen($host) > 253) return false;
        if (str_starts_with($host, '[') && str_ends_with($host, ']')) {
            return filter_var(substr($host, 1, -1), FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) return true;

        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if (!preg_match('/^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$/i', $label)) return false;
        }
        // RFC 1123/3696: reject integer/hex IP forms (e.g. 2130706433, 0x7f000001, 127.1)
        $lastLabel = end($labels);
        if (ctype_digit($lastLabel) || preg_match('/^0x[0-9a-f]+$/i', $lastLabel)) return false;

        return true;
    }

    /** @param string $url @return bool */
    protected function isHttpsUrl($url)
    {
        if (strlen($url) > 2048 || preg_match('/[^\x21-\x7E]|\\\\/', $url)) return false;
        if (str_contains($url, '#') || preg_match('/^https:\/\/[^\/?]*@/i', $url)) return false;

        $parts = parse_url($url);
        if ($parts === false || array_key_exists('user', $parts) || array_key_exists('pass', $parts)) return false;

        return strtolower($parts['scheme'] ?? '') === 'https'
            && !empty($parts['host'])
            && $this->isValidHost((string)$parts['host']);
    }

    /** @param string $resource @return bool */
    protected function isAllowedResource($resource)
    {
        if (str_contains($resource, '#') || str_contains($resource, '\\')) return false;
        $normalized = $this->normalizeUri($resource);
        if ($normalized === null) return false;
        return $normalized === $this->normalizeUri($this->getMcpUrl());
    }

    /** @param string $uri @return string|null */
    protected function normalizeUri($uri)
    {
        if (str_contains($uri, '\\') || preg_match('/^[a-z][a-z0-9+.\-]*:\/\/[^\/?]*@/i', $uri)) return null;

        $parts = parse_url($uri);
        if ($parts === false || empty($parts['scheme']) || empty($parts['host'])) return null;
        if (array_key_exists('user', $parts) || array_key_exists('pass', $parts)) return null;

        $scheme = strtolower($parts['scheme']);
        $host = strtolower($parts['host']);
        $port = $parts['port'] ?? null;
        if (($scheme === 'https' && $port === 443) || ($scheme === 'http' && $port === 80)) $port = null;

        $path = rtrim($parts['path'] ?? '', '/');
        $result = $scheme . '://' . $host . ($port !== null ? ':' . $port : '') . $path;
        if (isset($parts['query']) && $parts['query'] !== '') $result .= '?' . $parts['query'];
        return $result;
    }

    /**
     * Parse pre-registered clients (`client_id | secret | uri1,uri2 | Name`)
     *
     * @param string $config
     * @return array<string, array>
     */
    protected function parseStaticClients($config)
    {
        if (trim($config) === '') return [];

        $clients = [];
        $lines = preg_split('/\r\n|\r|\n/', $config) ?: [];
        foreach ($lines as $line) {
            $line = trim($line);
            if ($line === '' || str_starts_with($line, '#')) continue;

            $parts = array_map('trim', explode('|', $line, 4));
            if (count($parts) < 3) continue;

            $clientId = $parts[0];
            $clientSecret = $parts[1];
            $rawUris = array_filter(array_map('trim', explode(',', $parts[2])));
            $rawName = ($parts[3] ?? '') !== '' ? $parts[3] : $clientId;
            $clientName = $this->sanitizeName($rawName) ?: $clientId;
            if ($clientId === '' || count($rawUris) === 0) continue;

            $validUris = [];
            foreach ($rawUris as $uri) {
                if ($this->isValidRedirectUri($uri)) $validUris[] = $uri;
            }
            if (count($validUris) === 0) continue;

            $record = [
                'client_id' => $clientId,
                'client_name' => $clientName,
                'redirect_uris' => array_values(array_unique($validUris)),
                'grant_types' => ['authorization_code'],
                'response_types' => ['code'],
                'token_endpoint_auth_method' => $clientSecret !== '' ? 'client_secret_any' : 'none',
                'static' => true,
            ];
            if ($clientSecret !== '') $record['client_secret_hash'] = hash('sha256', $clientSecret);
            $clients[$clientId] = $record;
        }

        return $clients;
    }
}
