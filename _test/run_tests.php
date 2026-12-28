<?php

/**
 * Focused regression tests for OAuth 2.1, tool filtering, and edit summary tagging
 *
 * Run: php _test/run_tests.php
 */

declare(strict_types=1);

namespace dokuwiki {
    if (!class_exists(JWT::class)) {
        class JWT
        {
            public static function fromUser(string $user): self
            {
                return new self($user);
            }

            public function __construct(protected string $user)
            {
            }

            public function getToken(): string
            {
                return 'stub-jwt-' . $this->user;
            }
        }
    }
}

namespace dokuwiki\Extension {
    if (!class_exists(Plugin::class)) {
        class Plugin
        {
            public function getConf(string $setting, $default = '')
            {
                return $default;
            }
        }
    }
}

namespace {
    require_once __DIR__ . '/../OAuthException.php';
    require_once __DIR__ . '/../OAuthStorage.php';
    require_once __DIR__ . '/../OAuthServer.php';
    require_once __DIR__ . '/../ToolFilter.php';
    require_once __DIR__ . '/../helper.php';

    use dokuwiki\plugin\mcp\OAuthException;
    use dokuwiki\plugin\mcp\OAuthServer;
    use dokuwiki\plugin\mcp\OAuthStorage;
    use dokuwiki\plugin\mcp\ToolFilter;

    $GLOBALS['conf'] = ['remote' => 1, 'remoteuser' => '@user', 'useacl' => 1];
    $GLOBALS['auth'] = new class {
        public function getUserData(string $user): array|false
        {
            return $user === 'alice' ? ['name' => 'Alice', 'grps' => ['user']] : false;
        }
    };

    if (!function_exists('auth_isMember')) {
        function auth_isMember(string $list, string $user, array $groups): bool
        {
            foreach (explode(',', $list) as $item) {
                $item = trim($item);
                if ($item === $user) return true;
                if (str_starts_with($item, '@') && in_array(substr($item, 1), $groups, true)) return true;
            }
            return false;
        }
    }

    $passed = 0;
    $failed = 0;

    $assert = static function (bool $cond, string $label) use (&$passed, &$failed): void {
        if ($cond) {
            $passed++;
            return;
        }
        $failed++;
        fwrite(STDERR, "FAIL: $label\n");
    };

    $assertOAuthError = static function (callable $fn, string $expectedCode, int $expectedStatus, string $label) use ($assert): void {
        try {
            $fn();
            $assert(false, "$label (expected OAuthException $expectedCode)");
        } catch (OAuthException $e) {
            $assert(
                $e->getOAuthError() === $expectedCode && $e->getHttpStatus() === $expectedStatus,
                "$label (got {$e->getOAuthError()}/{$e->getHttpStatus()})"
            );
        }
    };

    $tmp = sys_get_temp_dir() . '/mcp_test_' . bin2hex(random_bytes(6));
    $storage = new OAuthStorage("$tmp/clients", "$tmp/codes");
    $staticCfg = implode("\n", [
        'corp-app | s+e%c/ret=1 | https://app.example.com/cb | Corp App',
        'pub-app | | http://127.0.0.1/cb | Public App',
    ]);
    $oauth = new OAuthServer($storage, 'https://wiki.example.com/lib/plugins/mcp/', $staticCfg);

    // 1. Metadata, challenge, action resolution
    $resMeta = $oauth->getResourceMeta();
    $assert($resMeta['resource'] === 'https://wiki.example.com/lib/plugins/mcp/mcp.php', 'RFC 9728 resource URL');
    $asMeta = $oauth->getAuthServerMeta(true);
    $assert($asMeta['jwks_uri'] === 'https://wiki.example.com/lib/plugins/mcp/oauth.php?action=jwks', 'OIDC jwks_uri');
    $assert(isset($asMeta['registration_endpoint']), 'DCR endpoint shown when enabled');
    $assert(!isset($oauth->getAuthServerMeta(false)['registration_endpoint']), 'DCR endpoint omitted when disabled');
    $assert($oauth->getJwks() === ['keys' => []], 'empty JWKS');
    $chal = $oauth->buildChallenge("My \"Wiki\"\n", true, true);
    $assert(str_contains($chal, 'realm="My Wiki"') && str_contains($chal, 'error="invalid_token"') && str_contains($chal, 'resource_metadata='), 'WWW-Authenticate challenge');
    $assert($oauth->resolveAction('', '/.well-known/openid-configuration')['action'] === 'metadata', 'resolve OIDC path');
    $assert($oauth->resolveAction('authorize?client_id=abc')['extraParams']['client_id'] === 'abc', 'resolve trailing query params');

    // 1b. Well-known path matching (root `/` and subdirectory `/wiki/`)
    $wkCases = [
        ['/', '/.well-known/oauth-protected-resource', 'resource-metadata'],
        ['/', '/.well-known/oauth-protected-resource/?foo=1', 'resource-metadata'],
        ['/', '/.well-known/oauth-protected-resource/lib/plugins/mcp/mcp.php', 'resource-metadata'],
        ['/', '/.well-known/oauth-authorization-server', 'metadata'],
        ['/', '/.well-known/oauth-authorization-server/lib/plugins/mcp/oauth.php?x=1', 'metadata'],
        ['/', '/.well-known/openid-configuration', 'metadata'],
        ['/', '/.well-known/openid-configuration/lib/plugins/mcp/oauth.php', 'metadata'],
        ['/', '/lib/plugins/mcp/oauth.php/.well-known/oauth-authorization-server', 'metadata'],
        ['/', '/lib/plugins/mcp/oauth.php/.well-known/openid-configuration', 'metadata'],
        ['/wiki/', '/.well-known/oauth-protected-resource', 'resource-metadata'],
        ['/wiki/', '/.well-known/oauth-protected-resource/wiki/lib/plugins/mcp/mcp.php', 'resource-metadata'],
        ['/wiki/', '/wiki/.well-known/oauth-protected-resource', 'resource-metadata'],
        ['/wiki/', '/wiki/.well-known/oauth-protected-resource/lib/plugins/mcp/mcp.php', 'resource-metadata'],
        ['/wiki/', '/.well-known/oauth-authorization-server', 'metadata'],
        ['/wiki/', '/.well-known/oauth-authorization-server/wiki/lib/plugins/mcp/oauth.php', 'metadata'],
        ['/wiki/', '/.well-known/openid-configuration', 'metadata'],
        ['/wiki/', '/.well-known/openid-configuration/wiki/lib/plugins/mcp/oauth.php', 'metadata'],
        ['/wiki/', '/wiki/lib/plugins/mcp/oauth.php/.well-known/oauth-authorization-server', 'metadata'],
        ['/wiki/', '/wiki/lib/plugins/mcp/oauth.php/.well-known/openid-configuration', 'metadata'],
        ['/wiki/', '/wiki/.well-known/oauth-authorization-server', 'metadata'],
        ['/wiki/', '/wiki/.well-known/oauth-authorization-server/lib/plugins/mcp/oauth.php', 'metadata'],
        ['/wiki/', '/wiki/.well-known/openid-configuration', 'metadata'],
        ['/wiki/', '/wiki/.well-known/openid-configuration/lib/plugins/mcp/oauth.php?v=2', 'metadata'],
        ['/', '/.well-known/acme-challenge/abc', null],
        ['/', '/.well-known/security.txt', null],
        ['/', '/start', null],
        ['/wiki/', '/.well-known/oauth-protected-resource/lib/plugins/mcp/mcp.php', null],
        ['/wiki/', '/other/.well-known/openid-configuration', null],
    ];
    foreach ($wkCases as [$rel, $reqPath, $expected]) {
        $assert(
            $oauth->resolveWellKnownPath($reqPath, $rel) === $expected,
            "resolveWellKnownPath($reqPath, $rel)"
        );
    }

    // 2. PKCE S256 + RFC 8707 resource + RFC 9207 iss + Basic Auth (+ and %)
    $verifier = str_repeat('a', 64);
    $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

    $req = $oauth->validateAuthRequest([
        'response_type' => 'code',
        'client_id' => 'corp-app',
        'redirect_uri' => 'https://app.example.com/cb',
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
        'state' => 'xyz',
        'resource' => 'https://wiki.example.com/lib/plugins/mcp/mcp.php',
    ]);
    $assert($oauth->mayRedirectErrors('corp-app') === true, 'static client allows error redirect');
    $url = $oauth->buildRedirectUrl($req['redirect_uri'], ['code' => 'c1', 'state' => 'xyz']);
    $assert(str_contains($url, 'iss=' . urlencode($oauth->getIssuerUrl())), 'RFC 9207 iss included');

    // Basic Auth: RFC 6749 form-encoded (+ becomes %2B, % becomes %25)
    $code1 = $oauth->createAuthCode('alice', $req);
    $basicForm = 'Basic ' . base64_encode(urlencode('corp-app') . ':' . urlencode('s+e%c/ret=1'));
    $tok1 = $oauth->exchangeAuthCode([
        'grant_type' => 'authorization_code',
        'code' => $code1,
        'redirect_uri' => 'https://app.example.com/cb',
        'code_verifier' => $verifier,
        'resource' => 'https://wiki.example.com/lib/plugins/mcp/mcp.php',
    ], $basicForm);
    $assert($tok1['access_token'] === 'stub-jwt-alice', 'RFC 6749 form-encoded Basic Auth succeeds');

    // Replay rejected
    $assertOAuthError(
        fn() => $oauth->exchangeAuthCode([
            'grant_type' => 'authorization_code',
            'code' => $code1,
            'redirect_uri' => 'https://app.example.com/cb',
            'code_verifier' => $verifier,
        ], $basicForm),
        'invalid_grant',
        400,
        'auth code single-use replay rejected'
    );

    // Basic Auth: RFC 7617 raw (unencoded + and %)
    $code2 = $oauth->createAuthCode('alice', $req);
    $basicRaw = 'Basic ' . base64_encode('corp-app:s+e%c/ret=1');
    $tok2 = $oauth->exchangeAuthCode([
        'grant_type' => 'authorization_code',
        'code' => $code2,
        'redirect_uri' => 'https://app.example.com/cb',
        'code_verifier' => $verifier,
    ], $basicRaw);
    $assert($tok2['access_token'] === 'stub-jwt-alice', 'RFC 7617 raw Basic Auth with +/% succeeds');

    // Bad secret rejected with 401
    $code3 = $oauth->createAuthCode('alice', $req);
    $assertOAuthError(
        fn() => $oauth->exchangeAuthCode([
            'grant_type' => 'authorization_code',
            'code' => $code3,
            'redirect_uri' => 'https://app.example.com/cb',
            'code_verifier' => $verifier,
        ], 'Basic ' . base64_encode('corp-app:wrong')),
        'invalid_client',
        401,
        'wrong Basic Auth secret returns 401'
    );

    // 3. DCR lifecycle: read-time 24h expiry, concurrent cleanup on approval, no error redirect
    $dcr = $oauth->registerClient([
        'client_name' => 'Test Agent',
        'redirect_uris' => ['https://agent.example.com/callback'],
    ]);
    $dcrId = $dcr['client_id'];
    $assert($oauth->mayRedirectErrors($dcrId) === false, 'DCR client never redirects errors');
    $dcrReq = $oauth->validateAuthRequest([
        'response_type' => 'code',
        'client_id' => $dcrId,
        'redirect_uri' => 'https://agent.example.com/callback',
        'code_challenge' => $challenge,
        'code_challenge_method' => 'S256',
    ]);
    // Backdate pending client > 24h -> must expire on read and fail approval cleanly
    $pendingFile = "$tmp/clients/" . hash('sha256', $dcrId) . '.json';
    touch($pendingFile, time() - OAuthStorage::PENDING_CLIENT_TTL - 10);
    clearstatcache(true, $pendingFile);
    $assert($storage->getClient($dcrId) === null, 'expired pending DCR client rejected on read');
    $assertOAuthError(
        fn() => $oauth->createAuthCode('alice', $dcrReq),
        'invalid_client',
        400,
        'createAuthCode throws OAuthException if pending client expired before approval'
    );

    // 4. Redirect URI validation edge cases
    foreach ([
        'http://evil.example.com/cb',
        'https://evil.example.com\\@good.example.com/cb',
        'https://user:pass@app.example.com/cb',
        'https://bad_host!.example.com/cb',
        'https://2130706433/cb',
        'https://0x7f000001/cb',
        'javascript:alert(1)',
        'https://app.example.com/cb#frag',
    ] as $badUri) {
        $assertOAuthError(
            fn() => $oauth->registerClient(['redirect_uris' => [$badUri]]),
            'invalid_redirect_uri',
            400,
            "reject invalid redirect_uri: $badUri"
        );
    }
    $loopback = $oauth->registerClient(['redirect_uris' => ['http://[::1]:8080/cb', 'vscode://ext/cb']]);
    $assert(count($loopback['redirect_uris']) === 2, 'accept IPv6 loopback and allowed native scheme');

    // 5. ToolFilter precedence and fail-closed modes
    $ro = new ToolFilter(ToolFilter::MODE_READONLY);
    $assert($ro->isAllowed('core.getPage') && !$ro->isAllowed('core.savePage'), 'readonly mode');
    $nd = new ToolFilter(ToolFilter::MODE_NON_DESTRUCTIVE);
    $assert($nd->isAllowed('core.appendPage') && !$nd->isAllowed('core.login') && !$nd->isAllowed('core.savePage'), 'non_destructive excludes login/savePage');
    $bad = new ToolFilter('typo_mode');
    $assert($bad->getMode() === ToolFilter::MODE_CUSTOM && !$bad->isAllowed('core.getPage'), 'invalid mode fails closed');
    $prec = new ToolFilter(ToolFilter::MODE_READONLY, "core_savePage # allow\nplugin_foo_*", 'plugin_foo_delete');
    $assert($prec->isAllowed('core.savePage') && $prec->isAllowed('plugin.foo.get') && !$prec->isAllowed('plugin.foo.delete'), 'disabled > enabled > mode with comments');

    // 6. Edit summary prefixing
    $helper = new helper_plugin_mcp();
    $assert($helper->formatSummary('', '[MCP]') === '[MCP]', 'empty summary');
    $assert($helper->formatSummary('Fix typo', '[MCP]') === '[MCP] Fix typo', 'normal summary');
    $assert($helper->formatSummary('[mcp] Fix typo', '[MCP]') === '[MCP] Fix typo', 'avoid double prefix');
    $assert($helper->formatSummary('[MCP]extra', '[MCP]') === '[MCP] [MCP]extra', 'respect word boundary');

    // Cleanup temp directory
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $entry) {
        $entry->isDir() ? rmdir($entry->getPathname()) : unlink($entry->getPathname());
    }
    @rmdir($tmp);

    echo "Passed: $passed, Failed: $failed\n";
    exit($failed > 0 ? 1 : 0);
}
