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

            public function getInfo(): array
            {
                return ['date' => '2026-12-28'];
            }
        }
    }
}

namespace dokuwiki\Remote {
    if (!class_exists(RemoteException::class)) {
        class RemoteException extends \Exception
        {
        }
    }
    if (!class_exists(JsonRpcServer::class)) {
        class JsonRpcServer
        {
        }
    }
}

namespace {
    require_once __DIR__ . '/../OAuthException.php';
    require_once __DIR__ . '/../OAuthStorage.php';
    require_once __DIR__ . '/../OAuthServer.php';
    require_once __DIR__ . '/../ToolFilter.php';
    require_once __DIR__ . '/../CacheScope.php';
    require_once __DIR__ . '/../Frontmatter.php';
    require_once __DIR__ . '/../PageStore.php';
    require_once __DIR__ . '/../WikiPageStore.php';
    require_once __DIR__ . '/../SkillProvider.php';
    require_once __DIR__ . '/../McpServer.php';
    require_once __DIR__ . '/../helper.php';

    use dokuwiki\plugin\mcp\CacheScope;
    use dokuwiki\plugin\mcp\Frontmatter;
    use dokuwiki\plugin\mcp\McpServer;
    use dokuwiki\plugin\mcp\OAuthException;
    use dokuwiki\plugin\mcp\OAuthServer;
    use dokuwiki\plugin\mcp\OAuthStorage;
    use dokuwiki\plugin\mcp\PageStore;
    use dokuwiki\plugin\mcp\SkillProvider;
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

    // 7. MCP Skills extension (SEP-2640)
    $assertRemoteError = static function (callable $fn, int $code, string $label) use ($assert): void {
        try {
            $fn();
            $assert(false, "$label (expected RemoteException $code)");
        } catch (\dokuwiki\Remote\RemoteException $e) {
            $assert($e->getCode() === $code, "$label (got {$e->getCode()})");
        }
    };

    $fmDoc = "---\nname: code-review\ndescription: \"Review: tests\"\nmetadata:\n  ver: \"2.0\"\ntags: [a, b]\n---\n\n# Body\n";
    $parsed = Frontmatter::parse($fmDoc);
    $assert(
        $parsed !== null
        && $parsed['frontmatter']['name'] === 'code-review'
        && $parsed['frontmatter']['metadata']['ver'] === '2.0'
        && $parsed['frontmatter']['tags'] === ['a', 'b'],
        'Frontmatter parses nested map and inline list'
    );

    $store = new class implements PageStore {
        private array $pages = [
            'ai:guide' => "---\nname: wiki-guide\ndescription: Guide.\nlicense: MIT\n---\n\n# Guide\n",
            'ai:plain_page' => "====== Onboarding ======\nWelcome.\n",
            'ai:secret' => "---\nname: secret\ndescription: Hidden.\n---\nTop secret.\n",
            'team:skills:review' => "---\nname: review\ndescription: Review PRs.\n---\nSee references/check.md\n",
            'team:skills:review:references:check' => "# Check\n",
            'team:skills:review:references:private' => "# Private\n",
            'team:skills:deploy:skill' => "---\nname: deploy\ndescription: Deploy.\n---\nRun scripts/go.sh\n",
            'team:skills:deploy:scripts:go.sh' => "#!/bin/sh\necho ok\n",
        ];
        private array $denied = ['ai:secret' => true, 'team:skills:review:references:private' => true];

        public function cleanId(string $id): string { return strtolower(trim($id, ':')); }
        public function exists(string $pageId): bool { return isset($this->pages[$pageId]); }
        public function canRead(string $pageId): bool { return !isset($this->denied[$pageId]); }
        public function read(string $pageId): ?string { return $this->pages[$pageId] ?? null; }
        public function description(string $pageId): string { return $pageId === 'ai:plain_page' ? 'Team onboarding' : ''; }
        public function listNamespace(string $ns): array {
            return array_values(array_filter(
                array_keys($this->pages),
                static fn(string $id): bool => $ns === '' || str_starts_with($id, $ns . ':')
            ));
        }
        public function startPage(): string { return 'start'; }
    };

    $skillCfg = "ai:guide\nai:plain_page\nai:secret\nteam:skills:*";
    $skills = new SkillProvider($skillCfg, $store, CacheScope::Private);
    $list = $skills->listSkills();
    $byUri = [];
    foreach ($list['skills'] as $entry) {
        $byUri[$entry['uri']] = $entry;
    }

    $assert($list['resultType'] === 'complete' && $list['cacheScope'] === 'private', 'skills/list envelope and cacheScope');
    $assert(count($list['skills']) === 4 && !isset($byUri['skill://ai/secret/SKILL.md']), 'ACL filters denied skill');

    $guideUri = 'skill://ai/wiki-guide/SKILL.md';
    $guideRead = $skills->readResource(['uri' => $guideUri]);
    $guideText = $guideRead['contents'][0]['text'];
    $assert($guideText === $store->read('ai:guide'), 'valid SKILL.md served verbatim');
    $assert(
        $byUri[$guideUri]['resources'][0]['digest'] === 'sha256:' . hash('sha256', $guideText)
        && $byUri[$guideUri]['resources'][0]['size'] === strlen($guideText),
        'manifest digest and byte size match resources/read'
    );

    $plainUri = 'skill://ai/plain-page/SKILL.md';
    $plainText = $skills->readResource(['uri' => $plainUri])['contents'][0]['text'];
    $assert(
        Frontmatter::parse($plainText)['frontmatter'] === $byUri[$plainUri]['frontmatter'],
        'plain wiki page gets matching synthesized frontmatter'
    );

    $reviewUri = 'skill://team/skills/review/SKILL.md';
    $assert(count($byUri[$reviewUri]['resources']) === 2, 'ACL excludes denied supporting file');
    $assert($skills->getSkill(['uri' => $reviewUri])['skill'] === $byUri[$reviewUri], 'skills/get returns matching entry');
    $assert(
        $skills->readResource(['uri' => 'skill://team/skills/deploy/scripts/go.sh'])['contents'][0]['mimeType'] === 'text/x-shellscript',
        'sub-namespace skill preserves .sh extension and MIME type'
    );

    $dir = $skills->readDir(['uri' => 'skill://team/skills/review']);
    $assert(
        count($dir['resources']) === 2 && $dir['resources'][1]['mimeType'] === 'inode/directory',
        'resources/directory/read lists SKILL.md and subdirectory'
    );
    $assertRemoteError(fn() => $skills->getSkill(['uri' => 'skill://ai/secret/SKILL.md']), -32602, 'ACL-denied skills/get returns -32602');
    $assertRemoteError(fn() => $skills->readDir(['uri' => 'skill://team/skills/review/']), -32602, 'trailing slash on directory read returns -32602');

    $paged = new SkillProvider($skillCfg, $store, CacheScope::Public, 2);
    $p1 = $paged->listSkills();
    $p2 = $paged->listSkills(['cursor' => $p1['nextCursor']]);
    $assert(count($p1['skills']) === 2 && count($p2['skills']) === 2 && !isset($p2['nextCursor']), 'skills/list pagination');

    $GLOBALS['conf']['title'] = 'Test Wiki';
    $GLOBALS['INPUT'] = new class {
        public object $server;
        public function __construct() {
            $this->server = new class {
                public function str(string $k): string { return $k === 'REMOTE_USER' ? 'alice' : ''; }
            };
        }
    };
    $testHelper = new class($skills) extends helper_plugin_mcp {
        public function __construct(private SkillProvider $sp) {}
        public function getSkillProvider() { return $this->sp; }
        public function isAuditLogEnabled() { return false; }
    };
    $GLOBALS['__mcp_test_helper'] = $testHelper;
    if (!function_exists('plugin_load')) {
        function plugin_load(string $type, string $name) { return $GLOBALS['__mcp_test_helper']; }
    }

    $mcp = new McpServer();
    $init = $mcp->call('initialize', []);
    $assert(
        ($init['capabilities']['extensions'][SkillProvider::EXTENSION_ID]['directoryRead'] ?? false) === true
        && isset($init['capabilities']['resources']),
        'McpServer initialize advertises resources and skills extension'
    );
    $assert(count($mcp->call('skills/list', [])['skills']) === 4, 'McpServer dispatches skills/list');
    $assert($mcp->call('resources/read', ['uri' => $guideUri])['contents'][0]['text'] === $guideText, 'McpServer dispatches resources/read');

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
