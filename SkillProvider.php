<?php

namespace dokuwiki\plugin\mcp;

use dokuwiki\Remote\RemoteException;

/**
 * Exposes configured DokuWiki pages and namespaces as MCP Agent Skills (SEP-2640)
 *
 * Config entries (one per line or comma-separated):
 * - Page ID (`ai:wiki_guide`) -> single-file skill (`skill://ai/wiki-guide/SKILL.md`).
 * - Namespace (`ai:skills:*` or `ai:skills:`) -> direct pages become skills (with
 *   matching `<page>:*` subpages as supporting files); sub-namespaces containing a
 *   `skill` or start page become multi-file skills.
 */
class SkillProvider
{
    /** SEP-2640 extension identifier and URI conventions */
    public const EXTENSION_ID = 'io.modelcontextprotocol/skills';
    public const SCHEME = 'skill://';
    public const SKILL_FILE = 'SKILL.md';
    public const RESULT_COMPLETE = 'complete';

    /** MIME types per SEP-2640 */
    public const MIME_MARKDOWN = 'text/markdown';
    public const MIME_DIR = 'inode/directory';
    public const MIME_PLAIN = 'text/plain';

    /** Integrity digest format and JSON-RPC error code */
    public const HASH_ALGO = 'sha256';
    public const DIGEST_PREFIX = 'sha256:';
    public const ERR_INVALID_PARAMS = -32602;

    /** Agent Skills / SEP-2640 limits and defaults */
    public const MAX_RESOURCES = 512;
    public const MAX_BYTES = 16777216;
    public const MAX_NAME_LEN = 64;
    public const MAX_DESC_LEN = 1024;
    public const DEFAULT_TTL_MS = 60000;
    public const DEFAULT_PAGE_SIZE = 100;

    private const SUBNS_ENTRY_PAGE = 'skill';
    private const FALLBACK_START = 'start';
    private const FALLBACK_NAME = 'skill';
    private const DESC_ELLIPSIS = '...';

    private const MIME_MAP = [
        'md' => self::MIME_MARKDOWN,
        'markdown' => self::MIME_MARKDOWN,
        'json' => 'application/json',
        'yaml' => 'application/yaml',
        'yml' => 'application/yaml',
        'xml' => 'application/xml',
        'html' => 'text/html',
        'htm' => 'text/html',
        'css' => 'text/css',
        'js' => 'text/javascript',
        'ts' => 'text/typescript',
        'py' => 'text/x-python',
        'sh' => 'text/x-shellscript',
        'php' => 'text/x-php',
        'csv' => 'text/csv',
    ];

    private string $rawConfig;
    private PageStore $store;
    private CacheScope $cacheScope;
    private int $pageSize;

    /**
     * @param string $rawConfig Raw `skill_pages` plugin setting
     * @param PageStore|null $store Storage/ACL backend (defaults to WikiPageStore)
     * @param CacheScope|null $cacheScope Cache visibility (defaults to Private when ACLs are active)
     * @param int $pageSize Maximum entries per paginated response
     */
    public function __construct(
        string $rawConfig = '',
        ?PageStore $store = null,
        ?CacheScope $cacheScope = null,
        int $pageSize = self::DEFAULT_PAGE_SIZE
    ) {
        global $conf;

        $this->rawConfig = $rawConfig;
        $this->store = $store ?? new WikiPageStore();
        $this->cacheScope = $cacheScope ?? (!empty($conf['useacl']) ? CacheScope::Private : CacheScope::Public);
        $this->pageSize = max(1, $pageSize);
    }

    /**
     * Whether any skill pages or namespaces are configured
     */
    public function isConfigured(): bool
    {
        return $this->parseConfig($this->rawConfig) !== [];
    }

    /**
     * Active SEP-2549 cache scope for responses
     */
    public function cacheScope(): CacheScope
    {
        return $this->cacheScope;
    }

    /**
     * Handle MCP `skills/list`
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws RemoteException
     */
    public function listSkills(array $params = []): array
    {
        $catalog = $this->buildCatalog();
        $entries = array_values(array_map(
            static fn(array $skill): array => $skill['entry'],
            $catalog['skills']
        ));

        return $this->paginatedResult('skills', $entries, $params['cursor'] ?? null);
    }

    /**
     * Handle MCP `skills/get`
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws RemoteException
     */
    public function getSkill(array $params): array
    {
        $uri = $this->requireUri($params, 'skill');
        $catalog = $this->buildCatalog();

        if (!isset($catalog['skills'][$uri])) {
            throw new RemoteException(sprintf('Unknown skill URI: %s', $uri), self::ERR_INVALID_PARAMS);
        }

        return [
            'resultType' => self::RESULT_COMPLETE,
            'skill' => $catalog['skills'][$uri]['entry'],
            'ttlMs' => self::DEFAULT_TTL_MS,
            'cacheScope' => $this->cacheScope->value,
        ];
    }

    /**
     * Handle MCP `resources/list`
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws RemoteException
     */
    public function listResources(array $params = []): array
    {
        $catalog = $this->buildCatalog();
        $items = array_values(array_map(
            static fn(array $file): array => $file['metadata'],
            $catalog['files']
        ));

        return $this->paginatedResult('resources', $items, $params['cursor'] ?? null);
    }

    /**
     * Handle MCP `resources/read`
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws RemoteException
     */
    public function readResource(array $params): array
    {
        $uri = $this->requireUri($params, 'resource');
        $catalog = $this->buildCatalog();

        if (!isset($catalog['files'][$uri])) {
            throw new RemoteException(sprintf('Unknown resource URI: %s', $uri), self::ERR_INVALID_PARAMS);
        }

        $file = $catalog['files'][$uri];

        return [
            'resultType' => self::RESULT_COMPLETE,
            'contents' => [
                [
                    'uri' => $file['uri'],
                    'mimeType' => $file['mimeType'],
                    'text' => $file['bytes'],
                ],
            ],
            'ttlMs' => self::DEFAULT_TTL_MS,
            'cacheScope' => $this->cacheScope->value,
        ];
    }

    /**
     * Handle MCP `resources/directory/read` (no trailing slash on URI per SEP-2640)
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     * @throws RemoteException
     */
    public function readDir(array $params): array
    {
        $uri = $this->requireUri($params, 'directory');
        if (str_ends_with($uri, '/')) {
            throw new RemoteException('Directory URI must not end with a slash', self::ERR_INVALID_PARAMS);
        }

        $catalog = $this->buildCatalog();
        if (!isset($catalog['directories'][$uri])) {
            throw new RemoteException(sprintf('Unknown directory URI: %s', $uri), self::ERR_INVALID_PARAMS);
        }

        $children = array_values($catalog['directories'][$uri]);
        usort($children, static fn(array $a, array $b): int => strcmp($a['uri'], $b['uri']));

        return $this->paginatedResult('resources', $children, $params['cursor'] ?? null);
    }

    /**
     * Check whether a string satisfies Agent Skills naming rules (1-64 chars, [a-z0-9-])
     */
    public static function isValidName(string $name): bool
    {
        if ($name === '' || strlen($name) > self::MAX_NAME_LEN) {
            return false;
        }

        return (bool)preg_match('/^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9]))*$/', $name);
    }

    /**
     * Normalize a DokuWiki page name into a valid Agent Skills name (e.g. `Wiki_Guide` -> `wiki-guide`)
     */
    public static function normalizeName(string $raw): string
    {
        $name = strtolower(trim($raw));
        $name = preg_replace('/[^a-z0-9]+/', '-', $name) ?? '';
        $name = trim($name, '-');

        if (strlen($name) > self::MAX_NAME_LEN) {
            $name = rtrim(substr($name, 0, self::MAX_NAME_LEN), '-');
        }

        return $name !== '' ? $name : self::FALLBACK_NAME;
    }

    /**
     * Parse `skill_pages` config into page and namespace entries, stripping `#` comments
     *
     * @return list<array{type: 'page'|'namespace', id: string}>
     */
    public function parseConfig(string $raw): array
    {
        $entries = [];
        $lines = preg_split('/\r\n|\r|\n/', $raw) ?: [];

        foreach ($lines as $line) {
            $hashPos = strpos($line, '#');
            if ($hashPos !== false) {
                $line = substr($line, 0, $hashPos);
            }

            foreach (explode(',', $line) as $token) {
                $parsed = $this->parseToken(trim($token));
                if ($parsed !== null) {
                    $entries[] = $parsed;
                }
            }
        }

        return $entries;
    }

    /**
     * Parse one config token (e.g. `ai:guide` -> page, `ai:skills:*` -> namespace)
     *
     * @return array{type: 'page'|'namespace', id: string}|null
     */
    private function parseToken(string $token): ?array
    {
        if ($token === '') {
            return null;
        }

        $isNamespace = false;
        if (str_ends_with($token, ':*')) {
            $isNamespace = true;
            $token = substr($token, 0, -2);
        } elseif (str_ends_with($token, ':')) {
            $isNamespace = true;
            $token = rtrim($token, ':');
        } elseif ($token === '*') {
            $isNamespace = true;
            $token = '';
        }

        $token = ltrim($token, ':');
        $cleanId = $token === '' ? '' : $this->store->cleanId($token);

        if ($isNamespace) {
            return ['type' => 'namespace', 'id' => $cleanId];
        }

        return $cleanId !== '' ? ['type' => 'page', 'id' => $cleanId] : null;
    }

    /**
     * Build the full catalog of readable skills, files, and directories for the current user
     *
     * @return array{
     *   skills: array<string, array{entry: array<string, mixed>}>,
     *   files: array<string, array{uri: string, mimeType: string, bytes: string, metadata: array<string, mixed>}>,
     *   directories: array<string, array<string, array<string, mixed>>>
     * }
     */
    private function buildCatalog(): array
    {
        $skills = [];
        $files = [];
        $directories = [];

        foreach ($this->discoverDefs() as $def) {
            $built = $this->buildSkill($def);
            if ($built === null) {
                continue;
            }

            $skillUri = $built['entry']['uri'];
            if (isset($skills[$skillUri])) {
                continue;
            }

            $skills[$skillUri] = ['entry' => $built['entry']];
            foreach ($built['files'] as $fileUri => $fileData) {
                $files[$fileUri] = $fileData;
                $this->indexDirs($directories, $fileData);
            }
        }

        return [
            'skills' => $skills,
            'files' => $files,
            'directories' => $directories,
        ];
    }

    /**
     * Resolve configured pages and namespaces into deduplicated skill definitions
     *
     * @return list<array{
     *   mainPage: string,
     *   prefix: list<string>,
     *   defaultName: string,
     *   supporting: array<string, string>
     * }>
     */
    private function discoverDefs(): array
    {
        $defs = [];
        $seen = [];

        foreach ($this->parseConfig($this->rawConfig) as $entry) {
            if ($entry['type'] === 'page') {
                $def = $this->pageDef($entry['id'], $seen);
                if ($def !== null) {
                    $defs[] = $def;
                }
                continue;
            }

            foreach ($this->discoverNamespace($entry['id'], $seen) as $def) {
                $defs[] = $def;
            }
        }

        return $defs;
    }

    /**
     * Build a single-page skill definition if the page exists and passes ACL checks
     *
     * @param string $pageId
     * @param array<string, true> $seen
     * @return array{mainPage: string, prefix: list<string>, defaultName: string, supporting: array<string, string>}|null
     */
    private function pageDef(string $pageId, array &$seen): ?array
    {
        if (isset($seen[$pageId])) {
            return null;
        }
        if (!$this->store->exists($pageId) || !$this->store->canRead($pageId)) {
            return null;
        }

        $segments = explode(':', $pageId);
        $baseName = array_pop($segments);
        $seen[$pageId] = true;

        return [
            'mainPage' => $pageId,
            'prefix' => $segments,
            'defaultName' => $baseName,
            'supporting' => [],
        ];
    }

    /**
     * Discover single-file and multi-file skills inside a DokuWiki namespace
     *
     * Direct pages become skills and absorb matching `<page>:*` subpages as supporting files.
     * Remaining sub-namespaces with a `skill` or start page become multi-file skills.
     *
     * @param string $ns
     * @param array<string, true> $seen
     * @return list<array{mainPage: string, prefix: list<string>, defaultName: string, supporting: array<string, string>}>
     */
    private function discoverNamespace(string $ns, array &$seen): array
    {
        $nsPrefix = $ns === '' ? '' : $ns . ':';
        $nsPrefixLen = strlen($nsPrefix);
        $direct = [];
        $subGroups = [];

        foreach ($this->store->listNamespace($ns) as $pageId) {
            if (!$this->store->exists($pageId) || !$this->store->canRead($pageId)) {
                continue;
            }
            if ($nsPrefix !== '' && !str_starts_with($pageId, $nsPrefix)) {
                continue;
            }

            $rel = substr($pageId, $nsPrefixLen);
            if ($rel === '') {
                continue;
            }

            $parts = explode(':', $rel);
            if (count($parts) === 1) {
                $direct[$parts[0]] = $pageId;
                continue;
            }

            $groupKey = array_shift($parts);
            $subGroups[$groupKey][implode(':', $parts)] = $pageId;
        }

        ksort($direct);
        ksort($subGroups);

        $nsSegments = $ns === '' ? [] : explode(':', $ns);
        $startPage = $this->store->startPage();
        $defs = [];

        foreach ($direct as $baseName => $pageId) {
            if (isset($seen[$pageId])) {
                continue;
            }

            $supporting = [];
            if ($baseName !== $startPage && isset($subGroups[$baseName])) {
                $supporting = $this->mapSupporting($subGroups[$baseName]);
                unset($subGroups[$baseName]);
            }

            $seen[$pageId] = true;
            $defs[] = [
                'mainPage' => $pageId,
                'prefix' => $nsSegments,
                'defaultName' => $baseName,
                'supporting' => $supporting,
            ];
        }

        foreach ($subGroups as $groupName => $relMap) {
            $mainRel = $this->pickEntryPage($relMap, $startPage);
            if ($mainRel === null) {
                continue;
            }

            $mainPage = $relMap[$mainRel];
            if (isset($seen[$mainPage])) {
                continue;
            }

            unset($relMap[$mainRel]);
            $seen[$mainPage] = true;
            $defs[] = [
                'mainPage' => $mainPage,
                'prefix' => $nsSegments,
                'defaultName' => $groupName,
                'supporting' => $this->mapSupporting($relMap),
            ];
        }

        return $defs;
    }

    /**
     * Pick the entry page for a sub-namespace skill (`skill`, configured start page, or `start`)
     *
     * @param array<string, string> $relMap
     * @param string $startPage
     * @return string|null
     */
    private function pickEntryPage(array $relMap, string $startPage): ?string
    {
        if (isset($relMap[self::SUBNS_ENTRY_PAGE])) {
            return self::SUBNS_ENTRY_PAGE;
        }
        if (isset($relMap[$startPage])) {
            return $startPage;
        }
        if ($startPage !== self::FALLBACK_START && isset($relMap[self::FALLBACK_START])) {
            return self::FALLBACK_START;
        }

        return null;
    }

    /**
     * Map relative page IDs (`references:checklist`) to skill paths (`references/checklist.md`)
     *
     * @param array<string, string> $relMap
     * @return array<string, string>
     */
    private function mapSupporting(array $relMap): array
    {
        ksort($relMap);
        $mapped = [];

        foreach ($relMap as $relId => $fullId) {
            $segments = array_values(array_filter(explode(':', $relId), static fn(string $s): bool => $s !== ''));
            if ($segments === []) {
                continue;
            }

            $lastIdx = count($segments) - 1;
            $last = $segments[$lastIdx];

            // Prevent supporting subpages from colliding with the root SKILL.md
            if (count($segments) === 1 && strcasecmp($last, self::SKILL_FILE) === 0) {
                continue;
            }

            if (!preg_match('/\.[a-z0-9]{1,8}$/i', $last)) {
                $segments[$lastIdx] = $last . '.md';
            }

            $relPath = implode('/', $segments);
            if (!isset($mapped[$relPath])) {
                $mapped[$relPath] = $fullId;
            }
        }

        return $mapped;
    }

    /**
     * Build one skill entry with SHA-256 manifest and file payloads, enforcing SEP-2640 limits
     *
     * @param array{mainPage: string, prefix: list<string>, defaultName: string, supporting: array<string, string>} $def
     * @return array{
     *   entry: array<string, mixed>,
     *   files: array<string, array{uri: string, mimeType: string, bytes: string, metadata: array<string, mixed>}>
     * }|null
     */
    private function buildSkill(array $def): ?array
    {
        $rawText = $this->store->read($def['mainPage']);
        if ($rawText === null) {
            return null;
        }

        [$frontmatter, $skillMdBytes] = $this->prepareMarkdown($def['mainPage'], $def['defaultName'], $rawText);
        $skillMdSize = strlen($skillMdBytes);
        if ($skillMdSize > self::MAX_BYTES) {
            return null;
        }

        $skillName = (string)$frontmatter['name'];
        $prefix = $this->cleanPrefix($def['prefix']);
        $rootUri = self::SCHEME . implode('/', [...$prefix, $skillName]);
        $skillUri = $rootUri . '/' . self::SKILL_FILE;

        $manifest = [
            [
                'uri' => $skillUri,
                'digest' => self::DIGEST_PREFIX . hash(self::HASH_ALGO, $skillMdBytes),
                'size' => $skillMdSize,
            ],
        ];

        $files = [
            $skillUri => [
                'uri' => $skillUri,
                'mimeType' => self::MIME_MARKDOWN,
                'bytes' => $skillMdBytes,
                'metadata' => [
                    'uri' => $skillUri,
                    'name' => $skillName,
                    'description' => (string)$frontmatter['description'],
                    'mimeType' => self::MIME_MARKDOWN,
                ],
            ],
        ];

        $totalBytes = $skillMdSize;

        foreach ($def['supporting'] as $relPath => $pageId) {
            if (count($manifest) >= self::MAX_RESOURCES) {
                break;
            }

            $content = $this->store->read($pageId);
            if ($content === null) {
                continue;
            }

            $size = strlen($content);
            if ($totalBytes + $size > self::MAX_BYTES) {
                continue;
            }

            $fileUri = $rootUri . '/' . $relPath;
            $baseName = basename($relPath);
            $mime = $this->mimeFor($baseName);

            $manifest[] = [
                'uri' => $fileUri,
                'digest' => self::DIGEST_PREFIX . hash(self::HASH_ALGO, $content),
                'size' => $size,
            ];

            $files[$fileUri] = [
                'uri' => $fileUri,
                'mimeType' => $mime,
                'bytes' => $content,
                'metadata' => [
                    'uri' => $fileUri,
                    'name' => $baseName,
                    'mimeType' => $mime,
                ],
            ];

            $totalBytes += $size;
        }

        return [
            'entry' => [
                'uri' => $skillUri,
                'frontmatter' => $frontmatter,
                'resources' => $manifest,
            ],
            'files' => $files,
        ];
    }

    /**
     * Prepare valid SKILL.md bytes whose frontmatter matches the manifest entry field-by-field
     *
     * Preserves pages with valid frontmatter byte-for-byte; synthesizes missing name/description
     * for plain DokuWiki pages so hosts pass frontmatter verification.
     *
     * @return array{0: array<string, mixed>, 1: string}
     */
    private function prepareMarkdown(string $pageId, string $defaultName, string $rawText): array
    {
        $parsed = Frontmatter::parse($rawText);
        if ($parsed === null) {
            $fm = [
                'name' => self::normalizeName($defaultName),
                'description' => $this->deriveDesc($pageId, $rawText),
            ];
            $body = ltrim($rawText, "\r\n");
            $sep = $body !== '' ? "\n" : '';

            return [$fm, Frontmatter::render($fm) . $sep . $body];
        }

        $fm = $parsed['frontmatter'];
        $validName = isset($fm['name']) && is_string($fm['name']) && self::isValidName($fm['name']);
        $validDesc = isset($fm['description']) && is_string($fm['description']) && trim($fm['description']) !== '';

        if ($validName && $validDesc) {
            return [$fm, $rawText];
        }

        if (!$validName) {
            $candidate = (isset($fm['name']) && is_string($fm['name']) && trim($fm['name']) !== '')
                ? $fm['name']
                : $defaultName;
            $fm['name'] = self::normalizeName($candidate);
        }

        if (!$validDesc) {
            $fm['description'] = $this->deriveDesc($pageId, $parsed['body']);
        }

        return [$fm, Frontmatter::render($fm) . $parsed['body']];
    }

    /**
     * Index parent and ancestor directories for `resources/directory/read`
     *
     * @param array<string, array<string, array<string, mixed>>> $directories
     * @param array{uri: string, mimeType: string, bytes: string, metadata: array<string, mixed>} $fileData
     */
    private function indexDirs(array &$directories, array $fileData): void
    {
        $uri = $fileData['uri'];
        if (!str_starts_with($uri, self::SCHEME)) {
            return;
        }

        $segments = explode('/', substr($uri, strlen(self::SCHEME)));
        if (count($segments) < 2) {
            return;
        }

        $fileName = array_pop($segments);
        $parentUri = self::SCHEME . implode('/', $segments);

        $directories[$parentUri][$uri] = [
            'uri' => $uri,
            'name' => $fileName,
            'mimeType' => $fileData['mimeType'],
        ];

        while (count($segments) > 1) {
            $dirName = array_pop($segments);
            $dirUri = self::SCHEME . implode('/', [...$segments, $dirName]);
            $ancestorUri = self::SCHEME . implode('/', $segments);

            if (!isset($directories[$dirUri])) {
                $directories[$dirUri] = [];
            }

            $directories[$ancestorUri][$dirUri] = [
                'uri' => $dirUri,
                'name' => $dirName,
                'mimeType' => self::MIME_DIR,
            ];
        }
    }

    /**
     * Normalize organizational URI prefix segments to RFC 3986 safe tokens
     *
     * @param list<string> $segments
     * @return list<string>
     */
    private function cleanPrefix(array $segments): array
    {
        $clean = [];
        foreach ($segments as $seg) {
            $norm = strtolower(trim($seg));
            $norm = preg_replace('/[^a-z0-9._-]+/', '-', $norm) ?? '';
            $norm = trim($norm, '.-');
            if ($norm !== '') {
                $clean[] = $norm;
            }
        }

        return $clean;
    }

    /**
     * Derive a skill description from DokuWiki metadata, first heading, or fallback text
     */
    private function deriveDesc(string $pageId, string $body): string
    {
        $desc = $this->store->description($pageId);

        if ($desc === '' && preg_match('/^\s*={2,6}\s*(.+?)\s*={2,6}\s*$/m', $body, $match)) {
            $desc = trim($match[1]);
        }
        if ($desc === '' && preg_match('/^\s*#{1,6}\s+(.+?)\s*$/m', $body, $match)) {
            $desc = trim($match[1]);
        }
        if ($desc === '') {
            $desc = sprintf('DokuWiki skill from page %s', $pageId);
        }

        $desc = preg_replace('/\s+/', ' ', trim($desc)) ?? $desc;
        if (mb_strlen($desc) > self::MAX_DESC_LEN) {
            $limit = self::MAX_DESC_LEN - strlen(self::DESC_ELLIPSIS);
            $desc = rtrim(mb_substr($desc, 0, $limit)) . self::DESC_ELLIPSIS;
        }

        return $desc;
    }

    /**
     * Build a paginated SEP-2640 result payload with cache hints
     *
     * @param string $field Result array key (`skills` or `resources`)
     * @param list<array<string, mixed>> $items
     * @param mixed $cursor
     * @return array<string, mixed>
     * @throws RemoteException
     */
    private function paginatedResult(string $field, array $items, mixed $cursor): array
    {
        $offset = $this->parseCursor($cursor, count($items));
        $slice = array_slice($items, $offset, $this->pageSize);
        $nextOffset = $offset + count($slice);

        $result = [
            'resultType' => self::RESULT_COMPLETE,
            $field => $slice,
            'ttlMs' => self::DEFAULT_TTL_MS,
            'cacheScope' => $this->cacheScope->value,
        ];

        if ($nextOffset < count($items)) {
            $result['nextCursor'] = (string)$nextOffset;
        }

        return $result;
    }

    /**
     * Validate an opaque offset cursor
     *
     * @throws RemoteException
     */
    private function parseCursor(mixed $cursor, int $total): int
    {
        if ($cursor === null || $cursor === '') {
            return 0;
        }
        if (!is_string($cursor) || !preg_match('/^[0-9]+$/', $cursor)) {
            throw new RemoteException('Invalid pagination cursor', self::ERR_INVALID_PARAMS);
        }

        $offset = (int)$cursor;
        if ($offset > $total) {
            throw new RemoteException('Invalid pagination cursor', self::ERR_INVALID_PARAMS);
        }

        return $offset;
    }

    /**
     * Extract a required non-empty URI string parameter
     *
     * @param array<string, mixed> $params
     * @throws RemoteException
     */
    private function requireUri(array $params, string $kind): string
    {
        $uri = $params['uri'] ?? null;
        if (!is_string($uri) || $uri === '') {
            throw new RemoteException(sprintf('Missing or invalid %s uri parameter', $kind), self::ERR_INVALID_PARAMS);
        }

        return $uri;
    }

    /**
     * Determine MIME type for a supporting skill file name
     */
    private function mimeFor(string $fileName): string
    {
        $ext = strtolower(pathinfo($fileName, PATHINFO_EXTENSION));

        return self::MIME_MAP[$ext] ?? self::MIME_PLAIN;
    }
}
