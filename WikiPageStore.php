<?php

namespace dokuwiki\plugin\mcp;

/**
 * DokuWiki-backed PageStore enforcing AUTH_READ ACLs on every page lookup
 */
class WikiPageStore implements PageStore
{
    private const DEFAULT_AUTH_READ = 1;
    private const DEFAULT_START_PAGE = 'start';

    public function cleanId(string $id): string
    {
        if (function_exists('cleanID')) {
            return cleanID($id);
        }

        $id = strtolower(trim($id, ':'));
        $id = preg_replace('/[^a-z0-9:._-]+/', '_', $id) ?? '';
        $id = preg_replace('/:+/', ':', $id) ?? '';

        return trim($id, ':');
    }

    public function exists(string $pageId): bool
    {
        return function_exists('page_exists') && page_exists($pageId);
    }

    public function canRead(string $pageId): bool
    {
        if (!function_exists('auth_quickaclcheck')) {
            return false;
        }

        $required = defined('AUTH_READ') ? AUTH_READ : self::DEFAULT_AUTH_READ;

        return auth_quickaclcheck($pageId) >= $required;
    }

    public function read(string $pageId): ?string
    {
        if (!function_exists('rawWiki')) {
            return null;
        }

        $text = rawWiki($pageId);

        return is_string($text) ? $text : null;
    }

    public function description(string $pageId): string
    {
        if (function_exists('p_get_metadata')) {
            $desc = p_get_metadata($pageId, 'description');
            if (is_array($desc) && !empty($desc['abstract']) && is_string($desc['abstract'])) {
                return trim($desc['abstract']);
            }

            $title = p_get_metadata($pageId, 'title');
            if (is_string($title) && trim($title) !== '') {
                return trim($title);
            }
        }

        if (function_exists('p_get_first_heading')) {
            $heading = p_get_first_heading($pageId);
            if (is_string($heading) && trim($heading) !== '') {
                return trim($heading);
            }
        }

        return '';
    }

    public function listNamespace(string $namespace): array
    {
        global $conf;

        if (!function_exists('search') || !function_exists('search_allpages') || empty($conf['datadir'])) {
            return [];
        }

        $dir = str_replace(':', '/', $namespace);
        $data = [];
        search($data, $conf['datadir'], 'search_allpages', ['skipacl' => false], $dir);

        $ids = [];
        foreach ($data as $item) {
            if (isset($item['id']) && is_string($item['id']) && $item['id'] !== '') {
                $ids[] = $item['id'];
            }
        }

        return $ids;
    }

    public function startPage(): string
    {
        global $conf;

        if (!empty($conf['start']) && is_string($conf['start'])) {
            return $conf['start'];
        }

        return self::DEFAULT_START_PAGE;
    }
}
