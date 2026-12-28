<?php

namespace dokuwiki\plugin\mcp;

/**
 * Policy filter restricting which DokuWiki Remote API methods MCP exposes
 *
 * Precedence: disabled_tools > enabled_tools > tool_mode preset.
 * Unknown modes fail closed to MODE_CUSTOM (deny all unless explicitly listed).
 */
class ToolFilter
{
    public const MODE_ALL = 'all';
    public const MODE_NON_DESTRUCTIVE = 'non_destructive';
    public const MODE_READONLY = 'readonly';
    public const MODE_CUSTOM = 'custom';

    protected const VALID_MODES = [
        self::MODE_ALL,
        self::MODE_NON_DESTRUCTIVE,
        self::MODE_READONLY,
        self::MODE_CUSTOM,
    ];

    /** @var string[] Core method names (without `core.`) that only read data */
    public const READ_ONLY = [
        'getAPIVersion', 'getWikiVersion', 'getWikiTitle', 'getWikiTime',
        'whoAmI', 'aclCheck',
        'listPages', 'searchPages', 'getRecentPageChanges',
        'getPage', 'getPageHTML', 'getPageInfo', 'getPageHistory',
        'getPageLinks', 'getPageBackLinks',
        'listMedia', 'getRecentMediaChanges', 'getMedia', 'getMediaInfo',
        'getMediaUsage', 'getMediaHistory',
    ];

    /** @var string[] Additive or reversible core methods (excludes login/logoff) */
    public const NON_DESTRUCTIVE = [
        'appendPage', 'lockPages', 'unlockPages',
    ];

    /** @var string */
    protected $mode;

    /** @var string[] */
    protected $enabledPatterns;

    /** @var string[] */
    protected $disabledPatterns;

    /**
     * @param string $mode Preset mode (invalid values fail closed to MODE_CUSTOM)
     * @param string|string[] $enabledTools
     * @param string|string[] $disabledTools
     */
    public function __construct($mode = self::MODE_ALL, $enabledTools = [], $disabledTools = [])
    {
        $mode = strtolower(trim((string)$mode));
        $this->mode = in_array($mode, self::VALID_MODES, true) ? $mode : self::MODE_CUSTOM;
        $this->enabledPatterns = self::parsePatterns($enabledTools);
        $this->disabledPatterns = self::parsePatterns($disabledTools);
    }

    /**
     * Return true if the Remote API method (dot or underscore form) is allowed
     *
     * @param string $method
     * @return bool
     */
    public function isAllowed($method)
    {
        $method = trim((string)$method);
        if ($method === '') return false;
        if ($this->matchesAny($method, $this->disabledPatterns)) return false;
        if ($this->matchesAny($method, $this->enabledPatterns)) return true;

        return match ($this->mode) {
            self::MODE_ALL => true,
            self::MODE_NON_DESTRUCTIVE => self::isCoreReadOnly($method) || self::isCoreNonDestructive($method),
            self::MODE_READONLY => self::isCoreReadOnly($method),
            default => false,
        };
    }

    /** @return string */
    public function getMode()
    {
        return $this->mode;
    }

    /** @param string $method @return bool */
    public static function isCoreReadOnly($method)
    {
        $dot = self::toDot($method);
        if (!str_starts_with($dot, 'core.')) return false;
        return in_array(substr($dot, 5), self::READ_ONLY, true);
    }

    /** @param string $method @return bool */
    public static function isCoreNonDestructive($method)
    {
        $dot = self::toDot($method);
        if (!str_starts_with($dot, 'core.')) return false;
        return in_array(substr($dot, 5), self::NON_DESTRUCTIVE, true);
    }

    /**
     * Parse comma/newline/whitespace pattern lists, stripping `#` comments
     *
     * @param string|string[] $input
     * @return string[]
     */
    public static function parsePatterns($input)
    {
        $rawItems = is_array($input) ? $input : self::tokenizeString((string)$input);
        $patterns = [];
        foreach ($rawItems as $item) {
            $item = trim((string)$item);
            if ($item === '' || str_starts_with($item, '#')) continue;
            $patterns[] = $item;
        }
        return array_values(array_unique($patterns));
    }

    /**
     * @param string $input
     * @return string[]
     */
    protected static function tokenizeString($input)
    {
        $lines = preg_split('/\r\n|\r|\n/', $input) ?: [];
        $items = [];
        foreach ($lines as $line) {
            $hashPos = strpos($line, '#');
            if ($hashPos !== false) $line = substr($line, 0, $hashPos);
            $line = trim($line);
            if ($line === '') continue;

            foreach (preg_split('/[\s,]+/', $line) ?: [] as $part) {
                if ($part !== '') $items[] = $part;
            }
        }
        return $items;
    }

    /**
     * @param string $method
     * @param string[] $patterns
     * @return bool
     */
    protected function matchesAny($method, array $patterns)
    {
        if ($patterns === []) return false;

        $dotName = self::toDot($method);
        $underscoreName = str_replace('.', '_', $dotName);

        foreach ($patterns as $pattern) {
            $dotPattern = self::toDot($pattern);
            $underscorePattern = str_replace('.', '_', $dotPattern);
            if (
                self::wildcardMatch($pattern, $dotName)
                || self::wildcardMatch($pattern, $underscoreName)
                || self::wildcardMatch($dotPattern, $dotName)
                || self::wildcardMatch($underscorePattern, $underscoreName)
            ) {
                return true;
            }
        }
        return false;
    }

    /** @param string $pattern @param string $subject @return bool */
    protected static function wildcardMatch($pattern, $subject)
    {
        $regex = '/^' . str_replace(['\\*', '\\?'], ['.*', '.'], preg_quote($pattern, '/')) . '$/i';
        return preg_match($regex, $subject) === 1;
    }

    /** @param string $name @return string */
    protected static function toDot($name)
    {
        return str_replace('_', '.', $name);
    }
}
