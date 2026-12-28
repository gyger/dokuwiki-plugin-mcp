<?php

namespace dokuwiki\plugin\mcp;

/**
 * YAML frontmatter parser and serializer for Agent Skills SKILL.md files
 *
 * Supports scalars, booleans, numbers, null, inline/block lists, block
 * scalars (|, >), and nested maps without requiring a PHP YAML extension.
 */
class Frontmatter
{
    private const UTF8_BOM = "\xEF\xBB\xBF";
    private const DELIMITER = '---';
    private const INDENT_STEP = 2;

    /**
     * Extract leading YAML frontmatter and body from a document
     *
     * Example: "---\nname: demo\n---\nBody" -> ['frontmatter' => ['name' => 'demo'], 'body' => 'Body']
     *
     * @param string $content
     * @return array{frontmatter: array<string, mixed>, body: string}|null
     */
    public static function parse(string $content): ?array
    {
        if (str_starts_with($content, self::UTF8_BOM)) {
            $content = substr($content, strlen(self::UTF8_BOM));
        }

        $pattern = '/\A---[ \t]*\r?\n(.*?)\r?\n(?:---|\.\.\.)[ \t]*(?:\r?\n|\z)/s';
        if (!preg_match($pattern, $content, $match)) {
            return null;
        }

        $lines = preg_split('/\r?\n/', $match[1]);
        if ($lines === false) {
            return null;
        }

        $index = 0;

        return [
            'frontmatter' => self::parseMap($lines, $index, 0),
            'body' => substr($content, strlen($match[0])),
        ];
    }

    /**
     * Serialize an associative array into a YAML frontmatter block ending with "---\n"
     *
     * @param array<string, mixed> $frontmatter
     * @return string
     */
    public static function render(array $frontmatter): string
    {
        $lines = [self::DELIMITER];
        self::renderLines($frontmatter, 0, $lines);
        $lines[] = self::DELIMITER;

        return implode("\n", $lines) . "\n";
    }

    /**
     * Parse an indented YAML mapping block
     *
     * @param list<string> $lines
     * @param int $index
     * @param int $minIndent
     * @return array<string, mixed>
     */
    private static function parseMap(array $lines, int &$index, int $minIndent): array
    {
        $result = [];
        $count = count($lines);

        while ($index < $count) {
            $line = $lines[$index];
            $trimmed = trim($line);

            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                $index++;
                continue;
            }

            $indent = strlen($line) - strlen(ltrim($line, ' '));
            if ($indent < $minIndent) {
                break;
            }
            if ($indent > $minIndent) {
                $index++;
                continue;
            }

            if (!preg_match('/^([A-Za-z0-9_.-]+|"[^"]+"|\'[^\']+\')[ \t]*:(.*)$/', $trimmed, $match)) {
                $index++;
                continue;
            }

            $key = self::unquote($match[1]);
            $rest = trim($match[2]);
            $index++;

            if ($rest === '' || str_starts_with($rest, '#')) {
                $result[$key] = self::parseNested($lines, $index, $indent);
                continue;
            }

            if (preg_match('/^([|>])([-+])?$/', $rest, $block)) {
                $result[$key] = self::parseBlock($lines, $index, $indent, $block[1], $block[2] ?? '');
                continue;
            }

            $result[$key] = self::parseScalar($rest);
        }

        return $result;
    }

    /**
     * Parse a nested map or list following a key with no inline value
     *
     * @param list<string> $lines
     * @param int $index
     * @param int $parentIndent
     * @return mixed
     */
    private static function parseNested(array $lines, int &$index, int $parentIndent): mixed
    {
        $nextIdx = self::nextLine($lines, $index);
        if ($nextIdx === null) {
            return null;
        }

        $nextLine = $lines[$nextIdx];
        $nextIndent = strlen($nextLine) - strlen(ltrim($nextLine, ' '));
        if ($nextIndent <= $parentIndent) {
            return null;
        }

        $nextTrimmed = ltrim($nextLine);
        if (str_starts_with($nextTrimmed, '- ') || $nextTrimmed === '-') {
            return self::parseList($lines, $index, $nextIndent);
        }

        return self::parseMap($lines, $index, $nextIndent);
    }

    /**
     * Parse an indented YAML block list (`- item`)
     *
     * @param list<string> $lines
     * @param int $index
     * @param int $listIndent
     * @return list<mixed>
     */
    private static function parseList(array $lines, int &$index, int $listIndent): array
    {
        $items = [];
        $count = count($lines);

        while ($index < $count) {
            $line = $lines[$index];
            $trimmed = trim($line);

            if ($trimmed === '' || str_starts_with($trimmed, '#')) {
                $index++;
                continue;
            }

            $indent = strlen($line) - strlen(ltrim($line, ' '));
            if ($indent !== $listIndent || !preg_match('/^-(?:\s+(.*))?$/', $trimmed, $match)) {
                break;
            }

            $index++;
            $value = isset($match[1]) ? trim($match[1]) : '';
            if ($value !== '') {
                $items[] = self::parseScalar($value);
                continue;
            }

            $items[] = self::parseNested($lines, $index, $listIndent);
        }

        return $items;
    }

    /**
     * Parse a literal (`|`) or folded (`>`) YAML block scalar
     *
     * @param list<string> $lines
     * @param int $index
     * @param int $parentIndent
     * @param string $style
     * @param string $chomp
     * @return string
     */
    private static function parseBlock(
        array $lines,
        int &$index,
        int $parentIndent,
        string $style,
        string $chomp
    ): string {
        $count = count($lines);
        $blockLines = [];
        $blockIndent = null;

        while ($index < $count) {
            $line = $lines[$index];
            if (trim($line) === '') {
                $blockLines[] = '';
                $index++;
                continue;
            }

            $indent = strlen($line) - strlen(ltrim($line, ' '));
            if ($indent <= $parentIndent) {
                break;
            }

            if ($blockIndent === null) {
                $blockIndent = $indent;
            }

            $blockLines[] = substr($line, min($blockIndent, strlen($line)));
            $index++;
        }

        $trailingEmpty = 0;
        while ($blockLines !== [] && end($blockLines) === '') {
            array_pop($blockLines);
            $trailingEmpty++;
        }

        $text = $style === '>' ? self::foldLines($blockLines) : implode("\n", $blockLines);

        if ($chomp === '-') {
            return $text;
        }
        if ($chomp === '+') {
            return $text . "\n" . str_repeat("\n", $trailingEmpty);
        }

        return $text === '' ? '' : $text . "\n";
    }

    /**
     * Join folded block lines with spaces while preserving blank-line paragraph breaks
     *
     * @param list<string> $blockLines
     * @return string
     */
    private static function foldLines(array $blockLines): string
    {
        $text = '';
        $prevEmpty = false;

        foreach ($blockLines as $i => $line) {
            if ($line === '') {
                $text .= "\n";
                $prevEmpty = true;
                continue;
            }

            if ($i > 0 && !$prevEmpty) {
                $text .= ' ';
            }
            $text .= $line;
            $prevEmpty = false;
        }

        return $text;
    }

    /**
     * Find the index of the next non-empty, non-comment line
     *
     * @param list<string> $lines
     * @param int $index
     * @return int|null
     */
    private static function nextLine(array $lines, int $index): ?int
    {
        $count = count($lines);
        for ($i = $index; $i < $count; $i++) {
            $trimmed = trim($lines[$i]);
            if ($trimmed !== '' && !str_starts_with($trimmed, '#')) {
                return $i;
            }
        }

        return null;
    }

    /**
     * Parse a YAML scalar or inline bracket list (e.g. `[a, b]`)
     *
     * @param string $raw
     * @return mixed
     */
    private static function parseScalar(string $raw): mixed
    {
        if (str_starts_with($raw, '[') && str_ends_with($raw, ']')) {
            $inner = trim(substr($raw, 1, -1));
            if ($inner === '') {
                return [];
            }

            return array_map(
                static fn(string $part): mixed => self::parseScalar(trim($part)),
                self::splitInline($inner)
            );
        }

        if (self::isQuoted($raw)) {
            return self::unquote($raw);
        }

        // Strip trailing inline comment preceded by whitespace
        $val = trim(preg_replace('/\s+#.*$/', '', $raw) ?? $raw);
        $lower = strtolower($val);

        if ($lower === 'true') {
            return true;
        }
        if ($lower === 'false') {
            return false;
        }
        if ($lower === 'null' || $val === '~') {
            return null;
        }
        if (preg_match('/^-?(?:0|[1-9][0-9]*)$/', $val)) {
            return (int)$val;
        }
        if (preg_match('/^-?(?:0|[1-9][0-9]*)\.[0-9]+$/', $val)) {
            return (float)$val;
        }

        return $val;
    }

    /**
     * Split a comma-separated inline YAML list while respecting quoted commas
     *
     * @param string $inner
     * @return list<string>
     */
    private static function splitInline(string $inner): array
    {
        $items = [];
        $buf = '';
        $inQuote = null;
        $len = strlen($inner);

        for ($i = 0; $i < $len; $i++) {
            $ch = $inner[$i];
            if ($inQuote !== null) {
                $buf .= $ch;
                if ($ch === '\\' && $inQuote === '"' && $i + 1 < $len) {
                    $buf .= $inner[++$i];
                } elseif ($ch === $inQuote) {
                    $inQuote = null;
                }
                continue;
            }

            if ($ch === '"' || $ch === "'") {
                $inQuote = $ch;
                $buf .= $ch;
                continue;
            }

            if ($ch === ',') {
                $items[] = $buf;
                $buf = '';
                continue;
            }

            $buf .= $ch;
        }

        $items[] = $buf;

        return $items;
    }

    /**
     * Check whether a raw token is wrapped in matching single or double quotes
     *
     * @param string $raw
     * @return bool
     */
    private static function isQuoted(string $raw): bool
    {
        if (strlen($raw) < 2) {
            return false;
        }

        $first = $raw[0];

        return ($first === '"' || $first === "'") && str_ends_with($raw, $first);
    }

    /**
     * Unquote a YAML single- or double-quoted string
     *
     * @param string $raw
     * @return string
     */
    private static function unquote(string $raw): string
    {
        if (!self::isQuoted($raw)) {
            return $raw;
        }

        if ($raw[0] === '"') {
            $decoded = json_decode($raw, true);
            return is_string($decoded) ? $decoded : stripcslashes(substr($raw, 1, -1));
        }

        return str_replace("''", "'", substr($raw, 1, -1));
    }

    /**
     * Recursively serialize a PHP map to YAML lines
     *
     * @param array<string, mixed> $map
     * @param int $indent
     * @param list<string> $lines
     * @return void
     */
    private static function renderLines(array $map, int $indent, array &$lines): void
    {
        $pad = str_repeat(' ', $indent);

        foreach ($map as $key => $value) {
            $keyStr = (string)$key;
            if (!is_array($value)) {
                $lines[] = $pad . $keyStr . ': ' . self::encodeScalar($value);
                continue;
            }

            if ($value === []) {
                $lines[] = $pad . $keyStr . ': []';
                continue;
            }

            if (array_is_list($value)) {
                $lines[] = $pad . $keyStr . ':';
                foreach ($value as $item) {
                    $lines[] = $pad . '  - ' . self::encodeScalar($item);
                }
                continue;
            }

            $lines[] = $pad . $keyStr . ':';
            self::renderLines($value, $indent + self::INDENT_STEP, $lines);
        }
    }

    /**
     * Encode a scalar value as valid YAML
     *
     * @param mixed $value
     * @return string
     */
    private static function encodeScalar(mixed $value): string
    {
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if ($value === null) {
            return 'null';
        }
        if (is_int($value) || is_float($value)) {
            return (string)$value;
        }

        $str = (string)$value;
        if (preg_match('/^[a-z0-9][a-z0-9-]*$/', $str)) {
            return $str;
        }

        return json_encode($str, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '""';
    }
}
