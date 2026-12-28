<?php

namespace dokuwiki\plugin\mcp;

/**
 * Storage and ACL boundary for reading wiki pages as skill files
 */
interface PageStore
{
    public function cleanId(string $id): string;

    public function exists(string $pageId): bool;

    public function canRead(string $pageId): bool;

    public function read(string $pageId): ?string;

    public function description(string $pageId): string;

    /** @return list<string> */
    public function listNamespace(string $namespace): array;

    public function startPage(): string;
}
