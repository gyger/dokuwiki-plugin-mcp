<?php

namespace dokuwiki\plugin\mcp;

/**
 * SEP-2549 / SEP-2640 cache visibility scope for MCP responses
 */
enum CacheScope: string
{
    case Public = 'public';
    case Private = 'private';
}
