<?php

/**
 * English configuration labels for the mcp plugin
 */

$lang['oauth_enabled'] = 'Enable OAuth 2.1 endpoints and metadata discovery for MCP clients.';
$lang['require_oauth'] = 'Require authentication on all MCP requests (returns HTTP 401 with WWW-Authenticate resource_metadata). If disabled, anonymous visitors can call MCP tools permitted for @ALL by your ACLs, including writing pages where anonymous writes are allowed.';
$lang['oauth_allow_dcr'] = 'Allow RFC 7591 Dynamic Client Registration. Disable to permit only pre-registered clients.';
$lang['oauth_clients'] = 'Pre-registered OAuth clients (one per line). Format: <code>client_id | client_secret | redirect_uri1,redirect_uri2 | Client Name</code> (leave secret empty for public clients).';

$lang['tool_mode'] = 'Available MCP tools preset (DokuWiki ACLs always apply).';
$lang['tool_mode_o_all'] = 'All tools (read and write)';
$lang['tool_mode_o_non_destructive'] = 'Read-only and non-destructive tools';
$lang['tool_mode_o_readonly'] = 'Read-only tools only';
$lang['tool_mode_o_custom'] = 'Custom (only tools in "Explicitly enabled tools")';
$lang['enabled_tools'] = 'Explicitly enabled tools (comma or newline separated; supports <code>core_savePage</code>, <code>core.savePage</code>, and wildcards like <code>plugin_struct_*</code>). Overrides preset.';
$lang['disabled_tools'] = 'Explicitly disabled tools (supports wildcards like <code>core_delete*</code>). Always wins over preset and enabled tools. Blocks login and admin tools by default.';

$lang['change_summary_prefix'] = 'Prefix added to wiki page edit summaries made via MCP (e.g. <code>[MCP]</code>). Leave empty to disable.';
$lang['audit_log'] = 'Log MCP tool calls to DokuWiki\'s daily <code>mcp</code> log (Admin -> Log Viewer).';

$lang['skill_pages'] = 'Wiki pages or namespaces exposed as MCP Agent Skills (<code>io.modelcontextprotocol/skills</code>). One per line or comma-separated: page ID (e.g. <code>ai:wiki_guide</code>) or namespace (e.g. <code>ai:skills:*</code>). DokuWiki read ACLs always apply.';
