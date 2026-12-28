<?php

/**
 * Default settings for the mcp plugin
 */

$conf['oauth_enabled'] = 1;
$conf['require_oauth'] = 1;
$conf['oauth_allow_dcr'] = 1;
$conf['oauth_clients'] = '';

$conf['tool_mode'] = 'all';
$conf['enabled_tools'] = '';
// administrative and login tools are opt-in: remove an entry to allow them
$conf['disabled_tools'] = 'core_login, core_logoff, plugin_acl_*, plugin_confmanager_*, plugin_extension_*, plugin_usermanager_*';

$conf['change_summary_prefix'] = '[MCP]';
$conf['audit_log'] = 1;

$conf['skill_pages'] = '';
