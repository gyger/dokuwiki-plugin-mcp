<?php

/**
 * Configuration metadata for the mcp plugin
 */

$meta['oauth_enabled'] = ['onoff'];
$meta['require_oauth'] = ['onoff'];
$meta['oauth_allow_dcr'] = ['onoff'];
$meta['oauth_clients'] = [''];

$meta['tool_mode'] = ['multichoice', '_choices' => ['all', 'non_destructive', 'readonly', 'custom']];
$meta['enabled_tools'] = [''];
$meta['disabled_tools'] = [''];

$meta['change_summary_prefix'] = ['string'];
$meta['audit_log'] = ['onoff'];

$meta['skill_pages'] = [''];
