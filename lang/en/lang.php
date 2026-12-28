<?php

/**
 * English UI strings for the mcp plugin OAuth consent screen
 */

$lang['oauth_title'] = 'Authorize MCP Access';
$lang['oauth_intro'] = '%s requests permission to access %s via MCP on your behalf.';
$lang['oauth_label_user'] = 'DokuWiki User';
$lang['oauth_label_client'] = 'Client Application';
$lang['oauth_label_redirect'] = 'Redirect Destination';
$lang['oauth_label_scope'] = 'Requested Scope';
$lang['oauth_permissions_notice'] = 'This client receives your personal DokuWiki API token, which does not expire and grants your account\'s wiki permissions. Regenerate your API token in your user profile to revoke all clients.';
$lang['oauth_admin_warning'] = 'You are logged in as an administrator. The client will inherit your administrative permissions. Consider using a regular account instead.';
$lang['oauth_dcr_unverified_notice'] = 'This client registered dynamically and was not pre-configured by an administrator. Verify its name and redirect destination before authorizing.';
$lang['oauth_btn_approve'] = 'Authorize';
$lang['oauth_btn_deny'] = 'Deny';

$lang['oauth_login_required'] = 'Log in to your DokuWiki account to authorize MCP access.';
$lang['oauth_disabled'] = 'OAuth authentication for MCP is disabled.';
$lang['oauth_no_acl'] = 'Access control is disabled on this wiki, so there is no user account to authorize.';
$lang['oauth_no_api_access'] = 'Your account is not permitted to use the Remote API.';
$lang['oauth_invalid_request'] = 'Invalid OAuth authorization request.';
