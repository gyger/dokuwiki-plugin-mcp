<?php

use dokuwiki\Extension\Plugin;
use dokuwiki\plugin\mcp\OAuthServer;
use dokuwiki\plugin\mcp\SkillProvider;
use dokuwiki\plugin\mcp\ToolFilter;

/**
 * DokuWiki Plugin mcp (Helper Component)
 *
 * @license GPL 2 http://www.gnu.org/licenses/gpl-2.0.html
 * @author Andreas Gohr <andi@splitbrain.org>
 */
class helper_plugin_mcp extends Plugin
{
    /** @var OAuthServer|null */
    protected $oauthServer = null;

    /** @var ToolFilter|null */
    protected $toolFilter = null;

    /** @var SkillProvider|null */
    protected $skillProvider = null;

    /** @return OAuthServer */
    public function getOAuthServer()
    {
        if ($this->oauthServer === null) {
            $this->oauthServer = new OAuthServer(null, null, (string)$this->getConf('oauth_clients', ''));
        }
        return $this->oauthServer;
    }

    /** @return ToolFilter */
    public function getToolFilter()
    {
        if ($this->toolFilter === null) {
            $this->toolFilter = new ToolFilter(
                (string)$this->getConf('tool_mode', ToolFilter::MODE_ALL),
                (string)$this->getConf('enabled_tools', ''),
                (string)$this->getConf('disabled_tools', '')
            );
        }
        return $this->toolFilter;
    }

    /** @return SkillProvider */
    public function getSkillProvider()
    {
        if ($this->skillProvider === null) {
            $this->skillProvider = new SkillProvider((string)$this->getConf('skill_pages', ''));
        }
        return $this->skillProvider;
    }

    /** @return bool */
    public function isOAuthEnabled()
    {
        return (bool)$this->getConf('oauth_enabled', 1);
    }

    /**
     * Evaluated independently of oauth_enabled so disabling OAuth never fails open
     *
     * @return bool
     */
    public function isOAuthRequired()
    {
        return (bool)$this->getConf('require_oauth', 1);
    }

    /** @return bool */
    public function isDcrAllowed()
    {
        return $this->isOAuthEnabled() && (bool)$this->getConf('oauth_allow_dcr', 1);
    }

    /** @return string */
    public function getSummaryPrefix()
    {
        return trim((string)$this->getConf('change_summary_prefix', '[MCP]'));
    }

    /** @return bool */
    public function isAuditLogEnabled()
    {
        return (bool)$this->getConf('audit_log', 1);
    }

    /**
     * Prefix an MCP page edit summary without double-prefixing (e.g. `[MCP] Fixed typo`)
     *
     * @param string $summary
     * @param string|null $prefix
     * @return string
     */
    public function formatSummary($summary, $prefix = null)
    {
        $prefix = $prefix !== null ? trim($prefix) : $this->getSummaryPrefix();
        $summary = trim((string)$summary);

        if ($prefix === '') return $summary;
        if ($summary === '') return $prefix;

        $prefixLen = strlen($prefix);
        if (
            strncasecmp($summary, $prefix, $prefixLen) === 0
            && (strlen($summary) === $prefixLen || ctype_space($summary[$prefixLen]))
        ) {
            return $prefix . substr($summary, $prefixLen);
        }

        return $prefix . ' ' . $summary;
    }
}
