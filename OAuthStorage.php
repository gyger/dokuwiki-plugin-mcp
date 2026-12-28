<?php

namespace dokuwiki\plugin\mcp;

/**
 * File-backed storage for OAuth clients and single-use authorization codes
 *
 * Anonymous registrations stay in the pending directory (capped and expiring)
 * until a user approves them, moving them into `approved/` so registration
 * floods cannot displace trusted clients.
 */
class OAuthStorage
{
    /** @var int Default authorization code lifetime in seconds */
    public const DEFAULT_CODE_TTL = 120;

    /** @var int Maximum number of unapproved dynamically registered clients */
    public const MAX_PENDING_CLIENTS = 500;

    /** @var int Lifetime in seconds of unapproved dynamically registered clients */
    public const PENDING_CLIENT_TTL = 86400;

    /** @var int Maximum number of concurrent pending authorization codes */
    public const MAX_CODES = 1000;

    /** @var string */
    protected $clientDir;

    /** @var string */
    protected $approvedDir;

    /** @var string */
    protected $codeDir;

    /** @var int */
    protected $codeTtl;

    /**
     * @param string|null $clientDir Directory for registered clients (defaults to metadir)
     * @param string|null $codeDir Directory for temporary auth codes (defaults to tmpdir)
     * @param int $codeTtl Authorization code lifetime in seconds
     */
    public function __construct($clientDir = null, $codeDir = null, $codeTtl = self::DEFAULT_CODE_TTL)
    {
        global $conf;

        if ($clientDir === null) {
            if (empty($conf['metadir']) || !is_string($conf['metadir'])) {
                throw new \RuntimeException('DokuWiki metadir is not configured');
            }
            $clientDir = $conf['metadir'] . '/mcp_oauth/clients';
        }

        if ($codeDir === null) {
            if (empty($conf['tmpdir']) || !is_string($conf['tmpdir'])) {
                throw new \RuntimeException('DokuWiki tmpdir is not configured');
            }
            $codeDir = $conf['tmpdir'] . '/mcp_oauth/codes';
        }

        $this->clientDir = rtrim($clientDir, '/');
        $this->approvedDir = $this->clientDir . '/approved';
        $this->codeDir = rtrim($codeDir, '/');
        $this->codeTtl = $codeTtl;
    }

    /**
     * Save a newly registered client in the pending directory
     *
     * @param array $client
     * @return void
     */
    public function saveClient(array $client)
    {
        if (empty($client['client_id']) || !is_string($client['client_id'])) {
            throw new \InvalidArgumentException('Client record requires string client_id');
        }

        $this->ensureDir($this->clientDir);
        $this->prunePendingClients();
        $this->writeJson($this->clientPath($client['client_id']), $client);
    }

    /**
     * Look up a client by ID, deleting expired pending entries immediately
     *
     * @param string $clientId
     * @return array|null
     */
    public function getClient($clientId)
    {
        if ($clientId === '') return null;

        // check pending before approved so a concurrent approval is still found
        $data = $this->readPending($this->clientPath($clientId))
            ?? $this->readJson($this->approvedPath($clientId));
        if ($data === null || ($data['client_id'] ?? '') !== $clientId) return null;

        return $data;
    }

    /**
     * Promote a pending client to `approved/` once a user consents
     *
     * Returns false if the pending entry expired or was pruned before approval.
     *
     * @param string $clientId
     * @return bool
     */
    public function approveClient($clientId)
    {
        if ($clientId === '') return false;

        $approved = $this->approvedPath($clientId);
        if (is_file($approved)) return true;

        $pending = $this->clientPath($clientId);
        if ($this->readPending($pending) === null) {
            return is_file($approved);
        }

        $this->ensureDir($this->approvedDir);
        if (@rename($pending, $approved)) return true;
        if (is_file($approved)) return true;
        if (!is_file($pending)) return false;

        throw new \RuntimeException('Failed to approve OAuth client');
    }

    /**
     * Store a short-lived authorization code record
     *
     * @param string $code
     * @param array $data
     * @return void
     */
    public function saveAuthCode($code, array $data)
    {
        $this->ensureDir($this->codeDir);
        $this->purgeExpiredCodes();
        $this->pruneExcessCodes();

        $now = time();
        $data['created_at'] = $data['created_at'] ?? $now;
        $data['expires_at'] = $data['expires_at'] ?? ($now + $this->codeTtl);

        $this->writeJson($this->codePath($code), $data);
    }

    /**
     * Atomically claim and delete a single-use authorization code
     *
     * @param string $code
     * @return array|null
     */
    public function consumeAuthCode($code)
    {
        if ($code === '') return null;

        $file = $this->codePath($code);
        if (!is_file($file)) return null;

        // atomic rename prevents concurrent double-redemption
        $claimed = $file . '.claimed.' . bin2hex(random_bytes(8));
        if (!@rename($file, $claimed)) return null;

        $data = $this->readJson($claimed);
        @unlink($claimed);
        if ($data === null) return null;

        $expiresAt = (int)($data['expires_at'] ?? 0);
        if ($expiresAt <= 0 || $expiresAt < time()) return null;

        return $data;
    }

    /**
     * Remove expired auth code files and orphaned `.claimed.*` files
     *
     * @return void
     */
    public function purgeExpiredCodes()
    {
        if (!is_dir($this->codeDir)) return;

        $cutoff = time() - max($this->codeTtl, 0) - 60;
        foreach (['/*.json', '/*.claimed.*'] as $pattern) {
            $files = glob($this->codeDir . $pattern);
            if ($files === false) continue;

            foreach ($files as $file) {
                $mtime = @filemtime($file);
                if ($mtime !== false && $mtime < $cutoff) @unlink($file);
            }
        }
    }

    /**
     * Read a pending client file, deleting it if older than PENDING_CLIENT_TTL
     *
     * @param string $pendingPath
     * @return array|null
     */
    protected function readPending($pendingPath)
    {
        if (!is_file($pendingPath)) return null;

        $cutoff = time() - self::PENDING_CLIENT_TTL;
        $mtime = @filemtime($pendingPath);
        if ($mtime !== false && $mtime < $cutoff) {
            @unlink($pendingPath);
            return null;
        }

        $data = $this->readJson($pendingPath);
        if ($data === null) return null;

        $issuedAt = $data['client_id_issued_at'] ?? null;
        if (is_int($issuedAt) && $issuedAt < $cutoff) {
            @unlink($pendingPath);
            return null;
        }

        return $data;
    }

    /**
     * Prune expired and excess pending client files under a directory lock
     *
     * @return void
     */
    protected function prunePendingClients()
    {
        $this->withDirLock($this->clientDir, function () {
            $files = glob($this->clientDir . '/*.json');
            if ($files === false) return;

            $cutoff = time() - self::PENDING_CLIENT_TTL;
            foreach ($files as $i => $file) {
                $mtime = @filemtime($file);
                if ($mtime !== false && $mtime < $cutoff) {
                    @unlink($file);
                    unset($files[$i]);
                }
            }

            if (count($files) < self::MAX_PENDING_CLIENTS) return;

            usort($files, static fn($a, $b) => (@filemtime($a) ?: 0) <=> (@filemtime($b) ?: 0));
            $excess = count($files) - self::MAX_PENDING_CLIENTS + 1;
            for ($i = 0; $i < $excess; $i++) {
                @unlink($files[$i]);
            }
        });
    }

    /**
     * Keep pending authorization codes bounded
     *
     * @return void
     */
    protected function pruneExcessCodes()
    {
        $files = glob($this->codeDir . '/*.json');
        if ($files === false || count($files) < self::MAX_CODES) return;

        usort($files, static fn($a, $b) => (@filemtime($a) ?: 0) <=> (@filemtime($b) ?: 0));
        $excess = count($files) - self::MAX_CODES + 1;
        for ($i = 0; $i < $excess; $i++) {
            @unlink($files[$i]);
        }
    }

    /**
     * Run a callback under an exclusive directory lock
     *
     * @param string $dir
     * @param callable $callback
     * @return void
     */
    protected function withDirLock($dir, callable $callback)
    {
        $fh = @fopen($dir . '/.prune.lock', 'c');
        if ($fh === false) {
            $callback();
            return;
        }

        try {
            if (@flock($fh, LOCK_EX)) {
                try {
                    $callback();
                } finally {
                    @flock($fh, LOCK_UN);
                }
            }
        } finally {
            @fclose($fh);
        }
    }

    /** @param string $clientId @return string */
    protected function clientPath($clientId)
    {
        return $this->clientDir . '/' . hash('sha256', $clientId) . '.json';
    }

    /** @param string $clientId @return string */
    protected function approvedPath($clientId)
    {
        return $this->approvedDir . '/' . hash('sha256', $clientId) . '.json';
    }

    /** @param string $code @return string */
    protected function codePath($code)
    {
        return $this->codeDir . '/' . hash('sha256', $code) . '.json';
    }

    /**
     * Ensure storage directory exists and blocks Apache web access
     *
     * @param string $dir
     * @return void
     */
    protected function ensureDir($dir)
    {
        if (!is_dir($dir)) {
            if (!@mkdir($dir, 0700, true) && !is_dir($dir)) {
                throw new \RuntimeException('Failed to create OAuth storage directory');
            }
            @chmod($dir, 0700);
        }

        $htaccess = $dir . '/.htaccess';
        if (!is_file($htaccess)) {
            @file_put_contents(
                $htaccess,
                "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n" .
                "<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n"
            );
        }
    }

    /**
     * Atomically write JSON with 0600 permissions
     *
     * @param string $path
     * @param array $data
     * @return void
     */
    protected function writeJson($path, array $data)
    {
        $json = json_encode($data, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
        $tmp = $path . '.tmp.' . bin2hex(random_bytes(8));

        if (@file_put_contents($tmp, $json, LOCK_EX) === false) {
            throw new \RuntimeException('Failed to write OAuth storage file');
        }
        @chmod($tmp, 0600);

        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            throw new \RuntimeException('Failed to commit OAuth storage file');
        }
    }

    /**
     * @param string $path
     * @return array|null
     */
    protected function readJson($path)
    {
        if (!is_file($path)) return null;

        $content = @file_get_contents($path);
        if ($content === false || $content === '') return null;

        try {
            $data = json_decode($content, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }

        return is_array($data) ? $data : null;
    }
}
