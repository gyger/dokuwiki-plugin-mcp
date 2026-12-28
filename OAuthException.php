<?php

namespace dokuwiki\plugin\mcp;

/**
 * OAuth 2.1 protocol error with HTTP status and redirect flag
 */
class OAuthException extends \RuntimeException
{
    /** @var string Standard OAuth error code (RFC 6749 / RFC 7591) */
    protected $oauthError;

    /** @var int HTTP status code for JSON error responses */
    protected $httpStatus;

    /** @var bool Whether this error may redirect back to a validated redirect_uri */
    protected $canRedirect;

    /** @var string|null Validated redirect_uri when redirecting is permitted */
    protected $redirectUri;

    /**
     * @param string $oauthError
     * @param string $description
     * @param int $httpStatus
     * @param bool $canRedirect
     * @param string|null $redirectUri
     * @param \Throwable|null $previous
     */
    public function __construct(
        $oauthError,
        $description = '',
        $httpStatus = 400,
        $canRedirect = false,
        $redirectUri = null,
        ?\Throwable $previous = null
    ) {
        parent::__construct($description !== '' ? $description : $oauthError, $httpStatus, $previous);
        $this->oauthError = $oauthError;
        $this->httpStatus = $httpStatus;
        $this->canRedirect = $canRedirect;
        $this->redirectUri = $redirectUri;
    }

    /** @return string */
    public function getOAuthError()
    {
        return $this->oauthError;
    }

    /** @return int */
    public function getHttpStatus()
    {
        return $this->httpStatus;
    }

    /** @return bool */
    public function canRedirect()
    {
        return $this->canRedirect;
    }

    /** @return string|null */
    public function getRedirectUri()
    {
        return $this->canRedirect ? $this->redirectUri : null;
    }

    /**
     * Format as RFC 6749 error payload
     *
     * @return array
     */
    public function toArray()
    {
        $payload = ['error' => $this->oauthError];
        if ($this->getMessage() !== '' && $this->getMessage() !== $this->oauthError) {
            $payload['error_description'] = $this->getMessage();
        }
        return $payload;
    }
}
