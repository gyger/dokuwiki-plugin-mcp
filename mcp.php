<?php

use dokuwiki\ErrorHandler;
use dokuwiki\Logger;
use dokuwiki\plugin\mcp\McpServer;

if (!defined('DOKU_INC')) define('DOKU_INC', __DIR__ . '/../../../');

require_once(DOKU_INC . 'inc/init.php');
session_write_close();  //close session

$server = new McpServer();

Logger::debug('MCP Request', [
    'method' => $_SERVER['REQUEST_METHOD'] ?? '',
    'content_length' => (int)($_SERVER['CONTENT_LENGTH'] ?? 0),
    'auth' => $server->authStatus(),
]);

try {
    $result = $server->serve();
} catch (\Throwable $e) {
    ErrorHandler::logException($e);
    $result = $server->returnError($e);
}

header('X-Content-Type-Options: nosniff');

if ($result === null) {
    // a notification has no response, it is only acknowledged with an empty 202
    header_remove('Content-Type');
    ini_set('default_mimetype', '');
    if (http_response_code() === 200) http_status(202);
    $body = '';
} else {
    header('Content-Type: application/json');
    try {
        $body = json_encode($result, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (\Throwable $e) {
        ErrorHandler::logException($e);
        http_status(500);
        $body = json_encode($server->returnError($e), JSON_PRETTY_PRINT | JSON_INVALID_UTF8_SUBSTITUTE) ?: '{}';
    }
}

Logger::debug('MCP Response', ['status' => http_response_code(), 'bytes' => strlen($body)]);
echo $body;
