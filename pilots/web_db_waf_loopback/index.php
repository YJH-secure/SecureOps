<?php
// Isolated lab candidate. No installation or schema mutation in this endpoint.
declare(strict_types=1);
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');

function reply(int $code, array $body): void {
    http_response_code($code);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
    header('Allow: GET');
    reply(405, ['component' => 'web-pilot', 'outcome' => 'method_not_allowed']);
}
$mode = $_GET['mode'] ?? 'health';
if (!is_string($mode)) {
    reply(400, ['component' => 'web-pilot', 'outcome' => 'invalid_mode']);
}
// A WAF marker is deliberately not blocked by this application.
// A 403 must come from the reviewed WAF rule and its matching audit record.
if ($mode === 'health') {
    reply(200, ['component' => 'web-pilot', 'outcome' => 'ready',
        'scope' => 'isolated-lab', 'database_checked' => false]);
}
if ($mode !== 'db') {
    reply(404, ['component' => 'web-pilot', 'outcome' => 'unknown_mode']);
}
try {
    $path = '/etc/secureops-webpilot/db.json';
    if (!is_file($path) || is_link($path)) {
        throw new RuntimeException('missing_private_config');
    }
    $raw = file_get_contents($path);
    if ($raw === false || strlen($raw) > 8192) {
        throw new RuntimeException('invalid_private_config');
    }
    $cfg = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($cfg) || ($cfg['account'] ?? null) !== 'secureops_web_ro' ||
        !is_string($cfg['password'] ?? null) || $cfg['password'] === '') {
        throw new RuntimeException('incomplete_private_config');
    }
    // This candidate supports only a local socket. It proves no DMZ->INT path.
    $sock = $cfg['socket'] ?? null;
    if (!is_string($sock) || !preg_match('~^/[A-Za-z0-9_./-]+$~D', $sock) ||
        strpos($sock, '..') !== false || !file_exists($sock)) {
        throw new RuntimeException('unconfirmed_socket');
    }
    $pdo = new PDO('mysql:unix_socket=' . $sock . ';dbname=secureops_web_demo;charset=utf8mb4',
        $cfg['account'], $cfg['password'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_TIMEOUT => 3]);
    $rows = $pdo->query('SELECT marker FROM secureops_web_demo.probe_status WHERE id = 1')->fetchAll(PDO::FETCH_COLUMN);
    if ($rows !== ['secureops-db-read-v1']) {
        throw new RuntimeException('unexpected_fixture');
    }
    reply(200, ['component' => 'web-pilot', 'outcome' => 'db_read_verified',
        'transport' => 'local_unix_socket', 'rows' => 1, 'remote_network_verified' => false]);
} catch (Throwable $e) {
    // Do not expose DSNs, database credentials, paths or SQL error text.
    error_log('secureops-web-pilot: db probe failed; type=' . get_class($e));
    reply(503, ['component' => 'web-pilot', 'outcome' => 'db_unavailable']);
}
