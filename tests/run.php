<?php

require_once dirname(__DIR__) . '/src/agc_external_login_webhook.php';
require_once dirname(__DIR__) . '/examples/php-policy-service/src/PolicyRequestVerifier.php';

$testCount = 0;
$failures = array();

function test_assert($condition, $message)
{
    global $testCount, $failures;
    $testCount++;
    if (!$condition) {
        $failures[] = $message;
    }
}

function test_same($expected, $actual, $message)
{
    test_assert($expected === $actual, $message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')');
}

function test_contains($needle, $haystack, $message)
{
    test_assert(strpos((string)$haystack, (string)$needle) !== false, $message);
}

function webhook_test_config($overrides = array())
{
    return array_merge(array(
        'enabled' => 1,
        'url' => 'https://policy.example.test/authorize',
        'secret' => str_repeat('test-secret-', 4),
        'connect_timeout' => 2,
        'timeout' => 3,
        'fail_open' => 0,
        'enforcement_mode' => 'ENFORCE',
    ), $overrides);
}

function webhook_test_context()
{
    return array(
        'user' => 'agent_01',
        'client_ip' => '198.51.100.10',
        'campaign' => 'DEMO',
        'phone_login' => '1001',
        'server_ip' => '192.0.2.20',
        'password' => 'must-never-be-sent',
    );
}

function signed_policy_request($payload, $secret, $timestamp)
{
    $body = json_encode($payload);
    return array(
        $body,
        'sha256=' . hash_hmac('sha256', $timestamp . '.' . $body, $secret),
    );
}

$transportCalled = false;
$disabled = vicidial_external_login_webhook_authorize(
    webhook_test_config(array('enabled' => 0)),
    webhook_test_context(),
    function () use (&$transportCalled) {
        $transportCalled = true;
        return array('ok' => 0, 'error' => 'unexpected call');
    }
);
test_same(true, $disabled['allow'], 'Disabled hooks preserve native login behavior');
test_same('disabled', $disabled['code'], 'Disabled hooks return a stable code');
test_same(false, $transportCalled, 'Disabled hooks do not call the network transport');

$databaseConfig = vicidial_external_login_webhook_config_from_database_row(
    webhook_test_config(),
    array(
        'enabled' => '1',
        'webhook_url' => 'https://policy.example.test/from-db',
        'webhook_secret' => str_repeat('d', 48),
        'connect_timeout' => '4',
        'request_timeout' => '7',
        'fail_open' => '1',
        'enforcement_mode' => 'invalid',
    )
);
test_same('https://policy.example.test/from-db', $databaseConfig['url'], 'Database URL overrides local defaults');
test_same(4, $databaseConfig['connect_timeout'], 'Database connect timeout is normalized to an integer');
test_same('ADVISORY', $databaseConfig['enforcement_mode'], 'Invalid database policy modes fall back to Advisory');

$capture = array();
$allowConfig = webhook_test_config();
$allow = vicidial_external_login_webhook_authorize(
    $allowConfig,
    webhook_test_context(),
    function ($url, $body, $headers, $connectTimeout, $timeout) use (&$capture) {
        $capture = compact('url', 'body', 'headers', 'connectTimeout', 'timeout');
        return array('ok' => 1, 'status' => 200, 'body' => json_encode(array(
            'allow' => true,
            'code' => 'policy_allow',
            'message' => '',
        )));
    }
);
test_same(true, $allow['allow'], 'A valid allow response authorizes login');
test_same('policy_allow', $allow['code'], 'A valid response code is preserved');
test_same('https://policy.example.test/authorize', $capture['url'], 'Configured HTTPS endpoint is used');
test_same(2, $capture['connectTimeout'], 'Configured connect timeout is passed to transport');
test_same(3, $capture['timeout'], 'Configured request timeout is passed to transport');
$capturedPayload = json_decode($capture['body'], true);
test_same('agent_login_authorization', $capturedPayload['event'], 'Payload contains the expected event');
test_same('agent_01', $capturedPayload['user'], 'Payload contains the agent identifier');
test_assert(!array_key_exists('password', $capturedPayload), 'Agent passwords are never included in the webhook payload');
test_assert((bool)preg_match('/^[a-f0-9]{40}$/', $capturedPayload['request_id']), 'Request IDs are 40 hexadecimal characters');
$headerMap = array();
foreach ($capture['headers'] as $header) {
    $parts = explode(': ', $header, 2);
    $headerMap[$parts[0]] = isset($parts[1]) ? $parts[1] : '';
}
$expectedSignature = 'sha256=' . hash_hmac('sha256', $headerMap['X-VICIdial-Timestamp'] . '.' . $capture['body'], $allowConfig['secret']);
test_same($expectedSignature, $headerMap['X-VICIdial-Signature'], 'Request signature covers timestamp and exact body');

$shortSecretOpen = vicidial_external_login_webhook_authorize(
    webhook_test_config(array('secret' => 'too-short', 'fail_open' => 1)),
    webhook_test_context()
);
test_same(true, $shortSecretOpen['allow'], 'Invalid configuration follows fail-open when selected');
test_same('webhook_unavailable', $shortSecretOpen['code'], 'Invalid configuration uses the unavailable code');

$shortSecretClosed = vicidial_external_login_webhook_authorize(
    webhook_test_config(array('secret' => 'too-short', 'fail_open' => 0)),
    webhook_test_context()
);
test_same(false, $shortSecretClosed['allow'], 'Invalid configuration follows fail-closed when selected');

$credentialUrl = vicidial_external_login_webhook_authorize(
    webhook_test_config(array('url' => 'https://name:password@policy.example.test/authorize')),
    webhook_test_context()
);
test_same(false, $credentialUrl['allow'], 'Endpoint URLs with embedded credentials are rejected');

$unavailable = vicidial_external_login_webhook_authorize(
    webhook_test_config(),
    webhook_test_context(),
    function () {
        return array('ok' => 0, 'error' => "connection refused\r\nforged log line");
    }
);
test_same(false, $unavailable['allow'], 'Transport failures follow fail-closed when selected');
test_same('webhook_unavailable', $unavailable['code'], 'Transport failures use a generic decision code');

$httpError = vicidial_external_login_webhook_authorize(
    webhook_test_config(),
    webhook_test_context(),
    function () {
        return array('ok' => 1, 'status' => 503, 'body' => '');
    }
);
test_same(false, $httpError['allow'], 'Non-2xx responses are unavailable decisions');

$invalidJson = vicidial_external_login_webhook_authorize(
    webhook_test_config(),
    webhook_test_context(),
    function () {
        return array('ok' => 1, 'status' => 200, 'body' => '{not-json');
    }
);
test_same(false, $invalidJson['allow'], 'Malformed policy responses are rejected');

$advisory = vicidial_external_login_webhook_authorize(
    webhook_test_config(array('enforcement_mode' => 'ADVISORY')),
    webhook_test_context(),
    function () {
        return array('ok' => 1, 'status' => 200, 'body' => json_encode(array(
            'allow' => false,
            'code' => "blocked\r\noperator!?",
            'message' => '<script>alert(1)</script>' . "\r\nTry again.",
        )));
    }
);
test_same(true, $advisory['allow'], 'Advisory mode never blocks a native-valid login');
test_same(true, $advisory['advisory_override'], 'Advisory denials are explicitly marked as overrides');
test_same('blocked_operator', $advisory['code'], 'Decision codes are normalized for safe logs');
test_contains('&lt;script&gt;', $advisory['message'], 'Policy messages are escaped before browser display');
test_assert(strpos($advisory['message'], "\r") === false && strpos($advisory['message'], "\n") === false, 'Policy messages cannot inject line breaks');

$enforced = vicidial_external_login_webhook_authorize(
    webhook_test_config(),
    webhook_test_context(),
    function () {
        return array('ok' => 1, 'status' => 200, 'body' => json_encode(array(
            'allow' => false,
            'code' => 'blocked',
            'message' => '',
        )));
    }
);
test_same(false, $enforced['allow'], 'Enforce mode blocks explicit policy denials');
test_same('Login authorization was denied.', $enforced['message'], 'Empty denial messages receive a safe fallback');

$cleanLog = vicidial_external_login_webhook_clean_log_value(str_repeat('x', 170) . "\r\nnext", 'fallback');
test_same(160, strlen($cleanLog), 'Log values are bounded');
test_assert(strpos($cleanLog, "\n") === false && strpos($cleanLog, "\r") === false, 'Log values cannot inject new lines');
test_same('unspecified', vicidial_external_login_webhook_clean_code('!?'), 'Empty normalized codes receive a stable fallback');

$now = 1776600000;
$receiverSecret = str_repeat('receiver-secret-', 3);
$validPayload = array(
    'version' => 1,
    'event' => 'agent_login_authorization',
    'user' => 'agent_01',
    'client_ip' => '198.51.100.10',
    'campaign' => 'DEMO',
    'phone_login' => '1001',
    'server_ip' => '192.0.2.20',
    'policy_mode' => 'ENFORCE',
    'timestamp' => (string)$now,
    'request_id' => str_repeat('a', 40),
);
list($receiverBody, $receiverSignature) = signed_policy_request($validPayload, $receiverSecret, (string)$now);
$verified = PolicyRequestVerifier::verify($receiverBody, (string)$now, $receiverSignature, $receiverSecret, $now);
test_same(true, $verified['ok'], 'Example receiver accepts an authentic current request');
test_same('agent_01', $verified['payload']['user'], 'Example receiver exposes a verified payload');

$badSignature = PolicyRequestVerifier::verify($receiverBody, (string)$now, 'sha256=' . str_repeat('0', 64), $receiverSecret, $now);
test_same('invalid_signature', $badSignature['error'], 'Example receiver rejects bad HMAC signatures');

$stale = PolicyRequestVerifier::verify($receiverBody, (string)$now, $receiverSignature, $receiverSecret, $now + 61);
test_same('stale_request', $stale['error'], 'Example receiver rejects replayed requests outside the clock window');

$mismatchedPayload = $validPayload;
$mismatchedPayload['timestamp'] = (string)($now - 1);
list($mismatchedBody, $mismatchedSignature) = signed_policy_request($mismatchedPayload, $receiverSecret, (string)$now);
$mismatched = PolicyRequestVerifier::verify($mismatchedBody, (string)$now, $mismatchedSignature, $receiverSecret, $now);
test_same('timestamp_mismatch', $mismatched['error'], 'Signed header and payload timestamps must agree');

$invalidIpPayload = $validPayload;
$invalidIpPayload['client_ip'] = 'not-an-ip';
list($invalidIpBody, $invalidIpSignature) = signed_policy_request($invalidIpPayload, $receiverSecret, (string)$now);
$invalidIp = PolicyRequestVerifier::verify($invalidIpBody, (string)$now, $invalidIpSignature, $receiverSecret, $now);
test_same('invalid_client_ip', $invalidIp['error'], 'Example receiver validates client IP values');
test_same(array('agent_01', 'agent-02'), PolicyRequestVerifier::allowedUsers('agent_01, agent-02, agent_01, bad user'), 'Example allowlist is validated and de-duplicated');

$root = dirname(__DIR__);
$adminSource = file_get_contents($root . '/src/admin_external_login_webhook.php');
test_contains("user_level'] < 9", $adminSource, 'Admin page requires VICIdial level 9');
test_contains("modify_servers'] < 1", $adminSource, 'Admin page requires server-modification permission');
test_contains('external_login_webhook_csrf', $adminSource, 'Admin page includes CSRF protection');
test_contains('webhook_secret=[redacted]', $adminSource, 'Admin audit SQL redacts the HMAC secret');
test_contains('Cache-Control: no-store', $adminSource, 'Admin page disables sensitive response caching');
test_contains('Content-Security-Policy:', $adminSource, 'Admin page supplies a restrictive content security policy');
test_contains('audit row could not be written', $adminSource, 'Admin page reports audit-log write failures');

$upgradeSql = file_get_contents($root . '/sql/upgrade_v1_3_advisory_mode.sql');
$legacyCustomerMarker = 'u' . 'bcf';
test_assert(stripos($upgradeSql, $legacyCustomerMarker) === false, 'Upgrade SQL contains no legacy customer-prefixed variables');

if ($failures) {
    fwrite(STDERR, "FAILED " . count($failures) . " of $testCount checks:\n");
    foreach ($failures as $failure) {
        fwrite(STDERR, ' - ' . $failure . "\n");
    }
    exit(1);
}

echo "PASS: $testCount behavioral and security checks\n";
