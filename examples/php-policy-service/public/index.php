<?php

require_once dirname(__DIR__) . '/src/PolicyRequestVerifier.php';

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, max-age=0');
header('X-Content-Type-Options: nosniff');

function policy_example_respond($status, $allow, $code, $message)
{
    http_response_code((int)$status);
    echo json_encode(array(
        'allow' => (bool)$allow,
        'code' => (string)$code,
        'message' => (string)$message,
    ), JSON_UNESCAPED_SLASHES), "\n";
    exit;
}

if (strtoupper((string)(isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : '')) !== 'POST') {
    header('Allow: POST');
    policy_example_respond(405, false, 'method_not_allowed', '');
}

$secret = (string)getenv('VICIDIAL_WEBHOOK_SECRET');
$allowedUsers = PolicyRequestVerifier::allowedUsers(getenv('POLICY_ALLOWED_USERS'));
if (strlen($secret) < 32 || count($allowedUsers) < 1) {
    policy_example_respond(503, false, 'receiver_not_configured', '');
}

$rawBody = (string)file_get_contents('php://input');
$timestamp = (string)(isset($_SERVER['HTTP_X_VICIDIAL_TIMESTAMP']) ? $_SERVER['HTTP_X_VICIDIAL_TIMESTAMP'] : '');
$signature = (string)(isset($_SERVER['HTTP_X_VICIDIAL_SIGNATURE']) ? $_SERVER['HTTP_X_VICIDIAL_SIGNATURE'] : '');
$verified = PolicyRequestVerifier::verify($rawBody, $timestamp, $signature, $secret);
if (!$verified['ok']) {
    policy_example_respond(401, false, $verified['error'], '');
}

$user = $verified['payload']['user'];
$allow = in_array($user, $allowedUsers, true);
policy_example_respond(
    200,
    $allow,
    $allow ? 'allowed' : 'user_not_allowed',
    $allow ? '' : 'Contact a supervisor before logging in.'
);
