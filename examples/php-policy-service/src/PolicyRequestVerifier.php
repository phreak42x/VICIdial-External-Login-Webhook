<?php

final class PolicyRequestVerifier
{
    const MAX_BODY_BYTES = 16384;
    const MAX_CLOCK_SKEW_SECONDS = 60;

    public static function verify($rawBody, $timestampHeader, $signatureHeader, $secret, $now = null)
    {
        $rawBody = (string)$rawBody;
        $timestampHeader = (string)$timestampHeader;
        $signatureHeader = (string)$signatureHeader;
        $secret = (string)$secret;
        $now = ($now === null) ? time() : (int)$now;

        if (strlen($secret) < 32 || strlen($secret) > 255 || preg_match('/[\x00-\x1F\x7F]/', $secret)) {
            return self::failure('receiver_not_configured');
        }
        if ($rawBody === '' || strlen($rawBody) > self::MAX_BODY_BYTES) {
            return self::failure('invalid_body');
        }
        if (!preg_match('/^[0-9]{9,12}$/', $timestampHeader)) {
            return self::failure('invalid_timestamp');
        }
        if (abs($now - (int)$timestampHeader) > self::MAX_CLOCK_SKEW_SECONDS) {
            return self::failure('stale_request');
        }
        if (!preg_match('/^sha256=([a-f0-9]{64})$/i', $signatureHeader, $matches)) {
            return self::failure('invalid_signature');
        }
        $expected = hash_hmac('sha256', $timestampHeader . '.' . $rawBody, $secret);
        if (!hash_equals($expected, strtolower($matches[1]))) {
            return self::failure('invalid_signature');
        }

        $payload = json_decode($rawBody, true);
        if (!is_array($payload) || json_last_error() !== JSON_ERROR_NONE) {
            return self::failure('invalid_json');
        }
        if (!isset($payload['version']) || (int)$payload['version'] !== 1) {
            return self::failure('unsupported_version');
        }
        if (!isset($payload['event']) || $payload['event'] !== 'agent_login_authorization') {
            return self::failure('invalid_event');
        }
        if (!isset($payload['timestamp']) || (string)$payload['timestamp'] !== $timestampHeader) {
            return self::failure('timestamp_mismatch');
        }
        if (!isset($payload['user']) || !is_string($payload['user']) || !preg_match('/^[a-zA-Z0-9_.-]{1,64}$/', $payload['user'])) {
            return self::failure('invalid_user');
        }
        if (!isset($payload['client_ip']) || !is_string($payload['client_ip']) || filter_var($payload['client_ip'], FILTER_VALIDATE_IP) === false) {
            return self::failure('invalid_client_ip');
        }
        if (!isset($payload['policy_mode']) || !is_string($payload['policy_mode']) || !preg_match('/^(ADVISORY|ENFORCE)$/', $payload['policy_mode'])) {
            return self::failure('invalid_policy_mode');
        }
        if (!isset($payload['request_id']) || !is_string($payload['request_id']) || !preg_match('/^[a-f0-9]{40}$/', $payload['request_id'])) {
            return self::failure('invalid_request_id');
        }

        foreach (array('campaign' => 64, 'phone_login' => 64, 'server_ip' => 64) as $field => $maxLength) {
            if (!array_key_exists($field, $payload) || !is_string($payload[$field]) || strlen($payload[$field]) > $maxLength || preg_match('/[\x00-\x1F\x7F]/', $payload[$field])) {
                return self::failure('invalid_' . $field);
            }
        }

        return array('ok' => true, 'payload' => $payload, 'error' => '');
    }

    public static function allowedUsers($value)
    {
        $users = array();
        foreach (explode(',', (string)$value) as $user) {
            $user = trim($user);
            if ($user !== '' && preg_match('/^[a-zA-Z0-9_.-]{1,64}$/', $user)) {
                $users[$user] = true;
            }
        }
        return array_keys($users);
    }

    private static function failure($code)
    {
        return array('ok' => false, 'payload' => null, 'error' => (string)$code);
    }
}
