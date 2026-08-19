<?php

$root = realpath(dirname(__DIR__));
$errors = array();
$checks = 0;

function verify_check($condition, $message)
{
    global $errors, $checks;
    $checks++;
    if (!$condition) {
        $errors[] = $message;
    }
}

function verify_relative_path($root, $path)
{
    $relative = substr($path, strlen($root) + 1);
    return str_replace('\\', '/', $relative);
}

$required = array(
    '.gitattributes',
    '.github/workflows/ci.yml',
    '.gitignore',
    'CHANGELOG.md',
    'CONTRIBUTING.md',
    'LICENSE',
    'NOTICE.md',
    'README.md',
    'SECURITY.md',
    'VERSION',
    'docs/OPERATIONS.md',
    'examples/php-policy-service/.env.example',
    'examples/php-policy-service/README.md',
    'examples/php-policy-service/public/index.php',
    'examples/php-policy-service/src/PolicyRequestVerifier.php',
    'patches/SOURCE-SHA256.txt',
    'patches/admin.php.patch',
    'patches/vicidial.php.patch',
    'scripts/build-release.py',
    'scripts/preflight.php',
    'scripts/verify.php',
    'sql/upgrade_v1_3_advisory_mode.sql',
    'sql/vicidial_external_login_webhook_schema.sql',
    'src/admin_external_login_webhook.php',
    'src/agc_external_login_webhook.php',
    'tests/run.php',
);

foreach ($required as $relative) {
    verify_check(is_file($root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relative)), 'required file is missing: ' . $relative);
}

$iterator = new RecursiveIteratorIterator(
    new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS),
    RecursiveIteratorIterator::SELF_FIRST
);
$textFiles = array();
$allowedExtensions = array('md', 'php', 'sql', 'patch', 'txt', 'yml', 'yaml', 'py', 'example', 'sha256');

foreach ($iterator as $item) {
    $path = $item->getPathname();
    $relative = verify_relative_path($root, $path);
    if ($relative === '.git' || strpos($relative, '.git/') === 0 || $relative === 'dist' || strpos($relative, 'dist/') === 0 || strpos($relative, '__pycache__/') !== false) {
        continue;
    }
    verify_check(!$item->isLink(), 'symbolic links are not allowed in the release tree: ' . $relative);
    if (!$item->isFile()) {
        continue;
    }
    verify_check($item->getSize() <= 524288, 'unexpectedly large file: ' . $relative);
    $basename = basename($relative);
    $extension = strtolower(pathinfo($relative, PATHINFO_EXTENSION));
    $knownExtension = in_array($extension, $allowedExtensions, true);
    $knownExtensionless = in_array($basename, array('LICENSE', 'VERSION', '.gitignore', '.gitattributes'), true);
    verify_check($knownExtension || $knownExtensionless, 'unexpected file type: ' . $relative);
    if ($knownExtension || $knownExtensionless) {
        $textFiles[$relative] = file_get_contents($path);
    }
}

$forbiddenMarkers = array(
    'u' . 'bcf',
    'tools.' . 'u' . 'bcf',
    'jones' . 'boro',
    'jon' . '@' . 'u' . 'bcf.org',
    '/home/' . 'jon',
    '/home/' . 'u' . 'bcf',
    'location_' . 'ip_bypass',
    'VicidialLogin' . 'AuthorizationService',
    'vicidial_login_' . 'authorize.php',
    implode('.', array('66', '85', '166', '202')),
    implode('.', array('192', '168', '1', '30')),
);

foreach ($textFiles as $relative => $contents) {
    verify_check(strpos($contents, "\0") === false, 'NUL byte found in text file: ' . $relative);
    if ($relative !== 'LICENSE') {
        verify_check(strpos($contents, "\r\n") === false, 'CRLF line endings found; release files must use LF: ' . $relative);
    }

    foreach ($forbiddenMarkers as $marker) {
        verify_check(stripos($contents, $marker) === false, 'private/customer marker found in ' . $relative);
    }

    verify_check(!preg_match('/-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/', $contents), 'private key material found in ' . $relative);
    verify_check(!preg_match('/\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,})\b/', $contents), 'credential-like token found in ' . $relative);
    verify_check(!preg_match('/\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.(?:\d{1,3}\.)\d{1,3}|192\.168\.(?:\d{1,3}\.)\d{1,3})\b/', $contents), 'RFC1918 address found in ' . $relative);

    if ($relative !== 'LICENSE') {
        preg_match_all('/\b[A-Z0-9._%+-]+@([A-Z0-9.-]+\.[A-Z]{2,})\b/i', $contents, $emailMatches);
        foreach ($emailMatches[1] as $domain) {
            verify_check(strtolower($domain) === 'policy.example.test', 'non-example email address found in ' . $relative);
        }
    }
}

verify_check(trim(file_get_contents($root . '/VERSION')) === '1.5.0', 'VERSION must be 1.5.0');
verify_check(hash_file('sha256', $root . '/LICENSE') === 'b50e07af17aa86e12b1de008b5d64ef914ecfbe75927777e74f33718ef0c0132', 'LICENSE is not the verified upstream AGPLv2 text');

$sourceHash = file_get_contents($root . '/patches/SOURCE-SHA256.txt');
verify_check((bool)preg_match('/^[A-F0-9]{64}\s+www\/agc\/vicidial\.php$/m', $sourceHash), 'source identity file is malformed');

$helper = file_get_contents($root . '/src/agc_external_login_webhook.php');
verify_check(strpos($helper, 'VICIDIAL_EXTERNAL_LOGIN_WEBHOOK_MAX_RESPONSE_BYTES') !== false, 'response-size limit is missing');
verify_check(strpos($helper, 'CURLOPT_FOLLOWLOCATION, false') !== false, 'redirect blocking is missing');
verify_check(strpos($helper, "strlen(\$secret) >= 32") !== false, 'minimum secret length enforcement is missing');
verify_check(strpos($helper, 'vicidial_external_login_webhook_clean_code') !== false, 'decision-code normalization is missing');

$admin = file_get_contents($root . '/src/admin_external_login_webhook.php');
verify_check(strpos($admin, 'Cache-Control: no-store') !== false, 'admin no-store header is missing');
verify_check(strpos($admin, 'Content-Security-Policy:') !== false, 'admin content security policy is missing');
verify_check(strpos($admin, 'webhook_secret=[redacted]') !== false, 'admin audit redaction is missing');
verify_check(strpos($admin, 'audit row could not be written') !== false, 'admin audit failure warning is missing');

$workflow = file_get_contents($root . '/.github/workflows/ci.yml');
verify_check(strpos($workflow, 'permissions:') !== false && strpos($workflow, 'contents: read') !== false, 'CI workflow must use read-only repository permissions');
verify_check((bool)preg_match('/actions\/checkout@[a-f0-9]{40}/', $workflow), 'CI checkout action must be pinned to a full commit');

if ($errors) {
    fwrite(STDERR, 'FAILED ' . count($errors) . " of $checks public-release checks:\n");
    foreach ($errors as $error) {
        fwrite(STDERR, ' - ' . $error . "\n");
    }
    exit(1);
}

echo 'PASS: ' . $checks . " public-boundary and release checks\n";
