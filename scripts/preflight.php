<?php

$root = dirname(__DIR__);

function preflight_fail($message)
{
    fwrite(STDERR, 'FAIL: ' . $message . "\n");
    exit(1);
}

function preflight_run($command)
{
    $lines = array();
    $status = 0;
    exec($command . ' 2>&1', $lines, $status);
    return array($status, implode("\n", $lines));
}

if ($argc !== 2 || in_array($argv[1], array('-h', '--help'), true)) {
    fwrite(STDERR, "Usage: php scripts/preflight.php /path/to/vicidial\n");
    fwrite(STDERR, "Checks the pinned source hash and dry-runs both patches. It changes no files.\n");
    exit($argc === 2 ? 0 : 2);
}

$target = realpath($argv[1]);
if ($target === false || !is_dir($target)) {
    preflight_fail('candidate VICIdial root does not exist or is not a directory');
}

$hashFile = $root . '/patches/SOURCE-SHA256.txt';
$hashContents = file_get_contents($hashFile);
if (!preg_match('/^([A-Fa-f0-9]{64})\s+([^\r\n]+)$/m', $hashContents, $matches)) {
    preflight_fail('patches/SOURCE-SHA256.txt is malformed');
}

$expectedHash = strtolower($matches[1]);
$relativeSource = str_replace('/', DIRECTORY_SEPARATOR, trim($matches[2]));
$sourceFile = $target . DIRECTORY_SEPARATOR . $relativeSource;
$adminFile = $target . DIRECTORY_SEPARATOR . 'www' . DIRECTORY_SEPARATOR . 'vicidial' . DIRECTORY_SEPARATOR . 'admin.php';

if (!is_file($sourceFile)) {
    preflight_fail('required source file is missing: ' . trim($matches[2]));
}
if (!is_file($adminFile)) {
    preflight_fail('required source file is missing: www/vicidial/admin.php');
}

$actualHash = strtolower(hash_file('sha256', $sourceFile));
if (!hash_equals($expectedHash, $actualHash)) {
    preflight_fail('www/agc/vicidial.php SHA-256 mismatch; expected ' . $expectedHash . ' but found ' . $actualHash);
}
echo "PASS: pinned www/agc/vicidial.php SHA-256\n";

list($gitStatus, $gitVersion) = preflight_run('git --version');
if ($gitStatus !== 0) {
    preflight_fail('Git is required for patch dry-runs');
}

foreach (array('vicidial.php.patch', 'admin.php.patch') as $patchName) {
    $patchFile = $root . '/patches/' . $patchName;
    $command = 'git -C ' . escapeshellarg($target) . ' apply --check --unsafe-paths ' . escapeshellarg($patchFile);
    list($status, $output) = preflight_run($command);
    if ($status !== 0) {
        preflight_fail($patchName . ' does not apply cleanly' . ($output !== '' ? ":\n" . $output : ''));
    }
    echo 'PASS: ' . $patchName . " applies cleanly\n";
}

echo "PASS: candidate tree matches the supported source and both patch contexts\n";
