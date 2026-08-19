<?php
# admin_external_login_webhook.php - VICIdial external login webhook administration
# Copyright (C) 2026 contributors - LICENSE: AGPLv2
#
# This optional page manages the generic agent-login authorization webhook.
# It is intentionally separate from the stock admin.php dispatcher so its
# addition does not consume a stock ADD code.

// Current VICIdial releases run PHP without the legacy mysql extension.
// Prefer the native mysqli bootstrap while retaining a legacy fallback for
// older supported source trees.
if (file_exists('dbconnect_mysqli.php'))
    {
    require('dbconnect_mysqli.php');
    }
else
    {
    require('dbconnect.php');
    }
require_once('functions.php');

header('Cache-Control: no-store, max-age=0');
header('Pragma: no-cache');
header('Referrer-Policy: no-referrer');
header('X-Content-Type-Options: nosniff');
header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'self'; form-action 'self'");

function external_login_webhook_html($value)
    {
    return htmlspecialchars((string)$value, ENT_QUOTES, 'UTF-8');
    }

function external_login_webhook_equals($left, $right)
    {
    if (function_exists('hash_equals')) {return hash_equals((string)$left, (string)$right);}
    return ((string)$left === (string)$right);
    }

function external_login_webhook_csrf_token()
    {
    if (function_exists('random_bytes'))
        {
        try {return bin2hex(random_bytes(24));} catch (Exception $e) {}
        }
    return sha1(uniqid('',true).mt_rand());
    }

function external_login_webhook_error($status, $message)
    {
    http_response_code($status);
    echo '<!doctype html><html><head><meta charset="utf-8"><title>External Login Webhook</title></head><body>';
    echo '<h2>External Login Webhook</h2><p>' . external_login_webhook_html($message) . '</p></body></html>';
    exit;
    }

function external_login_webhook_https_url($url)
    {
    $parts=parse_url($url);
    return is_array($parts)
        && strtolower((string)(isset($parts['scheme']) ? $parts['scheme'] : '')) === 'https'
        && !empty($parts['host'])
        && empty($parts['user'])
        && empty($parts['pass']);
    }

$PHP_AUTH_USER=isset($_SERVER['PHP_AUTH_USER']) ? $_SERVER['PHP_AUTH_USER'] : '';
$PHP_AUTH_PW=isset($_SERVER['PHP_AUTH_PW']) ? $_SERVER['PHP_AUTH_PW'] : '';
$PHP_AUTH_USER=preg_replace('/[^0-9a-zA-Z_-]/','',$PHP_AUTH_USER);
$PHP_AUTH_PW=preg_replace('/[^0-9a-zA-Z_\-\.\+\/\=]/','',$PHP_AUTH_PW);
$ip=isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '';

if ((strlen($PHP_AUTH_USER) < 2) || (strlen($PHP_AUTH_PW) < 2))
    {
    header('WWW-Authenticate: Basic realm="VICIdial Admin"');
    header('HTTP/1.0 401 Unauthorized');
    exit;
    }

$safeUser=mysqli_real_escape_string($link,$PHP_AUTH_USER);
$safePass=mysqli_real_escape_string($link,$PHP_AUTH_PW);
$stmt="SELECT user,user_level,modify_servers,active FROM vicidial_users WHERE user='$safeUser' AND pass='$safePass' LIMIT 1;";
$rslt=mysql_to_mysqli($stmt,$link);
$operator=$rslt ? mysqli_fetch_assoc($rslt) : null;
if (!$operator || (strtoupper((string)$operator['active']) !== 'Y') || ((int)$operator['user_level'] < 9) || ((int)$operator['modify_servers'] < 1))
    {
    external_login_webhook_error(403,'This page requires an active level-9 administrator with server-modification permission.');
    }

if (session_status() === PHP_SESSION_NONE) {session_start();}
if (empty($_SESSION['external_login_webhook_csrf']))
    {
    $_SESSION['external_login_webhook_csrf']=external_login_webhook_csrf_token();
    }

$schemaCheck=mysql_to_mysqli("SHOW TABLES LIKE 'vicidial_external_login_webhook'",$link);
if (!$schemaCheck || mysqli_num_rows($schemaCheck) !== 1)
    {
    external_login_webhook_error(503,'The external-login webhook schema is not installed. Apply vicidial_external_login_webhook_schema.sql before using this page.');
    }

$defaults=array('enabled'=>'0','webhook_url'=>'','webhook_secret'=>'','connect_timeout'=>2,'request_timeout'=>3,'fail_open'=>'1','enforcement_mode'=>'ADVISORY','modified_date'=>'','modified_by'=>'');
$rslt=mysql_to_mysqli('SELECT enabled,webhook_url,webhook_secret,connect_timeout,request_timeout,fail_open,enforcement_mode,modified_date,modified_by FROM vicidial_external_login_webhook WHERE webhook_id=1 LIMIT 1',$link);
$current=$rslt ? mysqli_fetch_assoc($rslt) : null;
if (!$current)
    {
    external_login_webhook_error(503,'The external-login webhook configuration row is missing. Reapply the schema file.');
    }
$current=array_merge($defaults,$current);
$notice='';
$errors=array();

if (strtoupper((string)(isset($_SERVER['REQUEST_METHOD']) ? $_SERVER['REQUEST_METHOD'] : 'GET')) === 'POST')
    {
    $token=isset($_POST['csrf_token']) ? $_POST['csrf_token'] : '';
    if (!external_login_webhook_equals((string)$_SESSION['external_login_webhook_csrf'],(string)$token))
        {
        $errors[]='The form token is invalid. Reload the page and try again.';
        }

    $enabled=isset($_POST['enabled']) ? '1' : '0';
    $url=trim((string)(isset($_POST['webhook_url']) ? $_POST['webhook_url'] : ''));
    $url=preg_replace('/[\x00-\x1F\x7F]/','',$url);
    $connectTimeout=(int)(isset($_POST['connect_timeout']) ? $_POST['connect_timeout'] : 2);
    $requestTimeout=(int)(isset($_POST['request_timeout']) ? $_POST['request_timeout'] : 3);
    $failOpen=isset($_POST['fail_open']) ? '1' : '0';
    $enforcementMode=strtoupper(trim((string)(isset($_POST['enforcement_mode']) ? $_POST['enforcement_mode'] : 'ADVISORY')));
    $newSecret=(string)(isset($_POST['webhook_secret']) ? $_POST['webhook_secret'] : '');

    if (($enabled === '1' || $url !== '') && !external_login_webhook_https_url($url))
        {$errors[]='Webhook URL must be an HTTPS URL without embedded credentials.';}
    if (($connectTimeout < 1) || ($connectTimeout > 10))
        {$errors[]='Connect timeout must be between 1 and 10 seconds.';}
    if (($requestTimeout < $connectTimeout) || ($requestTimeout > 15))
        {$errors[]='Request timeout must be at least the connect timeout and no more than 15 seconds.';}
    if (!preg_match('/^(ADVISORY|ENFORCE)$/',$enforcementMode))
        {$errors[]='Policy behavior must be Advisory or Enforce.';}
    if ($newSecret !== '' && (strlen($newSecret) < 32 || strlen($newSecret) > 255 || preg_match('/[\x00-\x1F\x7F]/',$newSecret)))
        {$errors[]='A replacement secret must be 32-255 printable characters.';}
    if ($enabled === '1' && $newSecret === '' && trim((string)$current['webhook_secret']) === '')
        {$errors[]='A secret is required before the webhook can be enabled.';}

    if (!$errors)
        {
        $secret=($newSecret === '') ? (string)$current['webhook_secret'] : $newSecret;
        $safeUrl=mysqli_real_escape_string($link,$url);
        $safeSecret=mysqli_real_escape_string($link,$secret);
        $safeActor=mysqli_real_escape_string($link,$PHP_AUTH_USER);
        $safeMode=mysqli_real_escape_string($link,$enforcementMode);
        $stmt="UPDATE vicidial_external_login_webhook SET enabled='$enabled', webhook_url='$safeUrl', webhook_secret='$safeSecret', connect_timeout='$connectTimeout', request_timeout='$requestTimeout', fail_open='$failOpen', enforcement_mode='$safeMode', modified_date=NOW(), modified_by='$safeActor' WHERE webhook_id=1";
        $saved=mysql_to_mysqli($stmt,$link);
        if (!$saved)
            {$errors[]='The webhook settings could not be saved.';}
        else
            {
            $logSql=mysqli_real_escape_string($link,'UPDATE vicidial_external_login_webhook SET enabled=?, webhook_url=?, webhook_secret=[redacted], connect_timeout=?, request_timeout=?, fail_open=?, enforcement_mode=? WHERE webhook_id=1');
            $logNotes=mysqli_real_escape_string($link,'secret_changed=' . (($newSecret === '') ? '0' : '1') . '; fail_open=' . $failOpen . '; enabled=' . $enabled . '; enforcement_mode=' . $enforcementMode);
            $safeIp=mysqli_real_escape_string($link,$ip);
            $logStmt="INSERT INTO vicidial_admin_log SET event_date=NOW(), user='$safeActor', ip_address='$safeIp', event_section='SYSTEM', event_type='MODIFY', record_id='agent_login_authorization', event_code='ADMIN MODIFY EXTERNAL LOGIN WEBHOOK', event_sql='$logSql', event_notes='$logNotes'";
            $auditSaved=mysql_to_mysqli($logStmt,$link);
            $current=array('enabled'=>$enabled,'webhook_url'=>$url,'webhook_secret'=>$secret,'connect_timeout'=>$connectTimeout,'request_timeout'=>$requestTimeout,'fail_open'=>$failOpen,'enforcement_mode'=>$enforcementMode,'modified_date'=>date('Y-m-d H:i:s'),'modified_by'=>$PHP_AUTH_USER);
            $_SESSION['external_login_webhook_csrf']=external_login_webhook_csrf_token();
            if (!$auditSaved)
                {$errors[]='Settings were saved, but the redacted VICIdial Admin audit row could not be written. Investigate the database error before relying on change history.';}
            else
                {$notice='Settings saved. New values apply to subsequent agent login attempts.';}
            }
        }
    }

$secretConfigured=(trim((string)$current['webhook_secret']) !== '');
$urlConfigured=external_login_webhook_https_url((string)$current['webhook_url']);
$configurationReady=($secretConfigured && $urlConfigured);
$hookEnabled=((string)$current['enabled'] === '1');
$enforcementMode=(strtoupper((string)$current['enforcement_mode']) === 'ENFORCE') ? 'ENFORCE' : 'ADVISORY';
$failOpen=((string)$current['fail_open'] === '1');

if (!$hookEnabled)
    {
    $statusClass='status-disabled';
    $statusLabel='Disabled';
    $statusCopy='Agent logins use the normal VICIdial path. No external authorization request is sent.';
    }
else if ($enforcementMode === 'ADVISORY')
    {
    $statusClass='status-advisory';
    $statusLabel='Advisory';
    $statusCopy='The endpoint is consulted and policy notices are shown, but explicit policy denials do not block login.';
    }
else
    {
    $statusClass='status-enforce';
    $statusLabel='Enforcing';
    $statusCopy='A valid explicit policy denial blocks login before VICIdial creates the agent session.';
    }
?><!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VICIdial Admin - External Login Webhook</title>
<style>
:root{--ink:#182535;--muted:#607083;--line:#d8e0e8;--surface:#fff;--canvas:#edf2f6;--navy:#073d5f;--blue:#086c9d;--blue-dark:#04577f;--green:#177245;--green-soft:#e7f5ed;--amber:#9a6500;--amber-soft:#fff4d8;--red:#a33a37;--red-soft:#fcebea;--shadow:0 16px 38px rgba(18,43,61,.09)}
*{box-sizing:border-box}
body{margin:0;background:var(--canvas);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Arial,Helvetica,sans-serif;font-size:15px;line-height:1.55}
a{color:var(--blue);text-decoration-thickness:1px;text-underline-offset:3px}
a:hover{color:var(--blue-dark)}
.topbar{background:var(--navy);color:#fff}
.topbar-inner{max-width:1180px;margin:0 auto;padding:18px 24px 22px}
.backlink{display:inline-flex;align-items:center;gap:8px;color:#d9edf7;font-size:13px;font-weight:650;text-decoration:none;transition:color .16s ease,transform .16s ease}
.backlink:hover{color:#fff;transform:translateX(-2px)}
.eyebrow{margin:24px 0 5px;color:#a9d2e5;font-size:12px;font-weight:750;letter-spacing:.12em;text-transform:uppercase}
.title-row{display:flex;align-items:flex-end;justify-content:space-between;gap:20px}
h1{margin:0;color:#fff;font-size:clamp(27px,4vw,40px);font-weight:720;letter-spacing:-.025em;line-height:1.08}
.subtitle{max-width:720px;margin:10px 0 0;color:#d7e7ef;font-size:15px}
.status-pill{display:inline-flex;align-items:center;gap:8px;flex:none;border:1px solid rgba(255,255,255,.25);border-radius:999px;padding:8px 12px;background:rgba(255,255,255,.08);color:#fff;font-size:13px;font-weight:750;white-space:nowrap}
.status-dot{width:9px;height:9px;border-radius:50%;background:#b8c6cf;box-shadow:0 0 0 4px rgba(255,255,255,.09)}
.status-advisory .status-dot{background:#ffd166}.status-enforce .status-dot{background:#54d796}
.shell{max-width:1180px;margin:0 auto;padding:26px 24px 48px}
.flash{margin:0 0 18px;border-left:4px solid;padding:13px 15px;border-radius:5px;background:#fff;box-shadow:0 4px 14px rgba(18,43,61,.05)}
.notice{border-color:var(--green);background:var(--green-soft);color:#135b39}.error{border-color:var(--red);background:var(--red-soft);color:#7d2b29}
.status-strip{display:grid;grid-template-columns:minmax(0,1.4fr) repeat(3,minmax(130px,.55fr));gap:0;margin-bottom:22px;border:1px solid var(--line);border-radius:8px;background:var(--surface);box-shadow:0 6px 22px rgba(18,43,61,.05);overflow:hidden}
.status-summary,.metric{padding:16px 18px}.metric{border-left:1px solid var(--line)}
.status-summary strong{display:block;margin-bottom:2px;font-size:15px}.status-summary span{color:var(--muted);font-size:13px}
.metric-label{display:block;color:var(--muted);font-size:11px;font-weight:750;letter-spacing:.08em;text-transform:uppercase}.metric-value{display:block;margin-top:4px;font-size:14px;font-weight:720}
.ready{color:var(--green)}.not-ready{color:var(--amber)}
.workspace{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(280px,.75fr);gap:22px;align-items:start}
.surface{border:1px solid var(--line);border-radius:9px;background:var(--surface);box-shadow:var(--shadow)}
.surface-header{padding:22px 24px 18px;border-bottom:1px solid var(--line)}
.section-kicker{margin:0 0 4px;color:var(--blue);font-size:11px;font-weight:780;letter-spacing:.11em;text-transform:uppercase}
h2{margin:0;font-size:21px;line-height:1.25;letter-spacing:-.012em}.surface-header p{margin:7px 0 0;color:var(--muted);font-size:14px}
form{margin:0}
fieldset{min-width:0;margin:0;padding:22px 24px;border:0;border-bottom:1px solid var(--line)}
fieldset:last-of-type{border-bottom:0}
legend{display:block;width:100%;margin:0 0 16px;padding:0;color:var(--ink);font-size:14px;font-weight:760}
.row{margin:0 0 19px}.row:last-child{margin-bottom:0}
.row>label,.field-label{display:block;margin-bottom:6px;color:var(--ink);font-size:13px;font-weight:720}
.hint{margin-top:6px;color:var(--muted);font-size:12px;line-height:1.45}
.hint strong{color:var(--ink)}
input[type=url],input[type=password],select{display:block;width:100%;min-height:42px;border:1px solid #b9c6d2;border-radius:5px;background:#fff;color:var(--ink);font:inherit;padding:8px 11px;transition:border-color .16s ease,box-shadow .16s ease}
input[type=url]:hover,input[type=password]:hover,select:hover{border-color:#8298aa}
input[type=url]:focus,input[type=password]:focus,select:focus{outline:0;border-color:var(--blue);box-shadow:0 0 0 3px rgba(8,108,157,.16)}
.two-up{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.check-row{display:flex;gap:11px;align-items:flex-start;padding:13px 14px;border:1px solid var(--line);border-radius:6px;background:#f8fafc;transition:border-color .16s ease,background .16s ease}
.check-row:hover{border-color:#aebdca;background:#f4f8fb}.check-row input{flex:none;width:17px;height:17px;margin:3px 0 0;accent-color:var(--blue)}
.check-row label{margin:0;font-size:13px;font-weight:720;cursor:pointer}.check-row .hint{font-weight:400}
.mode-note{margin-top:10px;padding:11px 12px;border-left:3px solid #e6ad36;background:var(--amber-soft);color:#634600;font-size:12px}
.actions{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:18px 24px;background:#f8fafc;border-radius:0 0 9px 9px}
.actions-copy{color:var(--muted);font-size:12px}.actions button{min-height:42px;border:0;border-radius:5px;padding:10px 18px;background:var(--blue);color:#fff;font:inherit;font-size:13px;font-weight:760;cursor:pointer;box-shadow:0 5px 14px rgba(8,108,157,.2);transition:background .16s ease,transform .16s ease,box-shadow .16s ease}
.actions button:hover{background:var(--blue-dark);transform:translateY(-1px);box-shadow:0 7px 17px rgba(8,108,157,.25)}.actions button:focus{outline:3px solid rgba(8,108,157,.25);outline-offset:2px}.actions button:active{transform:translateY(0)}
.guide{padding:0 20px}
.guide-intro{padding:21px 2px 17px}.guide-intro p{margin:6px 0 0;color:var(--muted);font-size:13px}
.steps{margin:0;padding:0 0 19px;list-style:none;counter-reset:setup}
.steps li{position:relative;margin:0;padding:0 0 17px 34px;color:var(--muted);font-size:13px}.steps li:last-child{padding-bottom:0}.steps li:before{counter-increment:setup;content:counter(setup);position:absolute;left:0;top:0;width:22px;height:22px;border-radius:50%;background:#e4eff5;color:var(--blue-dark);font-size:11px;font-weight:800;line-height:22px;text-align:center}.steps li:after{content:"";position:absolute;left:10px;top:25px;bottom:3px;width:1px;background:var(--line)}.steps li:last-child:after{display:none}.steps strong{display:block;color:var(--ink);font-size:13px}
.safety{margin:0 -20px;padding:17px 20px;border-top:1px solid var(--line);background:#f8fafc;color:var(--muted);font-size:12px}.safety strong{display:block;margin-bottom:4px;color:var(--ink)}
.help{margin-top:22px;border:1px solid var(--line);border-radius:9px;background:var(--surface);box-shadow:0 10px 26px rgba(18,43,61,.06);overflow:hidden}
.help-heading{padding:22px 24px 15px}.help-heading p{margin:6px 0 0;color:var(--muted);font-size:13px}
details{border-top:1px solid var(--line)}
summary{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:16px 24px;cursor:pointer;font-weight:730;list-style:none;transition:background .16s ease,color .16s ease}
summary::-webkit-details-marker{display:none}summary:hover{background:#f7fafc;color:var(--blue-dark)}summary:focus{outline:3px solid rgba(8,108,157,.2);outline-offset:-3px}
.chevron{flex:none;color:var(--blue);font-size:18px;transition:transform .18s ease}details[open] .chevron{transform:rotate(45deg)}
.details-body{padding:0 24px 21px;color:var(--muted);font-size:13px}.details-body p{margin:0 0 12px}.details-body p:last-child{margin-bottom:0}.details-body ol,.details-body ul{margin:0;padding-left:21px}.details-body li{margin:7px 0}.details-body strong{color:var(--ink)}
.behavior-table{width:100%;border-collapse:collapse;margin-top:3px;font-size:12px}.behavior-table th,.behavior-table td{padding:10px 9px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}.behavior-table th{color:var(--ink);font-size:11px;text-transform:uppercase;letter-spacing:.06em}.behavior-table tr:last-child td{border-bottom:0}
code{border-radius:3px;background:#edf2f6;color:#173d54;font-family:Consolas,"Liberation Mono",monospace;font-size:.92em;padding:2px 5px;overflow-wrap:anywhere}.code-block{display:block;margin:10px 0;padding:12px 13px;border:1px solid #d6e0e7;background:#f5f8fa;white-space:pre-wrap;line-height:1.55}
.footnote{margin:20px 2px 0;color:#718092;font-size:11px;text-align:center}
.visually-hidden{position:absolute!important;width:1px!important;height:1px!important;padding:0!important;margin:-1px!important;overflow:hidden!important;clip:rect(0,0,0,0)!important;white-space:nowrap!important;border:0!important}
@media (max-width:880px){.title-row{align-items:flex-start;flex-direction:column}.status-strip{grid-template-columns:1fr 1fr}.status-summary{grid-column:1/-1}.metric:nth-of-type(2){border-left:0}.workspace{grid-template-columns:1fr}.guide{padding:0 24px}.safety{margin:0 -24px;padding-left:24px;padding-right:24px}}
@media (max-width:560px){.topbar-inner,.shell{padding-left:16px;padding-right:16px}.status-strip{grid-template-columns:1fr}.status-summary{grid-column:auto}.metric{border-left:0;border-top:1px solid var(--line)}.two-up{grid-template-columns:1fr}.surface-header,fieldset,.actions,.help-heading,summary,.details-body{padding-left:18px;padding-right:18px}.actions{align-items:stretch;flex-direction:column-reverse}.actions button{width:100%}.guide{padding:0 18px}.safety{margin:0 -18px;padding-left:18px;padding-right:18px}}
@media (prefers-reduced-motion:reduce){*,*:before,*:after{scroll-behavior:auto!important;transition:none!important}}
</style>
</head>
<body>
<header class="topbar">
    <div class="topbar-inner">
        <a class="backlink" href="admin.php?ADD=999998"><span aria-hidden="true">&larr;</span> VICIdial Admin</a>
        <p class="eyebrow">Customizations / Mods</p>
        <div class="title-row">
            <div>
                <h1>External Login Webhook</h1>
                <p class="subtitle">Send each validated agent login to an HTTPS policy service before VICIdial creates the live session.</p>
            </div>
            <div class="status-pill <?php echo external_login_webhook_html($statusClass); ?>"><span class="status-dot" aria-hidden="true"></span><?php echo external_login_webhook_html($statusLabel); ?></div>
        </div>
    </div>
</header>

<main class="shell">
    <?php if ($notice !== '') { ?><div class="flash notice" role="status"><?php echo external_login_webhook_html($notice); ?></div><?php } ?>
    <?php foreach ($errors as $error) { ?><div class="flash error" role="alert"><?php echo external_login_webhook_html($error); ?></div><?php } ?>

    <section class="status-strip" aria-label="Current webhook status">
        <div class="status-summary"><strong><?php echo external_login_webhook_html($statusLabel); ?> behavior</strong><span><?php echo external_login_webhook_html($statusCopy); ?></span></div>
        <div class="metric"><span class="metric-label">Endpoint</span><span class="metric-value <?php echo $urlConfigured ? 'ready' : 'not-ready'; ?>"><?php echo $urlConfigured ? 'HTTPS configured' : 'Needs HTTPS URL'; ?></span></div>
        <div class="metric"><span class="metric-label">HMAC secret</span><span class="metric-value <?php echo $secretConfigured ? 'ready' : 'not-ready'; ?>"><?php echo $secretConfigured ? 'Configured' : 'Not configured'; ?></span></div>
        <div class="metric"><span class="metric-label">Availability</span><span class="metric-value"><?php echo $failOpen ? 'Fail open' : 'Fail closed'; ?></span></div>
    </section>

    <div class="workspace">
        <section class="surface" aria-labelledby="configuration-heading">
            <div class="surface-header">
                <p class="section-kicker">Configuration</p>
                <h2 id="configuration-heading">Agent login authorization</h2>
                <p>Save endpoint and behavior changes here. New values apply to subsequent login attempts.</p>
            </div>
            <form method="post" action="admin_external_login_webhook.php">
                <input type="hidden" name="csrf_token" value="<?php echo external_login_webhook_html($_SESSION['external_login_webhook_csrf']); ?>">
                <input class="visually-hidden" type="text" name="webhook_admin_username" value="<?php echo external_login_webhook_html($PHP_AUTH_USER); ?>" autocomplete="username" tabindex="-1" aria-hidden="true">
                <fieldset>
                    <legend>Connection</legend>
                    <div class="row">
                        <label for="webhook_url">Webhook HTTPS URL</label>
                        <input id="webhook_url" name="webhook_url" type="url" maxlength="512" value="<?php echo external_login_webhook_html($current['webhook_url']); ?>" placeholder="https://policy.example.com/authorize" autocomplete="off" spellcheck="false">
                        <div class="hint">The policy service must accept a signed JSON <strong>POST</strong>. Embedded URL credentials and non-HTTPS URLs are rejected.</div>
                    </div>
                    <div class="row">
                        <label for="webhook_secret">Shared HMAC secret</label>
                        <input id="webhook_secret" name="webhook_secret" type="password" maxlength="255" value="" autocomplete="new-password" placeholder="Leave blank to keep the current secret">
                        <div class="hint">Current secret: <strong><?php echo $secretConfigured ? 'configured' : 'not configured'; ?></strong>. Entering a value rotates it; blank preserves it. The saved secret is never displayed or written to the Admin audit.</div>
                    </div>
                    <div class="two-up">
                        <div class="row">
                            <label for="connect_timeout">Connect timeout</label>
                            <select id="connect_timeout" name="connect_timeout"><?php for ($i=1;$i<=10;$i++) {echo '<option value="'.$i.'"'.((int)$current['connect_timeout'] === $i ? ' selected' : '').'>'.$i.' seconds</option>';} ?></select>
                            <div class="hint">Time allowed to establish the connection.</div>
                        </div>
                        <div class="row">
                            <label for="request_timeout">Total request timeout</label>
                            <select id="request_timeout" name="request_timeout"><?php for ($i=1;$i<=15;$i++) {echo '<option value="'.$i.'"'.((int)$current['request_timeout'] === $i ? ' selected' : '').'>'.$i.' seconds</option>';} ?></select>
                            <div class="hint">Must be at least the connect timeout.</div>
                        </div>
                    </div>
                </fieldset>
                <fieldset>
                    <legend>Login behavior</legend>
                    <div class="row">
                        <label for="enforcement_mode">Policy behavior</label>
                        <select id="enforcement_mode" name="enforcement_mode"><option value="ADVISORY"<?php if ($enforcementMode === 'ADVISORY') {echo ' selected';} ?>>Advisory - allow login and show policy notices</option><option value="ENFORCE"<?php if ($enforcementMode === 'ENFORCE') {echo ' selected';} ?>>Enforce - block explicit policy denials</option></select>
                        <div class="mode-note"><strong>Recommended rollout:</strong> start in Advisory, verify the observed agent IPs and downstream actions, then move to Enforce only after supervised allow and deny canaries.</div>
                    </div>
                    <div class="row check-row">
                        <input id="fail_open" type="checkbox" name="fail_open" value="1"<?php if ($failOpen) {echo ' checked';} ?>>
                        <label for="fail_open">Allow login if the webhook is unavailable or invalid<div class="hint">Covers connection failures, non-2xx HTTP responses, and malformed decisions. Explicit policy denials still follow Advisory or Enforce above.</div></label>
                    </div>
                    <div class="row check-row">
                        <input id="enabled" type="checkbox" name="enabled" value="1"<?php if ($hookEnabled) {echo ' checked';} ?>>
                        <label for="enabled">Enable agent-login authorization webhook<div class="hint"><?php echo $configurationReady ? 'The required HTTPS URL and HMAC secret are configured.' : 'Configure both the HTTPS URL and HMAC secret before enabling.'; ?></div></label>
                    </div>
                </fieldset>
                <div class="actions">
                    <div class="actions-copy"><?php if (!empty($current['modified_date'])) { ?>Last saved <?php echo external_login_webhook_html($current['modified_date']); ?><?php if (!empty($current['modified_by'])) { ?> by <?php echo external_login_webhook_html($current['modified_by']); ?><?php } ?>.<?php } else { ?>No saved modification metadata is available.<?php } ?></div>
                    <button type="submit">Save webhook settings</button>
                </div>
            </form>
        </section>

        <aside class="surface guide" aria-labelledby="quick-start-heading">
            <div class="guide-intro">
                <p class="section-kicker">Quick start</p>
                <h2 id="quick-start-heading">Safe rollout sequence</h2>
                <p>Commission the endpoint without putting agent access at risk.</p>
            </div>
            <ol class="steps">
                <li><strong>Prepare the service</strong>Accept signed HTTPS JSON and return the documented decision object.</li>
                <li><strong>Share one secret</strong>Configure the same high-entropy HMAC secret here and on the policy service.</li>
                <li><strong>Save while disabled</strong>Confirm URL, secret status, timeouts, Advisory, and fail-open before activation.</li>
                <li><strong>Run supervised canaries</strong>Prove one expected allow, one policy notice or deny, and the real client IP.</li>
                <li><strong>Enable enforcement later</strong>Use Enforce only after mappings, endpoint health, and rollback are confirmed.</li>
            </ol>
            <div class="safety"><strong>Fast safety control</strong>If behavior is unexpected, clear <em>Enable agent-login authorization webhook</em> and save. Existing agent sessions are not changed.</div>
        </aside>
    </div>

    <section class="help" aria-labelledby="help-heading">
        <div class="help-heading">
            <p class="section-kicker">Help &amp; operations</p>
            <h2 id="help-heading">Set up, verify, and troubleshoot</h2>
            <p>These notes describe the generic VICIdial side. Your policy service owns employee, location, timeclock, or other business rules.</p>
        </div>
        <details open>
            <summary>What the webhook sends and expects <span class="chevron" aria-hidden="true">+</span></summary>
            <div class="details-body">
                <p>After native credentials, 2FA, and shift checks pass, VICIdial sends JSON containing the canonical agent user, VICIdial-observed client IP, campaign, phone login, dialer server, policy mode, timestamp, and request ID. Passwords are never included.</p>
                <p>VICIdial signs the exact <code>timestamp + "." + raw JSON</code> bytes with HMAC-SHA256:</p>
                <code class="code-block">X-VICIdial-Timestamp: 1780000000
X-VICIdial-Signature: sha256=&lt;hex HMAC&gt;
Content-Type: application/json</code>
                <p>The endpoint must return HTTP 2xx and a JSON decision with all three fields:</p>
                <code class="code-block">{"allow":true,"code":"allowed","message":""}</code>
                <p>Keep <code>message</code> safe for an agent to see. VICIdial strips control characters, escapes HTML, and limits it to 180 bytes.</p>
            </div>
        </details>
        <details>
            <summary>Advisory, Enforce, and fail-open behavior <span class="chevron" aria-hidden="true">+</span></summary>
            <div class="details-body">
                <table class="behavior-table">
                    <thead><tr><th>Condition</th><th>Advisory</th><th>Enforce</th></tr></thead>
                    <tbody>
                        <tr><td>Endpoint returns <code>allow:true</code></td><td>Login continues; a safe message may be shown.</td><td>Login continues; a safe message may be shown.</td></tr>
                        <tr><td>Endpoint returns <code>allow:false</code></td><td>Login continues with a logged, visible policy notice.</td><td>Login stops before session/live-agent writes.</td></tr>
                        <tr><td>Timeout, non-2xx, or invalid JSON</td><td colspan="2">Follows the separate fail-open checkbox and writes a PHP error-log event.</td></tr>
                    </tbody>
                </table>
                <p><strong>Important:</strong> fail-open does not reinterpret a valid policy denial. That decision is controlled only by Advisory versus Enforce.</p>
            </div>
        </details>
        <details>
            <summary>Commissioning checklist <span class="chevron" aria-hidden="true">+</span></summary>
            <div class="details-body">
                <ol>
                    <li>Verify the installed VICIdial source hash and apply the version-pinned agent/Admin patches only after dry-run checks pass.</li>
                    <li>Install the configuration schema and confirm this page reports the endpoint and secret as configured.</li>
                    <li>Keep native or overlapping login gates from unintentionally stacking with the external policy.</li>
                    <li>Confirm the signed <code>client_ip</code> is the real agent address. Repair trusted proxy/network handling if every agent appears to share a proxy address.</li>
                    <li>Start with Advisory and fail-open. Supervise an allow response, an explicit policy response, and an endpoint-outage test.</li>
                    <li>Confirm the agent sees only bounded, appropriate text and that explicit Enforce denials create no session/live-agent row.</li>
                    <li>Record the rollback path before changing to Enforce.</li>
                </ol>
            </div>
        </details>
        <details>
            <summary>Troubleshooting and logs <span class="chevron" aria-hidden="true">+</span></summary>
            <div class="details-body">
                <ul>
                    <li><strong>This page returns 503:</strong> install or repair <code>vicidial_external_login_webhook</code> with the release schema.</li>
                    <li><strong>The endpoint receives nothing:</strong> verify the hook is enabled, the URL is HTTPS, PHP cURL is available, DNS/firewall egress works, and the remote certificate validates.</li>
                    <li><strong>Signatures fail:</strong> verify both sides use the same secret, the raw request body is not rewritten, and server clocks are synchronized.</li>
                    <li><strong>Agent IPs look wrong:</strong> inspect VICIdial's observed <code>REMOTE_ADDR</code>; do not make the policy service trust arbitrary forwarded headers.</li>
                    <li><strong>Agents must not be blocked during diagnosis:</strong> use Advisory and fail-open, or disable the hook. Review the PHP/Apache error log for <code>VICIdial external login webhook</code> events.</li>
                    <li><strong>Saved settings:</strong> redacted changes appear in <code>vicidial_admin_log</code>; the shared secret itself is never recorded there.</li>
                </ul>
            </div>
        </details>
        <details>
            <summary>Disable and roll back <span class="chevron" aria-hidden="true">+</span></summary>
            <div class="details-body">
                <p>Disable the hook on this page first and verify a fresh agent login follows the native path. A source rollback then restores the backed-up <code>www/agc/vicidial.php</code> and removes the helper/Admin page. The additive table may remain disabled for audit history, or be removed only after configuration retention is no longer required.</p>
                <p>This mod does not restore or change separate native timeclock settings. Handle those settings as an independent rollback step.</p>
            </div>
        </details>
    </section>
    <p class="footnote">External Login Webhook v1.5.0 &middot; Generic AGPLv2 VICIdial customization &middot; No policy-service credentials are rendered on this page</p>
</main>
</body>
</html>
