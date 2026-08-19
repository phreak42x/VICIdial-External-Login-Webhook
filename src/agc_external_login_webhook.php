<?php
# agc_external_login_webhook.php - optional external agent-login policy hook
# Copyright (C) 2026 contributors - LICENSE: AGPLv2
#
# This helper is designed for VICIdial's web agent login flow. It is generic:
# no customer URL, IP address, credential, or secret is embedded here.

if (!defined('VICIDIAL_EXTERNAL_LOGIN_WEBHOOK_MAX_RESPONSE_BYTES'))
	{define('VICIDIAL_EXTERNAL_LOGIN_WEBHOOK_MAX_RESPONSE_BYTES',16384);}

if (!function_exists('vicidial_external_login_webhook_clean_message'))
	{
	function vicidial_external_login_webhook_clean_message($message)
		{
		$message = preg_replace('/[\x00-\x1F\x7F]/', ' ', trim((string)$message));
		if (strlen($message) < 1) {$message='Login authorization was denied.';}
		if (strlen($message) > 180) {$message=substr($message,0,180);}
		return htmlspecialchars($message, ENT_QUOTES, 'UTF-8');
		}

	function vicidial_external_login_webhook_clean_log_value($value, $fallback)
		{
		$value=preg_replace('/[\x00-\x1F\x7F]+/',' ',trim((string)$value));
		$value=preg_replace('/\s+/',' ',$value);
		if (strlen($value) > 160) {$value=substr($value,0,160);}
		return (strlen($value) > 0) ? $value : (string)$fallback;
		}

	function vicidial_external_login_webhook_clean_code($code)
		{
		$code=preg_replace('/[^a-zA-Z0-9_.:-]+/','_',trim((string)$code));
		$code=trim($code,'_');
		if (strlen($code) > 64) {$code=substr($code,0,64);}
		return (strlen($code) > 0) ? $code : 'unspecified';
		}

	function vicidial_external_login_webhook_request_id()
		{
		if (function_exists('random_bytes'))
			{
			try {return bin2hex(random_bytes(20));} catch (Exception $e) {}
			}
		return sha1(uniqid('',true).mt_rand());
		}

	function vicidial_external_login_webhook_config_from_database_row($config, $row)
		{
		if (!is_array($row)) {return $config;}
		$config['enabled']=(int)(isset($row['enabled']) ? $row['enabled'] : 0);
		$config['url']=(string)(isset($row['webhook_url']) ? $row['webhook_url'] : '');
		$config['secret']=(string)(isset($row['webhook_secret']) ? $row['webhook_secret'] : '');
		$config['connect_timeout']=(int)(isset($row['connect_timeout']) ? $row['connect_timeout'] : 2);
		$config['timeout']=(int)(isset($row['request_timeout']) ? $row['request_timeout'] : 3);
		$config['fail_open']=(int)(isset($row['fail_open']) ? $row['fail_open'] : 1);
		$config['enforcement_mode']=strtoupper((string)(isset($row['enforcement_mode']) ? $row['enforcement_mode'] : 'ADVISORY'));
		if (!preg_match('/^(ADVISORY|ENFORCE)$/',$config['enforcement_mode'])) {$config['enforcement_mode']='ADVISORY';}
		return $config;
		}

	function vicidial_external_login_webhook_database_config($link, $config)
		{
		if (!function_exists('mysql_to_mysqli')) {return $config;}
		$exists=mysql_to_mysqli("SHOW TABLES LIKE 'vicidial_external_login_webhook'",$link);
		if (!$exists)
			{
			error_log('VICIdial external login webhook configuration lookup failed; using local defaults');
			return $config;
			}
		if (mysqli_num_rows($exists) < 1) {return $config;}
		$rowResult=mysql_to_mysqli('SELECT enabled,webhook_url,webhook_secret,connect_timeout,request_timeout,fail_open,enforcement_mode FROM vicidial_external_login_webhook WHERE webhook_id=1 LIMIT 1',$link);
		if (!$rowResult)
			{
			error_log('VICIdial external login webhook configuration read failed; using local defaults');
			return $config;
			}
		$row=mysqli_fetch_assoc($rowResult);
		return vicidial_external_login_webhook_config_from_database_row($config,$row);
		}

	function vicidial_external_login_webhook_transport($url, $body, $headers, $connect_timeout, $timeout)
		{
		if (!function_exists('curl_init'))
			{return array('ok'=>0,'error'=>'cURL is unavailable');}
		$curl=curl_init($url);
		$response_body='';
		$response_too_large=false;
		curl_setopt($curl, CURLOPT_POST, true);
		curl_setopt($curl, CURLOPT_POSTFIELDS, $body);
		curl_setopt($curl, CURLOPT_HTTPHEADER, $headers);
		curl_setopt($curl, CURLOPT_CONNECTTIMEOUT, $connect_timeout);
		curl_setopt($curl, CURLOPT_TIMEOUT, $timeout);
		curl_setopt($curl, CURLOPT_FOLLOWLOCATION, false);
		curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true);
		curl_setopt($curl, CURLOPT_SSL_VERIFYHOST, 2);
		if (defined('CURLOPT_PROTOCOLS') && defined('CURLPROTO_HTTPS'))
			{curl_setopt($curl, CURLOPT_PROTOCOLS, CURLPROTO_HTTPS);}
		curl_setopt($curl, CURLOPT_WRITEFUNCTION, function($curl_handle,$chunk) use (&$response_body,&$response_too_large)
			{
			$chunk_length=strlen($chunk);
			if ((strlen($response_body)+$chunk_length) > VICIDIAL_EXTERNAL_LOGIN_WEBHOOK_MAX_RESPONSE_BYTES)
				{$response_too_large=true; return 0;}
			$response_body.=$chunk;
			return $chunk_length;
			});
		$response_ok=curl_exec($curl);
		$error=curl_error($curl);
		$status=(int)curl_getinfo($curl, CURLINFO_HTTP_CODE);
		curl_close($curl);
		if ($response_too_large)
			{return array('ok'=>0,'error'=>'response exceeded 16384 bytes');}
		if ($response_ok === false)
			{return array('ok'=>0,'error'=>($error ? $error : 'request failed'));}
		return array('ok'=>1,'status'=>$status,'body'=>$response_body);
		}

	function vicidial_external_login_webhook_authorize($config, $context, $transport=null)
		{
		$enabled=(int)(isset($config['enabled']) ? $config['enabled'] : 0);
		if ($enabled < 1)
			{return array('allow'=>true,'code'=>'disabled','message'=>'');}

		$url=trim((string)(isset($config['url']) ? $config['url'] : ''));
		$secret=(string)(isset($config['secret']) ? $config['secret'] : '');
		$fail_open=(int)(isset($config['fail_open']) ? $config['fail_open'] : 1);
		$connect_timeout=max(1,min(10,(int)(isset($config['connect_timeout']) ? $config['connect_timeout'] : 2)));
		$timeout=max($connect_timeout,min(15,(int)(isset($config['timeout']) ? $config['timeout'] : 3)));
		$enforcement_mode=strtoupper((string)(isset($config['enforcement_mode']) ? $config['enforcement_mode'] : 'ADVISORY'));
		if (!preg_match('/^(ADVISORY|ENFORCE)$/',$enforcement_mode)) {$enforcement_mode='ADVISORY';}
		$parts=parse_url($url);
		$secret_valid=(strlen($secret) >= 32 && strlen($secret) <= 255 && !preg_match('/[\x00-\x1F\x7F]/',$secret));
		if (!$url || !$secret_valid || !is_array($parts) || strtolower((string)(isset($parts['scheme']) ? $parts['scheme'] : '')) !== 'https' || empty($parts['host']) || !empty($parts['user']) || !empty($parts['pass']))
			{
			$error='configuration is incomplete or URL is not HTTPS';
			if ($fail_open > 0) {error_log("VICIdial external login webhook fail-open: $error"); return array('allow'=>true,'code'=>'webhook_unavailable','message'=>'');}
			return array('allow'=>false,'code'=>'webhook_unavailable','message'=>'Login authorization is temporarily unavailable.');
			}

		$timestamp=(string)time();
		$payload=array(
			'version'=>1,
			'event'=>'agent_login_authorization',
			'user'=>(string)(isset($context['user']) ? $context['user'] : ''),
			'client_ip'=>(string)(isset($context['client_ip']) ? $context['client_ip'] : ''),
			'campaign'=>(string)(isset($context['campaign']) ? $context['campaign'] : ''),
			'phone_login'=>(string)(isset($context['phone_login']) ? $context['phone_login'] : ''),
			'server_ip'=>(string)(isset($context['server_ip']) ? $context['server_ip'] : ''),
			'policy_mode'=>$enforcement_mode,
			'timestamp'=>$timestamp,
			'request_id'=>vicidial_external_login_webhook_request_id(),
			);
		$body=json_encode($payload);
		if (!is_string($body))
			{
			$error='unable to encode request';
			if ($fail_open > 0) {error_log("VICIdial external login webhook fail-open: $error"); return array('allow'=>true,'code'=>'webhook_unavailable','message'=>'');}
			return array('allow'=>false,'code'=>'webhook_unavailable','message'=>'Login authorization is temporarily unavailable.');
			}
		$signature=hash_hmac('sha256',$timestamp.'.'.$body,$secret);
		$headers=array('Content-Type: application/json','X-VICIdial-Timestamp: '.$timestamp,'X-VICIdial-Signature: sha256='.$signature);
		$transport=$transport ?: 'vicidial_external_login_webhook_transport';
		$response=call_user_func($transport,$url,$body,$headers,$connect_timeout,$timeout);
		if (empty($response['ok']) || (int)(isset($response['status']) ? $response['status'] : 0) < 200 || (int)(isset($response['status']) ? $response['status'] : 0) > 299)
			{
			$error=vicidial_external_login_webhook_clean_log_value((string)(isset($response['error']) ? $response['error'] : ('HTTP '.(int)(isset($response['status']) ? $response['status'] : 0))),'request failed');
			if ($fail_open > 0) {error_log("VICIdial external login webhook fail-open: $error"); return array('allow'=>true,'code'=>'webhook_unavailable','message'=>'');}
			return array('allow'=>false,'code'=>'webhook_unavailable','message'=>'Login authorization is temporarily unavailable.');
			}
		$decision=json_decode((string)(isset($response['body']) ? $response['body'] : ''),true);
		if (!is_array($decision) || !array_key_exists('allow',$decision) || !is_bool($decision['allow']) || !isset($decision['code']) || !is_string($decision['code']) || !isset($decision['message']) || !is_string($decision['message']))
			{
			if ($fail_open > 0) {error_log('VICIdial external login webhook fail-open: invalid response'); return array('allow'=>true,'code'=>'webhook_unavailable','message'=>'');}
			return array('allow'=>false,'code'=>'webhook_unavailable','message'=>'Login authorization is temporarily unavailable.');
			}
		$decision_code=vicidial_external_login_webhook_clean_code(isset($decision['code']) ? $decision['code'] : 'denied');
		$decision_message='';
		if (strlen(trim((string)$decision['message'])) > 0)
			{$decision_message=vicidial_external_login_webhook_clean_message($decision['message']);}
		if (!$decision['allow'])
			{
			if ($enforcement_mode === 'ADVISORY')
				{
				error_log("VICIdial external login webhook advisory override: $decision_code");
				return array('allow'=>true,'code'=>$decision_code,'message'=>$decision_message,'advisory_override'=>true);
				}
			return array('allow'=>false,'code'=>$decision_code,'message'=>($decision_message !== '' ? $decision_message : 'Login authorization was denied.'));
			}
		return array('allow'=>true,'code'=>$decision_code,'message'=>$decision_message);
		}
	}
