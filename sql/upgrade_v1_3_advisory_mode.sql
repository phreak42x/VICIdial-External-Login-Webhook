-- Idempotent v1.2.x to v1.3.x upgrade for the optional login webhook.
-- Existing installations begin in non-blocking advisory mode.
SET @external_hook_mode_exists = (
  SELECT COUNT(*)
  FROM information_schema.COLUMNS
  WHERE TABLE_SCHEMA = DATABASE()
    AND TABLE_NAME = 'vicidial_external_login_webhook'
    AND COLUMN_NAME = 'enforcement_mode'
);
SET @external_hook_mode_sql = IF(
  @external_hook_mode_exists = 0,
  'ALTER TABLE vicidial_external_login_webhook ADD COLUMN enforcement_mode ENUM(''ADVISORY'',''ENFORCE'') NOT NULL DEFAULT ''ADVISORY'' AFTER fail_open',
  'SELECT 1'
);
PREPARE external_hook_mode_stmt FROM @external_hook_mode_sql;
EXECUTE external_hook_mode_stmt;
DEALLOCATE PREPARE external_hook_mode_stmt;

UPDATE vicidial_external_login_webhook
SET enforcement_mode='ADVISORY'
WHERE webhook_id=1;
