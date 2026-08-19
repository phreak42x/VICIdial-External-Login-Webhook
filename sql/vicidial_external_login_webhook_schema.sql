-- VICIdial external agent-login webhook configuration.
-- This generic table deliberately defaults to disabled and fail-open.
CREATE TABLE IF NOT EXISTS `vicidial_external_login_webhook` (
  `webhook_id` TINYINT UNSIGNED NOT NULL,
  `enabled` ENUM('0','1') NOT NULL DEFAULT '0',
  `webhook_url` VARCHAR(512) NOT NULL DEFAULT '',
  `webhook_secret` VARCHAR(255) NOT NULL DEFAULT '',
  `connect_timeout` TINYINT UNSIGNED NOT NULL DEFAULT 2,
  `request_timeout` TINYINT UNSIGNED NOT NULL DEFAULT 3,
  `fail_open` ENUM('0','1') NOT NULL DEFAULT '1',
  `enforcement_mode` ENUM('ADVISORY','ENFORCE') NOT NULL DEFAULT 'ADVISORY',
  `modified_date` DATETIME NOT NULL,
  `modified_by` VARCHAR(20) NOT NULL DEFAULT '',
  PRIMARY KEY (`webhook_id`)
) ENGINE=MyISAM DEFAULT CHARSET=utf8;

INSERT IGNORE INTO `vicidial_external_login_webhook`
  (`webhook_id`,`enabled`,`webhook_url`,`webhook_secret`,`connect_timeout`,`request_timeout`,`fail_open`,`enforcement_mode`,`modified_date`,`modified_by`)
VALUES
  (1,'0','', '',2,3,'1','ADVISORY',NOW(),'');
