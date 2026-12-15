<?php
// taiga-auth-lab: gives the Tine admin an MFA PIN so it can log in via JSON-RPC
// despite areaLock(Tinebase_login, required). Runs in the tine-*-web container:
//   php /lab/tine_admin_pin.php <adminLogin> <pin>
// Idempotent. Lab only.
if (php_sapi_name() !== 'cli') { exit(1); }
[$_, $login, $pin] = $argv;
set_include_path('/etc/tine20' . PATH_SEPARATOR . get_include_path());
require_once '/usr/share/tine20/bootstrap.php';
Tinebase_Core::initFramework();
$admin = Tinebase_User::getInstance()->getFullUserByLoginName($login);
Tinebase_Core::set(Tinebase_Core::USER, $admin);
$cfgs = $admin->mfa_configs ?: new Tinebase_Record_RecordSet(Tinebase_Model_MFA_UserConfig::class);
if ($cfgs->find(Tinebase_Model_MFA_UserConfig::FLD_MFA_CONFIG_ID, 'PIN')) { echo "admin PIN already set\n"; exit(0); }
$cfgs->addRecord(new Tinebase_Model_MFA_UserConfig([
    Tinebase_Model_MFA_UserConfig::FLD_ID => 'lab-admin-pin',
    Tinebase_Model_MFA_UserConfig::FLD_MFA_CONFIG_ID => 'PIN',
    Tinebase_Model_MFA_UserConfig::FLD_CONFIG_CLASS => Tinebase_Model_MFA_PinUserConfig::class,
    Tinebase_Model_MFA_UserConfig::FLD_CONFIG => [Tinebase_Model_MFA_PinUserConfig::FLD_PIN => $pin],
    Tinebase_Model_MFA_UserConfig::FLD_NOTE => 'lab',
]));
$admin->mfa_configs = $cfgs;
Admin_Controller_User::getInstance()->update($admin);
echo "admin PIN set\n";
