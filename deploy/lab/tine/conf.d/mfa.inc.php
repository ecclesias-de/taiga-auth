<?php
// taiga-auth-lab: MFA required at login.
// PIN for automated tests, Authenticator App (TOTP) for manual tests.
// NOTE: no mfa_bypass_netmasks. The Docker network is private and would otherwise bypass MFA.
return [
    'mfa' => [
        'records' => [
            [
                'id' => 'PIN',
                'allow_self_service' => true,
                'provider_config_class' => 'Tinebase_Model_MFA_PinConfig',
                'provider_config' => [],
                'provider_class' => 'Tinebase_Auth_MFA_PinAdapter',
                'user_config_class' => 'Tinebase_Model_MFA_PinUserConfig',
            ],
            [
                'id' => 'Authenticator App',
                'allow_self_service' => true,
                'provider_config_class' => 'Tinebase_Model_MFA_TOTPConfig',
                'provider_config' => [],
                'provider_class' => 'Tinebase_Auth_MFA_HTOTPAdapter',
                'user_config_class' => 'Tinebase_Model_MFA_TOTPUserConfig',
            ],
        ],
    ],
    'areaLocks' => [
        'records' => [
            [
                'area_name' => 'login',
                'areas' => ['Tinebase_login'],
                'mfas' => ['PIN', 'Authenticator App'],
                'validity' => 'session',
                'policy' => 'required',
            ],
        ],
    ],
];
