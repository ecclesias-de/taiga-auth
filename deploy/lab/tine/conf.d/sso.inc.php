<?php
// taiga-auth-lab: Tine as OIDC IdP (SAML not needed)
return [
    'SSO' => [
        'pwdLessLogin' => 'both',
        'oauth2' => ['enabled' => true],
        'saml2' => ['enabled' => false],
    ],
];
