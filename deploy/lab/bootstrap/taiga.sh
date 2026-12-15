#!/usr/bin/env bash
# Taiga bootstrap (idempotent): breakglass admin + lab TOTP, IdPs, project "Lab"
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env.lab; set +a
DC="docker compose --env-file .env.lab"
M() { $DC exec -T -e TINE_A_RP_SECRET -e TINE_B_RP_SECRET -e MOCK_IDP_SECRET=mock-secret taiga-back python manage.py "$@"; }
$DC exec -T taiga-back python manage.py shell -c "
from django.contrib.auth import get_user_model
U = get_user_model()
u, created = U.objects.get_or_create(username='admin', defaults={'email': 'admin@taiga.test', 'full_name': 'Lab Admin', 'is_superuser': True, 'is_staff': True})
u.set_password('$TAIGA_ADMIN_PASSWORD'); u.is_superuser = u.is_staff = True; u.save()
print('admin', 'created' if created else 'updated')"
docker cp taiga/seed.json "$($DC ps -q taiga-back):/tmp/seed.json"
M authcore_seed /tmp/seed.json
M mfa_lab_enroll admin "$LAB_ADMIN_TOTP_SECRET"
$DC exec -T taiga-back python manage.py shell < taiga/seed_project.py
