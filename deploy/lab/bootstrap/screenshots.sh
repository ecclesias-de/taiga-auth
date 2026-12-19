#!/usr/bin/env bash
# README screenshots (docs/screenshots/): demo accounts, then Playwright in the e2e container.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
cd "$ROOT/deploy/lab"
LAB="docker compose --env-file .env.lab"
PW=${DEMO_PASSWORD:-Demo-Password-123!}
$LAB exec -T -e DEMO_PASSWORD="$PW" taiga-back python manage.py shell -c "
import os
from django.contrib.auth import get_user_model
from taiga_contrib_authcore.models import IdentityProvider
from taiga_contrib_authcore.policy import set_policy
from taiga_contrib_mfa import totp
User = get_user_model()
pw = os.environ['DEMO_PASSWORD']
for username, email, name in [('jane', 'jane@example.org', 'Jane Doe'), ('dora', 'dora@intern.test', 'Dora Demo')]:
    u, _ = User.objects.get_or_create(username=username, defaults={'email': email, 'full_name': name,
                                      'verified_email': True, 'accepted_terms': True, 'read_new_terms': True})
    u.set_password(pw); u.save()
    totp.reset_user(u)  # fresh TOTP setup for the screenshots
set_policy(User.objects.get(username='jane'), 'local_mfa')
set_policy(User.objects.get(username='dora'), 'idp', IdentityProvider.objects.get(slug='tine-a'), allow_local=True)
# alice: member of the lab project (dashboard), no old tokens from test runs
from taiga.projects.models import Membership, Project
from taiga_contrib_agenttokens.models import AccessToken
alice = User.objects.get(username='alice')
lab = Project.objects.get(slug='lab')
m, _ = Membership.objects.get_or_create(user=alice, project=lab, defaults={'role': lab.roles.get(slug='back')})
if m.role.slug != 'back':
    m.role = lab.roles.get(slug='back'); m.save()
AccessToken.objects.filter(created_by=alice).delete()
from taiga_contrib_agenttokens import agents
from taiga_contrib_agenttokens.models import AgentTwin
for rel in AgentTwin.objects.filter(owner=alice, active=True).exclude(name='assistant'):
    agents.deactivate_twin(rel)  # only the demo agent on the screenshot
print('demo accounts ready')
"
$LAB --profile test run --rm -e DEMO_PASSWORD="$PW" e2e python tools/screenshots.py
mkdir -p "$ROOT/docs/screenshots"
cp e2e/results/screenshots/*.png "$ROOT/docs/screenshots/"
ls -la "$ROOT/docs/screenshots"
