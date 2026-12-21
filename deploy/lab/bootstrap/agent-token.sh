#!/usr/bin/env bash
# Lab only: an access token for an agent, without the UI (for integration tests, e.g. taiga-mcp).
#   ./deploy/lab/bootstrap/agent-token.sh [user] [agent] [scope] [act_as] [days]
#     user    Taiga username, created as a local account if missing (default: mcp-tester)
#     agent   short name of the agent (default: mcp) -> account <user>-agent-<agent>
#     scope   read | write (default: write)
#     act_as  agent | both | human (default: agent)
#     days    validity, at most 30 with an agent (default: 7)
# The user becomes a member of the project "Lab" (role "Back"), the agent joins it with the agent role.
# Prints the token (only shown once). Requires the lab (make lab-up lab-seed) with agents switched on.
set -euo pipefail
cd "$(dirname "$0")/.."
U=${1:-mcp-tester} A=${2:-mcp} S=${3:-write} ACT=${4:-agent} D=${5:-7}
OUT=$(docker compose --env-file .env.lab exec -T -u taiga -e U="$U" -e A="$A" -e S="$S" -e ACT="$ACT" -e D="$D" taiga-back \
  python manage.py shell -c '
import os
from django.contrib.auth import get_user_model
from taiga.projects.models import Membership, Project
from taiga_contrib_authcore.policy import get_policy, set_policy
from taiga_contrib_agenttokens import agents, services
u, a, act = os.environ["U"], os.environ["A"], os.environ["ACT"]
user, created = get_user_model().objects.get_or_create(username=u, defaults={"email": f"{u}@taiga.test", "full_name": u})
if created or get_policy(user) is None:
    user.set_unusable_password(); user.save()
    set_policy(user, "local_mfa")
project = Project.objects.get(slug="lab")
role = project.roles.get(slug="back")
m = Membership.objects.filter(project=project, user=user).first()
if m is None:
    Membership.objects.create(project=project, user=user, role=role, email=user.email)
elif m.role_id != role.id and not m.is_admin:
    m.role = role; m.save()
twin = None
if act != "human":
    if not agents.enabled():
        raise SystemExit("agents are switched off (TAIGA_AUTH_AGENTS)")
    twin = user.agent_twins.filter(name=a, active=True).first() or agents.create_twin(user, a)
scopes = ["read", "write"] if os.environ["S"] == "write" else ["read"]
tok, plain = services.create_token(creator=user, name=f"lab {act} token", scopes=scopes,
                                   expires_in_days=int(os.environ["D"]), allow_human=act != "agent", twin=twin)
import sys
print(f"user {user.username}, acts as {tok.actors}, agent {twin.twin.username if twin else None}", file=sys.stderr)
print(plain)
')
echo "$OUT" | sed '$d' >&2   # audit lines (JSON on stdout of the shell)
echo "$OUT" | tail -n 1
