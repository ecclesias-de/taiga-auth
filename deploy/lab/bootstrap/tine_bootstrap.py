"""taiga-auth-lab: bootstrap a Tine instance as an OIDC IdP for Taiga (idempotent).

Run in the lab network (e.g. in the taiga-back container):
    python tine_bootstrap.py <tine-slug> <tine-base-url> <rp-secret> <user>...
    user = login:email:First:Last

Prerequisite: the admin has an MFA PIN (tine_admin_pin.php), because the login
area lock is `required`. All other steps go through JSON-RPC, as an operator
would do them in production.
"""
import json
import os
import sys

import requests

ADMIN = os.environ.get("TINE_ADMIN_USER", "tineadmin")
ADMIN_PW = os.environ["TINE_ADMIN_PASSWORD"]
PIN = os.environ["LAB_MFA_PIN"]
USER_PW = os.environ["LAB_USER_PASSWORD"]
TAIGA = os.environ.get("TAIGA_URL", "http://taiga.test")


class Tine:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.s = requests.Session()
        self.s.headers.update({
            "Content-Type": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "X-Tine20-Request-Type": "JSON",
        })
        self.id = 0

    def call(self, method, **params):
        self.id += 1
        r = self.s.post(f"{self.base}/index.php", data=json.dumps(
            {"jsonrpc": "2.0", "method": method, "params": params, "id": self.id}), timeout=60)
        r.raise_for_status()
        data = r.json()
        if "error" in data:
            raise RuntimeError(f"{method}: {data['error'].get('message')} {(data['error'].get('data') or {}).get('message', '')}")
        return data["result"]

    def login(self):
        res = self.call("Tinebase.login", username=ADMIN, password=ADMIN_PW,
                        MFAUserConfigId="lab-admin-pin", MFAPassword=PIN)
        assert res.get("success"), res
        self.s.headers["X-Tine20-JsonKey"] = res["jsonKey"]
        self.s.cookies.set("TINE20SESSID", res["sessionId"])


def ensure_user(t, login, email, first, last):
    found = t.call("Admin.getUsers", filter=login, sort="accountLoginName", dir="ASC", start=0, limit=50)
    existing = [u for u in found.get("results", []) if u["accountLoginName"] == login]
    if existing:
        print(f"  user {login}: exists")
        return existing[0]
    groups = t.call("Admin.getGroups", filter="Users", sort="name", dir="ASC", start=0, limit=50)
    users_group = next(g for g in groups["results"] if g["name"] == "Users")
    rec = {
        "accountPrimaryGroup": users_group["id"],
        "accountLoginName": login,
        "accountFirstName": first,
        "accountLastName": last,
        "accountEmailAddress": email,
        "accountPassword": USER_PW,
        "accountStatus": "enabled",
        "mfa_configs": [{
            "id": f"lab-pin-{login}",
            "mfa_config_id": "PIN",
            "config_class": "Tinebase_Model_MFA_PinUserConfig",
            "config": {"pin": PIN},
            "note": "lab",
        }],
    }
    res = t.call("Admin.saveUser", recordData=rec)
    if res.get("status") == "failure":
        raise RuntimeError(res)
    print(f"  user {login}: created ({res['accountId']})")
    return res


def ensure_rp(t, slug, secret):
    name = "taiga"  # = OIDC client_id (Tine looks up clients by RP name)
    redirect = f"{TAIGA}/api/v1/auth-ext/oidc/{slug}/callback"
    found = t.call("SSO.searchRelyingPartys",
                   filter=[{"field": "name", "operator": "equals", "value": name}], paging={})
    rec = {
        "name": name,
        "label": "Taiga",
        "description": "taiga-auth-lab",
        "config_class": "SSO_Model_OAuthOIdRPConfig",
        "config": {"redirect_urls": [redirect], "secret": secret, "is_confidential": True},
    }
    if found.get("results"):
        rec = {**found["results"][0], **{k: rec[k] for k in ("label", "config_class")}}
        rec["config"] = {**(found["results"][0].get("config") or {}),
                         "redirect_urls": [redirect], "secret": secret, "is_confidential": True}
        t.call("SSO.saveRelyingParty", recordData=rec, duplicateCheck=False)
        print(f"  relying party {name}: updated")
    else:
        t.call("SSO.saveRelyingParty", recordData=rec, duplicateCheck=True)
        print(f"  relying party {name}: created")


def main():
    slug, base, secret, *users = sys.argv[1:]
    t = Tine(base)
    t.login()
    print(f"{slug} ({base})")
    for u in users:
        ensure_user(t, *u.split(":"))
    ensure_rp(t, slug, secret)


if __name__ == "__main__":
    main()
