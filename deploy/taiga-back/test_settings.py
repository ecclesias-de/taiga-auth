# pytest settings for the plugins: Taiga test config + plugins, DB in the lab
import os
from tests.config import *  # noqa: F401,F403

DATABASES["default"].update({  # noqa: F405
    "HOST": os.getenv("POSTGRES_HOST", "taiga-db"),
    "USER": os.getenv("POSTGRES_USER", "taiga"),
    "PASSWORD": os.getenv("POSTGRES_PASSWORD", "taiga"),
    "NAME": "taiga_auth_test",
})
os.environ.setdefault("TAIGA_AUTH_ENC_KEY", "bGFiLWR1bW15LWtleS1ub3QtZm9yLXByb2R1Y3Rpb24=")
os.environ.setdefault("TAIGA_AUTH_BREAKGLASS_NETWORKS", "10.99.0.0/16")
os.environ.setdefault("TAIGA_AUTH_TRUSTED_PROXIES", "")
os.environ.setdefault("TAIGA_AUTH_AGENTS", "True")
os.environ.setdefault("TAIGA_AUTH_AGENT_NETWORKS", "127.0.0.0/8")
from taiga_contrib_authcore.settings_append import apply  # noqa: E402
apply(globals())
TAIGA_AUTH["AUDIT_STDOUT"] = False  # noqa: F405
