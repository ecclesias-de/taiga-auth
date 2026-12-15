
# ---- taiga-auth plugins (appended to settings/config.py) ------------------
from taiga_contrib_authcore.settings_append import apply as _taiga_auth_apply  # noqa: E402
_taiga_auth_apply(globals())
