"""Django admin login without the mfa plugin: refused.

The admin uses session logins (not JWT), so the login policies do not apply there. Without a
second factor the admin would be reachable with a password alone. The mfa plugin replaces this
form with its TOTP form.
"""
from django import forms
from django.contrib.admin.forms import AdminAuthenticationForm


class DisabledAdminAuthenticationForm(AdminAuthenticationForm):
    def clean(self):
        raise forms.ValidationError(
            "Admin login requires the mfa plugin (TAIGA_AUTH_PLUGINS).", code="mfa_plugin_missing")
