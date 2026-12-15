"""Django admin login (/admin/) only with password + TOTP, only for staff with local policy.
(The middleware additionally restricts /admin/ to ADMIN_NETWORKS.)"""
from django import forms
from django.contrib.admin.forms import AdminAuthenticationForm
from django.core.exceptions import ValidationError

from taiga_contrib_authcore import audit
from taiga_contrib_authcore.policy import PolicyDenied, assert_can_issue

from . import throttle, totp
from taiga_contrib_authcore.netutil import client_ip


class MfaAdminAuthenticationForm(AdminAuthenticationForm):
    otp_code = forms.CharField(label="TOTP code", max_length=12, required=True,
                               widget=forms.TextInput(attrs={"autocomplete": "one-time-code"}))

    def clean(self):
        ip = client_ip(self.request) if self.request else None
        try:
            throttle.assert_not_locked(throttle.keys(ip=ip))
        except Exception:
            raise ValidationError("Too many failed attempts.", code="locked")
        try:
            cleaned = super().clean()  # username/password + is_staff
        except ValidationError:
            throttle.fail(throttle.keys(ip=ip))
            audit.record("admin_login_failed", request=self.request, success=False,
                         user_repr=str(self.data.get("username", ""))[:255])
            raise
        user = self.get_user()
        keys = throttle.keys(user=user, ip=ip)
        try:
            throttle.assert_not_locked(keys)
            assert_can_issue(user, "local_mfa", self.request)
        except (PolicyDenied, Exception):
            audit.record("admin_login_denied", request=self.request, user=user, success=False)
            raise ValidationError(self.error_messages["invalid_login"], code="invalid_login",
                                  params={"username": self.username_field.verbose_name})
        dev = totp.confirmed_device(user)
        if dev is None or not totp.verify(dev, self.cleaned_data.get("otp_code")):
            throttle.fail(keys)
            audit.record("admin_login_failed", request=self.request, user=user, success=False, reason="totp")
            raise ValidationError(self.error_messages["invalid_login"], code="invalid_login",
                                  params={"username": self.username_field.verbose_name})
        throttle.success(keys)
        audit.record("admin_login_ok", request=self.request, user=user, method="local_mfa")
        return cleaned
