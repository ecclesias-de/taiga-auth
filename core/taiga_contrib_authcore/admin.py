import json

from django import forms
from django.contrib import admin, messages
from django.http import HttpResponse
from django.utils.html import format_html

from . import audit
from .models import AuthEvent, ExternalIdentity, IdentityProvider, UserAuthPolicy
from .policy import revoke_all_tokens, set_policy


class IdentityProviderForm(forms.ModelForm):
    client_secret = forms.CharField(required=False, widget=forms.PasswordInput(render_value=False),
                                    help_text="Leave empty = unchanged. Stored encrypted.")

    class Meta:
        model = IdentityProvider
        fields = "__all__"

    def save(self, commit=True):
        obj = super().save(commit=False)
        if self.cleaned_data.get("client_secret"):
            obj.client_secret = self.cleaned_data["client_secret"]
        if commit:
            obj.save()
        return obj


@admin.register(IdentityProvider)
class IdentityProviderAdmin(admin.ModelAdmin):
    form = IdentityProviderForm
    list_display = ("slug", "label", "issuer", "enabled", "mfa_display", "email_trusted_display",
                    "allow_auto_provision")
    list_filter = ("enabled", "mfa_policy")

    @admin.display(description="MFA")
    def mfa_display(self, obj):
        if obj.mfa_policy == IdentityProvider.MFA_TRUST_CONTRACT:
            return format_html('<b style="color:#b00">⚠ trust_contract (not checked)</b>')
        return "require_claim"

    @admin.display(description="email_trusted")
    def email_trusted_display(self, obj):
        return format_html('<b style="color:#b00">⚠ yes</b>') if obj.email_trusted else "no"

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        audit.record("idp_changed", request=request, user=request.user, idp=obj.slug,
                     fields=sorted(form.changed_data))


@admin.register(ExternalIdentity)
class ExternalIdentityAdmin(admin.ModelAdmin):
    list_display = ("idp", "sub", "user", "email_at_link", "created_at", "last_login_at")
    list_filter = ("idp",)
    search_fields = ("sub", "user__username", "user__email", "email_at_link")
    raw_id_fields = ("user",)
    readonly_fields = ("created_at", "last_login_at")

    def delete_model(self, request, obj):
        audit.record("identity_unlinked", request=request, user=obj.user, idp=obj.idp.slug,
                     sub=obj.sub, by=request.user.username)
        super().delete_model(request, obj)


@admin.register(UserAuthPolicy)
class UserAuthPolicyAdmin(admin.ModelAdmin):
    list_display = ("user", "mode", "idp", "allow_local", "updated_by", "updated_at")
    list_filter = ("mode", "idp", "allow_local")
    search_fields = ("user__username", "user__email")
    raw_id_fields = ("user",)
    readonly_fields = ("token_epoch", "updated_by", "updated_at")
    actions = ["revoke_tokens"]

    def save_model(self, request, obj, form, change):
        # every change goes through set_policy -> audit + token epoch +1
        set_policy(obj.user, obj.mode, obj.idp, by=request.user, request=request, allow_local=obj.allow_local)

    @admin.action(description="Invalidate all tokens of the selected users (log out)")
    def revoke_tokens(self, request, queryset):
        for pol in queryset.select_related("user"):
            revoke_all_tokens(pol.user, by=request.user, request=request, reason="admin")
        messages.info(request, f"{queryset.count()} users logged out")


@admin.register(AuthEvent)
class AuthEventAdmin(admin.ModelAdmin):
    list_display = ("created_at", "event", "success", "user_repr", "method", "idp_slug", "ip")
    list_filter = ("event", "success", "method", "idp_slug")
    search_fields = ("user_repr", "ip")
    date_hierarchy = "created_at"
    actions = ["export_jsonl"]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    @admin.action(description="Export as JSON lines")
    def export_jsonl(self, request, queryset):
        body = "\n".join(json.dumps(audit.as_dict(e), ensure_ascii=False) for e in queryset) + "\n"
        resp = HttpResponse(body, content_type="application/x-ndjson")
        resp["Content-Disposition"] = 'attachment; filename="taiga-auth-audit.jsonl"'
        return resp
