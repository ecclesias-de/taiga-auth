from django.contrib import admin, messages

from taiga_contrib_authcore import audit
from taiga_contrib_authcore.policy import revoke_all_tokens

from . import totp
from .models import MfaThrottle, TotpDevice


@admin.register(TotpDevice)
class TotpDeviceAdmin(admin.ModelAdmin):
    list_display = ("user", "name", "confirmed_at", "created_at")
    search_fields = ("user__username", "user__email")
    raw_id_fields = ("user",)
    readonly_fields = ("confirmed_at", "last_used_step", "created_at")
    actions = ["reset_mfa"]

    def has_add_permission(self, request):
        return False

    @admin.action(description="Reset MFA (TOTP + recovery codes) – new setup at next login")
    def reset_mfa(self, request, queryset):
        users = {d.user for d in queryset.select_related("user")}
        for user in users:
            totp.reset_user(user)
            revoke_all_tokens(user, by=request.user, request=request, reason="mfa_reset")
            audit.record("totp_reset_admin", request=request, user=user, by=request.user.username)
        messages.info(request, f"MFA reset for {len(users)} users")


@admin.register(MfaThrottle)
class MfaThrottleAdmin(admin.ModelAdmin):
    list_display = ("key", "failures", "lock_count", "locked_until", "updated_at")
    search_fields = ("key",)
    actions = ["unlock"]

    @admin.action(description="Unlock")
    def unlock(self, request, queryset):
        queryset.update(failures=0, lock_count=0, locked_until=None)
        audit.record("mfa_unlocked", request=request, keys=[t.key for t in queryset])
