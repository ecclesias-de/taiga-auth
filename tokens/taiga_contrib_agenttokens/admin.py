from django.contrib import admin, messages

from . import agents, services
from .models import AccessToken, AgentTwin, ProjectAgentSettings, TwinProjectState


@admin.register(AccessToken)
class AccessTokenAdmin(admin.ModelAdmin):
    list_display = ("prefix", "name", "user", "allow_human", "twin", "default_actor", "scopes", "expires_at",
                    "last_used_at", "revoked_at")
    list_filter = ("revoked_at",)
    search_fields = ("prefix", "name", "user__username")
    readonly_fields = [f.name for f in AccessToken._meta.fields]
    actions = ["revoke_tokens"]

    def has_add_permission(self, request):
        return False  # tokens only via the endpoint (fresh proof, plaintext shown once)

    @admin.action(description="Revoke tokens")
    def revoke_tokens(self, request, queryset):
        for tok in queryset:
            services.revoke(tok, request.user, request=request)
        messages.info(request, f"{queryset.count()} tokens revoked")


@admin.register(AgentTwin)
class AgentTwinAdmin(admin.ModelAdmin):
    """Twins are created by their owners (Access tokens page). The admin can only look and deactivate."""
    list_display = ("twin_username", "twin", "owner", "name", "active", "act_id", "mail_mode", "created_at")
    list_filter = ("active",)
    search_fields = ("twin__username", "owner__username", "name", "act_id")
    readonly_fields = ("twin", "owner", "name", "act_id", "mail_mode", "active", "created_at")
    actions = ["deactivate", "resync"]

    def has_add_permission(self, request):
        return False

    @admin.display(description="twin username", ordering="twin__username")
    def twin_username(self, obj):
        return obj.twin.username

    @admin.action(description="Deactivate (revoke tokens, remove memberships)")
    def deactivate(self, request, queryset):
        for rel in queryset:
            agents.deactivate_twin(rel, by=request.user, request=request)
        messages.info(request, f"{queryset.count()} twins deactivated")

    @admin.action(description="Re-sync memberships")
    def resync(self, request, queryset):
        for rel in queryset:
            agents.sync_user_state(rel)
            agents.sync_twin(rel)
        messages.info(request, f"{queryset.count()} twins synced")


@admin.register(ProjectAgentSettings)
class ProjectAgentSettingsAdmin(admin.ModelAdmin):
    list_display = ("project", "default_role")
    readonly_fields = ("project",)
    raw_id_fields = ("default_role",)

    def has_add_permission(self, request):
        return False


@admin.register(TwinProjectState)
class TwinProjectStateAdmin(admin.ModelAdmin):
    list_display = ("twin", "project", "state", "role", "changed_at")
    list_filter = ("state",)
    readonly_fields = ("twin", "project", "state", "role", "changed_at")

    def has_add_permission(self, request):
        return False
