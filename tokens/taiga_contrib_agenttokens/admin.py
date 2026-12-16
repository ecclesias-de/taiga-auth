from django import forms
from django.contrib import admin, messages

from . import services
from .models import AccessToken, AgentTwin


@admin.register(AccessToken)
class AccessTokenAdmin(admin.ModelAdmin):
    list_display = ("prefix", "name", "user", "scopes", "expires_at", "last_used_at", "revoked_at")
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


class AgentTwinForm(forms.ModelForm):
    class Meta:
        model = AgentTwin
        fields = ("owner", "agent_type")


@admin.register(AgentTwin)
class AgentTwinAdmin(admin.ModelAdmin):
    form = AgentTwinForm
    list_display = ("twin_username", "twin", "owner", "agent_type", "created_at")
    raw_id_fields = ("owner",)
    search_fields = ("twin__username", "owner__username")

    @admin.display(description="twin username", ordering="twin__username")
    def twin_username(self, obj):
        return obj.twin.username

    def get_readonly_fields(self, request, obj=None):
        return ("owner", "agent_type") if obj else ()

    def save_model(self, request, obj, form, change):
        if change:
            return super().save_model(request, obj, form, change)
        rel = services.create_twin(obj.owner, obj.agent_type, by=request.user, request=request)
        obj.pk, obj.twin = rel.pk, rel.twin
        messages.info(request, f"Twin {rel.twin.username} created. Next: add it to the projects "
                               f"with the role 'Agent'.")
