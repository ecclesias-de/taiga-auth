from django.contrib import admin

from .models import OidcLoginState


@admin.register(OidcLoginState)
class OidcLoginStateAdmin(admin.ModelAdmin):
    list_display = ("idp", "created_at", "used_at", "next_url", "reauth")
    list_filter = ("idp",)
    readonly_fields = [f.name for f in OidcLoginState._meta.fields]

    def has_add_permission(self, request):
        return False
