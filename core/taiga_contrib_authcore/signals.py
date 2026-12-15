"""Deactivating a user invalidates their JWTs immediately (epoch +1)."""
from django.conf import settings
from django.db.models import F
from django.db.models.signals import pre_save
from django.dispatch import receiver


@receiver(pre_save, sender=settings.AUTH_USER_MODEL, dispatch_uid="authcore_user_deactivated")
def _user_deactivated(sender, instance, **kwargs):
    if not instance.pk or instance.is_active:
        return
    was_active = sender.objects.filter(pk=instance.pk, is_active=True).exists()
    if was_active:
        from .models import UserAuthPolicy
        UserAuthPolicy.objects.filter(user_id=instance.pk).update(token_epoch=F("token_epoch") + 1)
