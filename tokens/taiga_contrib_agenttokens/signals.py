"""Signal handlers: keep twins in line with their owners' memberships, roles and accounts.
Changes made by agents.py itself run inside context.syncing() and are ignored here."""
from django.apps import apps
from django.contrib.auth import get_user_model
from django.db.models import signals

from taiga_contrib_authcore import audit

from . import agents, context
from .models import AgentTwin, ProjectAgentSettings, TwinProjectState


def _safe(fn):
    """Agent bookkeeping must never break Taiga's own operations (imports, tests of other apps)."""
    def wrapper(*args, **kwargs):
        if kwargs.get("raw") or context.is_syncing() or not agents.enabled():
            return
        return fn(*args, **kwargs)
    return wrapper


def project_pre_delete(sender, instance, **kwargs):
    context.mark_deleting("project", instance.pk)


def project_post_delete(sender, instance, **kwargs):
    context.unmark_deleting("project", instance.pk)


def user_pre_delete(sender, instance, **kwargs):
    context.mark_deleting("user", instance.pk)
    # the person's agents lose their owner: deactivate the accounts (history stays)
    twin_ids = list(AgentTwin.objects.filter(owner=instance).values_list("twin_id", flat=True))
    if twin_ids:
        get_user_model().objects.filter(pk__in=twin_ids).update(is_active=False)


def user_post_delete(sender, instance, **kwargs):
    context.unmark_deleting("user", instance.pk)


def _skip_membership(instance):
    return context.is_deleting("project", instance.project_id) or context.is_deleting("user", instance.user_id)


@_safe
def project_post_save(sender, instance, created, **kwargs):
    if created and agents.enabled() and not getattr(instance, "_importing", False):
        agents.ensure_agent_role(instance)


@_safe
def membership_post_save(sender, instance, created, **kwargs):
    if instance.user_id is None or _skip_membership(instance):
        return
    rel = agents.twin_rel(instance.user)
    if rel is None:
        agents.sync_owner_project(instance.user, instance.project)
        return
    # a project admin added or changed the twin (invitation, role change): explicit decision,
    # clears an exclusion - the subset rule still applies
    TwinProjectState.objects.filter(twin=rel, project=instance.project).delete()
    if created:
        audit.record("twin_added_by_admin", user=rel.twin, project=instance.project.slug,
                     role=getattr(instance.role, "name", None), by=_by())
    agents.sync_twin_project(rel, instance.project)


@_safe
def membership_post_delete(sender, instance, **kwargs):
    if instance.user_id is None or _skip_membership(instance):
        return
    User = get_user_model()
    user = User.objects.filter(pk=instance.user_id).first()
    if user is None:  # user is being deleted
        return
    rel = agents.twin_rel(user)
    if rel is None:
        agents.sync_owner_project(user, instance.project)
        return
    Membership = apps.get_model("projects", "Membership")
    if Membership.objects.filter(project=instance.project, user=rel.owner).exists():
        TwinProjectState.objects.update_or_create(twin=rel, project=instance.project,
                                                  defaults={"state": TwinProjectState.EXCLUDED, "role": None})
        audit.record("twin_excluded", user=rel.twin, project=instance.project.slug, by=_by())


@_safe
def role_post_save(sender, instance, created, **kwargs):
    if not created and instance.project_id and not context.is_deleting("project", instance.project_id):
        agents.sync_project(instance.project)


@_safe
def role_pre_delete(sender, instance, **kwargs):
    """Default agent role deleted: the role its members are moved to (moveTo) becomes the default."""
    if context.is_deleting("project", instance.project_id):
        return
    s = ProjectAgentSettings.objects.filter(default_role=instance).first()
    if s is None:
        return
    req = context.get_request()
    move_to = req.GET.get("moveTo") if req is not None else None
    Role = apps.get_model("users", "Role")
    target = Role.objects.filter(pk=move_to, project_id=instance.project_id).exclude(pk=instance.pk).first() \
        if move_to and str(move_to).isdigit() else None
    # applied in post_delete: Django's SET_NULL update of the deletion runs after pre_delete
    instance._taiga_auth_new_default = (s.pk, target.pk if target else None)


@_safe
def role_post_delete(sender, instance, **kwargs):
    if context.is_deleting("project", instance.project_id):
        return
    new_default = getattr(instance, "_taiga_auth_new_default", None)
    if new_default:
        ProjectAgentSettings.objects.filter(pk=new_default[0]).update(default_role_id=new_default[1])
    Project = apps.get_model("projects", "Project")
    project = Project.objects.filter(pk=instance.project_id).first()
    if project is not None:
        agents.sync_project(project)


@_safe
def user_pre_save(sender, instance, **kwargs):
    if not instance.pk or agents.is_twin(instance):
        return
    old = sender.objects.filter(pk=instance.pk).values("photo", "full_name", "is_active").first()
    instance._taiga_auth_old = old


@_safe
def user_post_save(sender, instance, created, **kwargs):
    old = getattr(instance, "_taiga_auth_old", None)
    if created or old is None:
        return
    rels = list(AgentTwin.objects.select_related("twin", "owner").filter(owner=instance))
    if not rels:
        return
    photo_changed = (old["photo"] or "") != (instance.photo.name if instance.photo else "")
    for rel in rels:
        rel.owner = instance
        if old["full_name"] != instance.full_name or old["is_active"] != instance.is_active:
            agents.sync_user_state(rel)
            if old["is_active"] != instance.is_active:
                agents.sync_twin(rel)
        if photo_changed or old["full_name"] != instance.full_name:
            agents.update_avatar(rel)


def _by():
    req = context.get_request()
    user = getattr(req, "user", None) if req is not None else None
    return getattr(user, "username", None) if user is not None and user.is_authenticated else None


def connect():
    Project = apps.get_model("projects", "Project")
    Membership = apps.get_model("projects", "Membership")
    Role = apps.get_model("users", "Role")
    User = get_user_model()
    uid = "taiga_contrib_agenttokens"
    signals.post_save.connect(project_post_save, sender=Project, dispatch_uid=f"{uid}_project_post_save")
    signals.pre_delete.connect(project_pre_delete, sender=Project, dispatch_uid=f"{uid}_project_pre_delete")
    signals.post_delete.connect(project_post_delete, sender=Project, dispatch_uid=f"{uid}_project_post_delete")
    signals.pre_delete.connect(user_pre_delete, sender=User, dispatch_uid=f"{uid}_user_pre_delete")
    signals.post_delete.connect(user_post_delete, sender=User, dispatch_uid=f"{uid}_user_post_delete")
    signals.post_save.connect(membership_post_save, sender=Membership, dispatch_uid=f"{uid}_membership_post_save")
    signals.post_delete.connect(membership_post_delete, sender=Membership,
                                dispatch_uid=f"{uid}_membership_post_delete")
    signals.post_save.connect(role_post_save, sender=Role, dispatch_uid=f"{uid}_role_post_save")
    signals.pre_delete.connect(role_pre_delete, sender=Role, dispatch_uid=f"{uid}_role_pre_delete")
    signals.post_delete.connect(role_post_delete, sender=Role, dispatch_uid=f"{uid}_role_post_delete")
    signals.pre_save.connect(user_pre_save, sender=User, dispatch_uid=f"{uid}_user_pre_save")
    signals.post_save.connect(user_post_save, sender=User, dispatch_uid=f"{uid}_user_post_save")
