"""Agent twins: creation, project memberships, role subset rule, mail, names and avatars.

Rules (docs/agents.md):
- TAIGA_AUTH_AGENTS switches the feature. Off: twins are deactivated (agenttokens_sync), agent
  requests are refused.
- Every project has a default agent role (created as "Agent"); a project admin may pick another.
- A twin is a member of every project its owner is a member of, with the default agent role.
  Project admins may move it to another role or remove it explicitly (excluded, not added again).
- Subset rule: a twin's role never allows more than its owner's membership. Otherwise the
  twin's membership is suspended (removed, remembered) until the rule holds again.
- Twins are never project admins.
"""
import re

from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db import transaction
from django.utils.translation import gettext as _

from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.models import UserAuthPolicy
from taiga_contrib_authcore.policy import set_policy

from . import context
from .models import NAME_RE, AccessToken, AgentTwin, ProjectAgentSettings, TwinProjectState


def enabled():
    return bool(conf.get("AGENTS"))


def _Membership():
    return apps.get_model("projects", "Membership")


def _Role():
    return apps.get_model("users", "Role")


def twin_rel(user):
    """AgentTwin of a twin user, or None."""
    if user is None or not getattr(user, "pk", None):
        return None
    try:
        return user.agent_twin_of
    except AgentTwin.DoesNotExist:
        return None


def is_twin(user):
    return twin_rel(user) is not None


def twin_user_ids(user_ids):
    """The ids among user_ids that belong to agent accounts (twins), active or not."""
    ids = {int(i) for i in user_ids if i is not None}
    if not ids:
        return set()
    return set(AgentTwin.objects.filter(twin_id__in=ids).values_list("twin_id", flat=True))


def twin_owners(user_ids):
    """{twin user id: {"id", "username", "full_name"} of its owner} for the twins among user_ids."""
    ids = {int(i) for i in user_ids if isinstance(i, int) or str(i).isdigit()}
    if not ids:
        return {}
    return {r.twin_id: {"id": r.owner_id, "username": r.owner.username, "full_name": r.owner.get_full_name()}
            for r in AgentTwin.objects.select_related("owner").filter(twin_id__in=ids)}


# --- names, mail -------------------------------------------------------------------------------

def display_name(owner, name):
    return f"{owner.get_full_name() or owner.username} (Agent: {name})"


def template_address(owner, name):
    local, _sep, domain = (owner.email or f"{owner.username}@agents.invalid").partition("@")
    return conf.get("AGENT_MAIL_TEMPLATE").format(local=local, domain=domain, name=name,
                                                  username=owner.username)


def mail_mode(rel):
    return rel.mail_mode or conf.get("AGENT_MAIL") or AgentTwin.MAIL_OFF


def _unique_email(email, exclude_user_id=None):
    User = get_user_model()
    qs = User.objects.filter(email__iexact=email)
    if exclude_user_id:
        qs = qs.exclude(pk=exclude_user_id)
    return not qs.exists()


def apply_notify_policies(rel, projects=None):
    """Mail mode "off": Taiga notifications of the twin off (email and web)."""
    from taiga.projects.notifications.choices import NotifyLevel
    from taiga.projects.notifications.models import NotifyPolicy
    qs = NotifyPolicy.objects.filter(user=rel.twin)
    if projects is not None:
        qs = qs.filter(project__in=projects)
    if mail_mode(rel) == AgentTwin.MAIL_OFF:
        qs.update(notify_level=NotifyLevel.none, live_notify_level=NotifyLevel.none, web_notify_level=False)
    else:
        qs.filter(notify_level=NotifyLevel.none).update(notify_level=NotifyLevel.involved,
                                                        live_notify_level=NotifyLevel.involved,
                                                        web_notify_level=True)


def set_mail(rel, mode, email=None, by=None, request=None):
    if mode not in dict(AgentTwin.MAIL_CHOICES):
        raise ValueError(_("Unknown mail setting."))
    twin = rel.twin
    if mode == AgentTwin.MAIL_CUSTOM:
        email = (email or "").strip()
        try:
            validate_email(email)
        except ValidationError:
            raise ValueError(_("Please enter a valid email address."))
    else:
        email = template_address(rel.owner, rel.name)
    if email.lower() != (twin.email or "").lower():
        if not _unique_email(email, twin.pk):
            raise ValueError(_("This email address is already used by another account."))
        twin.email = email
        twin.save(update_fields=["email"])
    rel.mail_mode = mode
    rel.save(update_fields=["mail_mode"])
    apply_notify_policies(rel)
    audit.record("twin_mail_changed", request=request, user=twin, by=getattr(by, "username", None),
                 mode=mail_mode(rel), email=twin.email)


# --- roles and permissions ---------------------------------------------------------------------

def ensure_agent_role(project):
    """The project's default agent role (created on first use)."""
    Role = _Role()
    s, _created = ProjectAgentSettings.objects.get_or_create(project=project)
    if s.default_role_id:
        role = Role.objects.filter(pk=s.default_role_id, project=project).first()
        if role is not None:
            return role
    name = conf.get("AGENT_ROLE_NAME")
    role = project.roles.filter(name=name).first()
    if role is None:
        with context.syncing():
            role = Role.objects.create(project=project, name=name, permissions=list(conf.get("AGENT_ROLE_PERMISSIONS")),
                                       order=100, computable=False)
        audit.record("agent_role_created", project=project.slug, role=role.name)
    s.default_role = role
    s.save(update_fields=["default_role"])
    return role


def _perms(project, role, is_admin=False, is_superuser=False):
    from taiga.permissions.services import calculate_permissions
    return calculate_permissions(
        is_authenticated=True, is_superuser=is_superuser, is_member=True, is_admin=is_admin,
        role_permissions=list(role.permissions or []) if role else [],
        anon_permissions=project.anon_permissions, public_permissions=project.public_permissions)


def owner_perms(membership):
    return _perms(membership.project, membership.role, is_admin=membership.is_admin,
                  is_superuser=membership.user.is_superuser)


def admin_permissions():
    """Taiga's administrative project permissions (only via is_admin in Taiga's UI, but its role API
    accepts them in any role)."""
    from taiga.permissions.choices import ADMINS_PERMISSIONS
    return {p for p, _label in ADMINS_PERMISSIONS}


def has_admin_permissions(role):
    return bool(role is not None and set(role.permissions or []) & admin_permissions())


def role_fits(project, role, owner_membership):
    """Twin with `role` (never is_admin): no administrative permission in the role (decided 2026-12-21,
    also if the owner is project admin), and never more than the owner's membership (subset rule)."""
    if has_admin_permissions(role):
        return False
    return _perms(project, role) <= owner_perms(owner_membership)


# --- memberships ---------------------------------------------------------------------------------

def _state(rel, project):
    return TwinProjectState.objects.filter(twin=rel, project=project).first()


def _set_state(rel, project, state, role=None):
    TwinProjectState.objects.update_or_create(twin=rel, project=project, defaults={"state": state, "role": role})


def _remove(membership):
    with context.syncing():
        membership.delete()


def _twin_active(rel):
    return enabled() and rel.active and rel.owner.is_active


def sync_twin_project(rel, project):
    """Brings the twin's membership in `project` in line with the rules. Returns the new state:
    member | suspended | excluded | none."""
    if not enabled():  # agents off: accounts are inactive, memberships stay for re-enabling
        return "none"
    Membership = _Membership()
    tm = Membership.objects.filter(project=project, user=rel.twin).select_related("role").first()
    if not rel.active:  # removed by the owner
        if tm:
            _remove(tm)
        return "none"
    om = Membership.objects.filter(project=project, user=rel.owner).select_related("role", "user", "project").first()
    st = _state(rel, project)
    if om is None:
        if tm:
            _remove(tm)
        if st:
            st.delete()
        return "none"
    if st and st.state == TwinProjectState.EXCLUDED:
        if tm:  # should not happen (re-invitation clears the exclusion)
            _remove(tm)
        return "excluded"
    default = ensure_agent_role(project)
    if tm:
        if tm.is_admin:
            with context.syncing():
                Membership.objects.filter(pk=tm.pk).update(is_admin=False)
        if not role_fits(project, tm.role, om):
            _set_state(rel, project, TwinProjectState.SUSPENDED, None if tm.role_id == default.id else tm.role)
            _remove(tm)
            audit.record("twin_suspended", user=rel.twin, project=project.slug, role=getattr(tm.role, "name", None),
                         owner=rel.owner.username)
            return "suspended"
        if st:
            st.delete()
        return "member"
    role = st.role if (st and st.role and st.role.project_id == project.id) else default
    if not role_fits(project, role, om):
        if not st or st.state != TwinProjectState.SUSPENDED:
            audit.record("twin_suspended", user=rel.twin, project=project.slug, role=role.name,
                         owner=rel.owner.username)
        _set_state(rel, project, TwinProjectState.SUSPENDED, None if role.id == default.id else role)
        return "suspended"
    with context.syncing():
        Membership.objects.create(project=project, user=rel.twin, role=role, email=rel.twin.email, is_admin=False)
    if st:
        st.delete()
    apply_notify_policies(rel, [project])
    return "member"


def sync_twin(rel):
    """All projects of the owner (and leftovers of the twin)."""
    Membership = _Membership()
    project_ids = set(Membership.objects.filter(user__in=[rel.owner, rel.twin]).values_list("project_id", flat=True))
    project_ids |= set(TwinProjectState.objects.filter(twin=rel).values_list("project_id", flat=True))
    Project = apps.get_model("projects", "Project")
    for p in Project.objects.filter(pk__in=project_ids):
        sync_twin_project(rel, p)


def sync_owner_project(owner, project):
    for rel in AgentTwin.objects.select_related("twin", "owner").filter(owner=owner):
        sync_twin_project(rel, project)


def sync_project(project):
    Membership = _Membership()
    users = Membership.objects.filter(project=project, user__isnull=False).values_list("user_id", flat=True)
    rels = AgentTwin.objects.select_related("twin", "owner").filter(owner_id__in=users) | \
        AgentTwin.objects.select_related("twin", "owner").filter(twin_id__in=users)
    for rel in rels.distinct():
        sync_twin_project(rel, project)


def sync_all():
    """agenttokens_sync: roles everywhere (agents on), every twin, user states."""
    Project = apps.get_model("projects", "Project")
    if enabled():
        for p in Project.objects.all():
            ensure_agent_role(p)
    for rel in AgentTwin.objects.select_related("twin", "owner"):
        sync_user_state(rel)
        sync_twin(rel)


# --- twin lifecycle ------------------------------------------------------------------------------

def sync_user_state(rel):
    """Twin account active iff agents on, twin active and owner active; name follows the owner."""
    twin = rel.twin
    want_active = _twin_active(rel)
    fields = []
    if twin.is_active != want_active:
        twin.is_active = want_active
        fields.append("is_active")
    name = display_name(rel.owner, rel.name)
    if twin.full_name != name:
        twin.full_name = name
        fields.append("full_name")
    if fields:
        twin.save(update_fields=fields)
    if not rel.active:  # removed by the owner: revoke its tokens for good
        from .services import revoke
        for t in AccessToken.objects.filter(twin=rel, revoked_at__isnull=True):
            revoke(t, rel.owner)


def validate_name(name):
    if not re.match(NAME_RE, name or ""):
        raise ValueError(_("Agent name: 1-30 lowercase letters, digits or hyphens."))


@transaction.atomic
def create_twin(owner, name, by=None, request=None, act_id=""):
    """New twin (or reactivates a deactivated one with the same name)."""
    if not enabled():
        raise ValueError(_("Agents are not enabled on this Taiga instance."))
    if is_twin(owner):
        raise ValueError(_("Agent accounts cannot have agents."))
    name = (name or "").strip().lower()
    validate_name(name)
    existing = AgentTwin.objects.filter(owner=owner, name=name).first()
    if existing and existing.active:
        raise ValueError(_("You already have an agent with this name."))
    active_count = AgentTwin.objects.filter(owner=owner, active=True).count()
    if active_count >= int(conf.get("AGENT_MAX_TWINS")):
        raise ValueError(_("At most %(max)d agents per person.") % {"max": int(conf.get("AGENT_MAX_TWINS"))})
    if existing:
        existing.active = True
        if act_id:
            existing.act_id = act_id
        existing.save(update_fields=["active", "act_id"])
        rel = existing
        audit.record("twin_reactivated", request=request, user=rel.twin, owner=owner.username,
                     by=getattr(by, "username", None))
    else:
        User = get_user_model()
        base = f"{owner.username}-agent-{name}"[:250]
        username, i = base, 1
        while User.objects.filter(username__iexact=username).exists():
            i += 1
            username = f"{base}-{i}"
        email = template_address(owner, name if i == 1 else f"{name}-{i}")
        if not _unique_email(email):
            email = f"{username}@agents.invalid"
        twin = User.objects.create(username=username, email=email, full_name=display_name(owner, name),
                                   verified_email=True, accepted_terms=True, read_new_terms=True)
        twin.set_unusable_password()
        twin.save(update_fields=["password"])
        set_policy(twin, UserAuthPolicy.MODE_SERVICE, by=by, request=request)
        rel = AgentTwin.objects.create(twin=twin, owner=owner, name=name, act_id=act_id or "")
        audit.record("twin_created", request=request, user=twin, owner=owner.username,
                     by=getattr(by, "username", None), name=name)
    sync_user_state(rel)
    update_avatar(rel)
    sync_twin(rel)
    return rel


def deactivate_twin(rel, by=None, request=None):
    """Owner removes an agent: account deactivated (history stays), tokens revoked, memberships gone."""
    rel.active = False
    rel.save(update_fields=["active"])
    sync_user_state(rel)
    sync_twin(rel)
    audit.record("twin_deactivated", request=request, user=rel.twin, owner=rel.owner.username,
                 by=getattr(by, "username", None))


def twin_for_act(owner, act_sub, request=None):
    """Exchanged IdP token with act.sub: the owner's twin with this act_id (auto-created if allowed)."""
    rel = AgentTwin.objects.select_related("twin", "owner").filter(owner=owner, act_id=act_sub).first()
    if rel is not None:
        return rel if rel.active else None
    if not conf.get("EXCHANGE_AUTO_CREATE_TWINS"):
        return None
    base = re.sub(r"[^a-z0-9-]+", "-", str(act_sub).lower()).strip("-")[:26] or "agent"
    if not re.match(NAME_RE, base):
        base = "agent"
    name, i = base, 1
    while AgentTwin.objects.filter(owner=owner, name=name).exists():
        i += 1
        name = f"{base[:26]}-{i}"
    try:
        return create_twin(owner, name, by=None, request=request, act_id=str(act_sub))
    except ValueError:
        return None


# --- avatar --------------------------------------------------------------------------------------

def update_avatar(rel):
    """Owner's photo (or initials) with a robot badge; regenerated when the owner's photo changes."""
    from django.core.files.base import ContentFile
    from .avatar import make_avatar
    try:
        png = make_avatar(rel.owner)
    except Exception:  # noqa: BLE001 - an avatar must never break twin management
        return
    twin = rel.twin
    with context.syncing():
        twin.photo.save(f"agent-{twin.pk}.png", ContentFile(png), save=False)
        get_user_model().objects.filter(pk=twin.pk).update(photo=twin.photo.name)
