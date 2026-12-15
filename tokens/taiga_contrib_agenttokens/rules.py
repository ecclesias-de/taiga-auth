"""Path rules for agent tokens. Prefixes match at segment boundaries (/api/v1/tasks matches
/api/v1/tasks and /api/v1/tasks/1, not /api/v1/tasks-foo)."""

# Always locked (management, auth, token management) – even if allowed_paths says otherwise.
BLOCKED = (
    "/api/v1/users", "/api/v1/memberships", "/api/v1/roles", "/api/v1/auth", "/api/v1/auth-ext",
    "/api/v1/invitations", "/api/v1/applications", "/api/v1/application-tokens", "/api/v1/webhooks",
    "/api/v1/webhooklogs", "/api/v1/importer", "/api/v1/exporter", "/api/v1/delete-owned-projects",
    "/api/v1/project-templates", "/admin",
)

READ_METHODS = ("GET", "HEAD", "OPTIONS")

# Default allowlist: (prefix, methods). None = all methods (the scope still applies).
DEFAULT_ALLOW = (
    ("/api/v1/userstories", None),          # incl. attachments, custom attribute values, voters/watchers
    ("/api/v1/tasks", None),
    ("/api/v1/history/userstory", None),    # comments (edit/delete)
    ("/api/v1/history/task", None),
    ("/api/v1/projects", READ_METHODS),     # projects read-only
    ("/api/v1/resolver", READ_METHODS),
    ("/api/v1/search", READ_METHODS),
    ("/api/v1/userstory-statuses", READ_METHODS),
    ("/api/v1/task-statuses", READ_METHODS),
    ("/api/v1/userstory-custom-attributes", READ_METHODS),
    ("/api/v1/task-custom-attributes", READ_METHODS),
    ("/api/v1/milestones", READ_METHODS),
)


def _under(path, prefix):
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def is_blocked(path):
    return any(_under(path, p) for p in BLOCKED)


def is_allowed(path, method, allowed_paths=None):
    if is_blocked(path):
        return False
    rule = next(((p, m) for p, m in DEFAULT_ALLOW if _under(path, p)), None)
    if rule is None or (rule[1] is not None and method not in rule[1]):
        return False
    if allowed_paths:  # narrows further only
        return any(_under(path, p) for p in allowed_paths)
    return True
