from . import apifields, context


class AgentContextMiddleware:
    """Resets the per-request agent context (worker threads are reused between requests) and adds the
    agent fields to /users/me and project members (apifields.py)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        context.reset(request)
        try:
            response = self.get_response(request)
            return apifields.augment(request, response, context.get_actor())
        finally:
            context.reset()
