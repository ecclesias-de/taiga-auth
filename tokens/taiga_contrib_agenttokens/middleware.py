from . import context


class AgentContextMiddleware:
    """Resets the per-request agent context (worker threads are reused between requests)."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        context.reset(request)
        try:
            return self.get_response(request)
        finally:
            context.reset()
