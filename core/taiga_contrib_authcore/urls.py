"""ROOT_URLCONF wrapper: Taiga URLs + plugin endpoints under /api/v1/auth-ext/<prefix>/.

Each plugin AppConfig declares `auth_ext_prefix` and `auth_ext_urls` (module path).
"""
from importlib import import_module

from django.apps import apps
from django.urls import include, path

from taiga.urls import urlpatterns as taiga_urlpatterns  # noqa: F401
from taiga.urls import handler500  # noqa: F401

ext = []
for cfg in apps.get_app_configs():
    prefix = getattr(cfg, "auth_ext_prefix", None)
    module = getattr(cfg, "auth_ext_urls", None)
    if prefix and module:
        ext.append(path(f"api/v1/auth-ext/{prefix}/", include(import_module(module).urlpatterns)))

urlpatterns = ext + list(taiga_urlpatterns)
