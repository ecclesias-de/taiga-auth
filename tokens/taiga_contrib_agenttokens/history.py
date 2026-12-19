"""Marks Taiga history entries made with a token: HistoryEntry.user gets a "taiga_auth" key
(the API passes it through, see taiga/projects/history/serializers.py get_user):

    {"actor": "agent"|"human", "owner": "<username>", "twin": "<name>"|null,
     "via": "agent:<name>"|null, "session": ..., "model": ...}

A human acting via an agent (X-Taiga-Actor: human with an agent token) stays recognizable.
"""
from django.apps import apps
from django.db.models import signals

from . import context


def history_pre_save(sender, instance, **kwargs):
    info = context.get_actor()
    if not info or kwargs.get("raw") or not isinstance(instance.user, dict):
        return
    if instance.user.get("pk") != info["user_id"]:
        return
    if info["actor"] == "human" and not info.get("via"):
        return  # plain human token: nothing to mark
    instance.user = dict(instance.user, taiga_auth={
        k: info.get(k) for k in ("actor", "owner", "twin", "via", "session", "model")})


def connect():
    HistoryEntry = apps.get_model("history", "HistoryEntry")
    signals.pre_save.connect(history_pre_save, sender=HistoryEntry,
                             dispatch_uid="taiga_contrib_agenttokens_history_pre_save")
