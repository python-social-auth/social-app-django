"""Django-specific wrappers for shared authentication pipeline steps."""

from __future__ import annotations

from social_core.pipeline.user import user_details as core_user_details

from social_django.storage import preserve_user_primary_key


def user_details(strategy, details, backend, user=None, *args, **kwargs):
    if user is None:
        return core_user_details(strategy, details, backend, user, *args, **kwargs)
    with preserve_user_primary_key(user):
        return core_user_details(strategy, details, backend, user, *args, **kwargs)
