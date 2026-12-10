"""Django-specific wrappers for shared authentication pipeline steps."""

from __future__ import annotations

import inspect

from social_core.pipeline.user import user_details as core_user_details

from social_django.storage import preserve_user_primary_key


def user_details(strategy, details, backend, user=None, *args, **kwargs):
    if user is None:
        return core_user_details(strategy, details, backend, user, *args, **kwargs)
    field_mapping = strategy.setting("USER_FIELD_MAPPING", {}, backend=backend)
    concrete_names = {name for field in user._meta.concrete_fields for name in (field.name, field.attname)}
    snapshot_fields = any(
        target not in concrete_names and inspect.isdatadescriptor(inspect.getattr_static(type(user), target, None))
        for name in details
        if (target := field_mapping.get(name, name))
    )
    with preserve_user_primary_key(user, snapshot_fields=snapshot_fields):
        return core_user_details(strategy, details, backend, user, *args, **kwargs)
