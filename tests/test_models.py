import runpy
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextvars import Context
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from types import SimpleNamespace
from typing import ClassVar
from unittest import mock, skipUnless
from uuid import UUID
from zoneinfo import ZoneInfo

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core.management import call_command
from django.db import DatabaseError, IntegrityError, connection, models
from django.test import TestCase, TransactionTestCase, override_settings
from django.test.utils import isolate_apps
from django.utils import timezone
from social_core.backends.cognito import CognitoOAuth2
from social_core.exceptions import AuthAssociationError, AuthConfigurationError, AuthCredentialError
from social_core.pipeline.user import get_username, user_details

from social_django import storage
from social_django.managers import UserSocialAuthManager
from social_django.models import (
    AbstractUserSocialAuth,
    Association,
    Code,
    DjangoStorage,
    Nonce,
    Partial,
    UserSocialAuth,
)
from social_django.pipeline import user_details as django_user_details
from social_django.storage import SQLITE_PRIMARY_KEY_ERROR_CODE, SQLITE_UNIQUE_ERROR_CODE
from social_django.strategy import DjangoStrategy


class ExtendedPartialCleanupStrategy(DjangoStrategy):
    def get_setting(self, name):
        if name == "SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD":
            return 30 * 24 * 60 * 60
        return super().get_setting(name)


class DisabledPartialCleanupStrategy(DjangoStrategy):
    EXPIRE_PARTIAL_PIPELINES_ON_LOAD = False


class TestCodeExpiry(TestCase):
    @override_settings(TIME_ZONE="Europe/Prague")
    def test_lifetime_across_daylight_saving_time(self):
        timestamp = datetime(2026, 10, 24, 12, tzinfo=ZoneInfo("Europe/Prague"))
        for use_tz in (True, False):
            with self.subTest(use_tz=use_tz), override_settings(USE_TZ=use_tz):
                code = Code.make_code("expiry@example.com")
                code.timestamp = timestamp if use_tz else timestamp.replace(tzinfo=None)
                code.save()
                now = datetime(2026, 10, 25, 11, tzinfo=ZoneInfo("Europe/Prague"))
                with mock.patch("social_django.storage.timezone.now", return_value=now):
                    self.assertTrue(code.is_expired(24 * 60 * 60))

    @override_settings(TIME_ZONE="Europe/Prague")
    def test_persisted_code_expiry(self):
        for use_tz in (True, False):
            with self.subTest(use_tz=use_tz), override_settings(USE_TZ=use_tz):
                code = Code.make_code("expiry@example.com")
                code.refresh_from_db()
                self.assertIsNotNone(code.timestamp)
                strategy = DjangoStrategy(DjangoStorage)
                self.assertTrue(strategy.validate_email(code.email, code.code))
                self.assertFalse(strategy.validate_email(code.email, code.code))

                code = Code.make_code("expiry@example.com")
                now = code.timestamp
                aware_now = now
                if timezone.is_naive(aware_now):
                    aware_now = timezone.make_aware(aware_now, timezone.get_default_timezone())
                cutoff = (aware_now.astimezone(UTC) - timedelta(days=7)).astimezone(timezone.get_default_timezone())
                if not use_tz:
                    cutoff = cutoff.replace(tzinfo=None)
                Code.objects.filter(pk=code.pk).update(timestamp=cutoff)
                with mock.patch("social_django.storage.timezone.now", return_value=now):
                    self.assertFalse(strategy.validate_email(code.email, code.code))
                code.refresh_from_db()
                self.assertFalse(code.verified)

                Code.objects.filter(pk=code.pk).update(timestamp=cutoff + timedelta(microseconds=1))
                with mock.patch("social_django.storage.timezone.now", return_value=now):
                    self.assertTrue(strategy.validate_email(code.email, code.code))

    @override_settings(SOCIAL_AUTH_EMAIL_VALIDATION_EXPIRED_THRESHOLD=60)
    def test_configured_expiry(self):
        code = Code.make_code("expiry@example.com")
        Code.objects.filter(pk=code.pk).update(timestamp=code.timestamp - timedelta(seconds=61))
        strategy = DjangoStrategy(DjangoStorage)
        self.assertFalse(strategy.validate_email(code.email, code.code))
        code.refresh_from_db()
        self.assertFalse(code.verified)

    def test_disabled_expiry(self):
        for threshold in (None, 0):
            with (
                self.subTest(threshold=threshold),
                override_settings(SOCIAL_AUTH_EMAIL_VALIDATION_EXPIRED_THRESHOLD=threshold),
            ):
                code = Code.make_code("expiry@example.com")
                Code.objects.filter(pk=code.pk).update(timestamp=code.timestamp - timedelta(days=30))
                strategy = DjangoStrategy(DjangoStorage)
                self.assertTrue(strategy.validate_email(code.email, code.code))
                self.assertFalse(strategy.validate_email(code.email, code.code))


class TestSocialAuthUser(TestCase):
    def test_user_relationship_none(self):
        """Accessing User.social_user outside of the pipeline doesn't work"""
        User = get_user_model()  # ruff: ignore[non-lowercase-variable-in-function]
        user = User._default_manager.create_user(username="randomtester")
        with self.assertRaises(AttributeError):
            user.social_user  # ruff: ignore[useless-expression]

    def test_user_existing_relationship(self):
        """Accessing User.social_user outside of the pipeline doesn't work"""
        User = get_user_model()  # ruff: ignore[non-lowercase-variable-in-function]
        user = User._default_manager.create_user(username="randomtester")
        UserSocialAuth.objects.create(user=user, provider="my-provider", uid="1234")
        with self.assertRaises(AttributeError):
            user.social_user  # ruff: ignore[useless-expression]

    def test_get_social_auth(self):
        User = get_user_model()  # ruff: ignore[non-lowercase-variable-in-function]
        user = User._default_manager.create_user(username="randomtester")
        user_social = UserSocialAuth.objects.create(user=user, provider="my-provider", uid="1234")
        other = UserSocialAuth.get_social_auth("my-provider", "1234")
        self.assertEqual(other, user_social)

    def test_get_social_auth_none(self):
        other = UserSocialAuth.get_social_auth("my-provider", "1234")
        self.assertIsNone(other)

    def test_cleanup(self):
        Code.objects.create(email="first@example.com")
        Code.objects.create(email="second@example.com")
        code = Code.objects.create(email="expire@example.com")
        code.timestamp -= timedelta(days=30)
        code.save()

        Partial.objects.create()
        partial = Partial.objects.create()
        partial.timestamp -= timedelta(days=30)
        partial.save()

        call_command("clearsocial")

        self.assertEqual(2, Code.objects.count())
        self.assertEqual(1, Partial.objects.count())


class TestUserSocialAuth(TestCase):
    def setUp(self):
        self.user_model = get_user_model()
        self.user = self.user_model._default_manager.create_user(username="randomtester", email="user@example.com")
        self.usa = UserSocialAuth.objects.create(user=self.user, provider="my-provider", uid="1234")

    def test_changed(self):
        self.user.email = eml = "test@example.com"
        UserSocialAuth.changed(user=self.user)
        db_eml = self.user_model._default_manager.get(username=self.user.username).email
        self.assertEqual(db_eml, eml)

    def test_changed_fields_keeps_concurrent_changes(self):
        user = UserSocialAuth.get_social_auth("my-provider", "1234").user
        self.user_model._default_manager.filter(pk=user.pk).update(is_active=False, email="new@example.com")

        for first_name in ("First", "Second"):
            user.first_name = first_name
            UserSocialAuth.changed_fields(user, {"first_name"})

            user.refresh_from_db()
            self.assertEqual(user.first_name, first_name)
            self.assertEqual(user.email, "new@example.com")
            self.assertFalse(user.is_active)

    def test_changed_fields_saves_deferred_field(self):
        user = self.user_model._default_manager.defer("email").get(pk=self.user.pk)
        user.email = "deferred@example.com"
        UserSocialAuth.changed_fields(user, {"email"})
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "deferred@example.com")

    def test_user_details_without_property_does_not_load_deferred_fields(self):
        user = self.user_model._default_manager.defer("email").get(pk=self.user.pk)
        with self.assertNumQueries(1):
            django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.assertIn("email", user.get_deferred_fields())
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Updated")

    @isolate_apps()
    def test_changed_fields_preserves_auto_now(self):
        class Profile(models.Model):
            name = models.CharField(max_length=50)
            modified = models.DateTimeField(auto_now=True)

            class Meta:
                app_label = "tests"

        profile = Profile(name="after")
        with mock.patch.object(profile, "save") as save:
            UserSocialAuth.changed_fields(profile, {"name"})
        self.assertEqual(save.call_args.kwargs["update_fields"], {"name", "modified"})

    @isolate_apps()
    def test_changed_fields_falls_back_for_property(self):
        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.defer("is_active", "is_staff").get(pk=self.user.pk)
            with storage.preserve_user_primary_key(user):
                user.display_name = "Updated"
                self.user_model._default_manager.filter(pk=user.pk).update(is_active=False, is_staff=True)
                UserSocialAuth.changed_fields(user, {"display_name"})

            self.user.refresh_from_db()
            self.assertEqual(self.user.first_name, "Updated")
            self.assertFalse(self.user.is_active)
            self.assertTrue(self.user.is_staff)
            self.assertFalse(user.is_active)

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_setter_runs_once(self):
        calls = []

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            calls.append(value)
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            self.user_model._default_manager.filter(pk=user.pk).update(is_active=False)
            django_user_details(
                DjangoStrategy(DjangoStorage), {"first_name": "Updated", "last_name": "Surname"}, None, user
            )

        self.assertEqual(calls, ["Updated"])
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Updated")
        self.assertEqual(self.user.last_name, "Surname")
        self.assertFalse(self.user.is_active)

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_without_model_changes_keeps_concurrent_fields(self):
        calls = []

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            calls.append(value)

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            self.user_model._default_manager.filter(pk=user.pk).update(is_active=False)
            django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.assertEqual(calls, ["Updated"])
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")
        self.assertFalse(self.user.is_active)

    def test_changed_fields_rejects_property_without_field_snapshot(self):
        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(fset=set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.display_name = "Updated"
            with self.assertRaises(AuthConfigurationError) as caught:
                UserSocialAuth.changed_fields(user, {"display_name"})

        self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    def test_uncopyable_field_does_not_break_direct_field_update(self):
        class Uncopyable:
            def __deepcopy__(self, _memo):
                raise TypeError

        user = self.user_model._default_manager.get(pk=self.user.pk)
        user.email = Uncopyable()
        with storage.preserve_user_primary_key(user):
            user.first_name = "Updated"
            UserSocialAuth.changed_fields(user, {"first_name"})

        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Updated")
        self.assertEqual(self.user.email, "user@example.com")

    def test_mapped_property_rejects_uncopyable_field(self):
        class Uncopyable:
            def __deepcopy__(self, _memo):
                raise TypeError

        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(fset=set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.email = Uncopyable()
            with storage.preserve_user_primary_key(user):
                user.display_name = "Updated"
                with self.assertRaises(AuthConfigurationError) as caught:
                    UserSocialAuth.changed_fields(user, {"display_name"})

        self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_rejects_identity_only_field_value(self):
        class IdentityOnly:
            pass

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.email = IdentityOnly()
            with self.assertRaises(AuthConfigurationError) as caught:
                django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_rejects_self_copying_mutable_field(self):
        class SelfCopying:
            def __deepcopy__(self, _memo):
                return self

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        cycle = []
        cycle.append(cycle)
        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            for index, value in enumerate((
                SelfCopying(),
                (SelfCopying(),),
                frozenset((SelfCopying(),)),
                ([SelfCopying()],),
                [SelfCopying()],
                {"nested": [SelfCopying()]},
                cycle,
            )):
                with self.subTest(index=index):
                    user = self.user_model._default_manager.get(pk=self.user.pk)
                    user.email = value
                    with self.assertRaises(AuthConfigurationError) as caught:
                        django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)
                    self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")

        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    def test_snapshot_preserves_shared_containers_without_sharing_with_original(self):
        leaf = ["value"]
        value = leaf
        for _ in range(17):
            value = [value, value]

        snapshot = storage._snapshot_user_value(value)
        root, snapshot_root = value, snapshot
        self.assertIsNot(snapshot, storage._UNSNAPSHOTTABLE)
        self.assertIsNot(snapshot, value)
        for _ in range(17):
            self.assertIs(snapshot[0], snapshot[1])
            self.assertIsNot(snapshot[0], value[0])
            snapshot, value = snapshot[0], value[0]
        self.assertEqual(snapshot, ["value"])
        leaf.append("changed")
        self.assertFalse(storage._snapshotted_values_equal(snapshot_root, root))

    def test_snapshot_compares_dict_values_independent_of_key_order(self):
        original = {"first": [1], "second": [2]}
        snapshot = storage._snapshot_user_value(original)
        reordered = {"second": [2], "first": [1]}
        self.assertTrue(storage._snapshotted_values_equal(snapshot, reordered))

    def test_shared_container_with_unsafe_member_is_rejected(self):
        class SelfCopying:
            def __deepcopy__(self, _memo):
                return self

        shared = [SelfCopying()]
        self.assertIs(storage._snapshot_user_value([shared, shared]), storage._UNSNAPSHOTTABLE)

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_rejects_excessively_nested_field(self):
        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        nested = []
        for _ in range(600):
            nested = [nested]

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.email = nested
            with self.assertRaises(AuthConfigurationError) as caught:
                django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_rejects_container_copy_or_comparison_errors(  # ruff: ignore[complex-structure]
        self,
    ):
        class HashFailsAfterCopy:
            def __init__(self, copied=False):
                self.copied = copied

            def __deepcopy__(self, _memo):
                return type(self)(copied=True)

            def __hash__(self):
                if self.copied:
                    raise TypeError
                return 1

            def __eq__(self, other):
                return isinstance(other, HashFailsAfterCopy)

        class UnstableEquality:
            __hash__ = None

            def __init__(self, fail_on_second):
                self.fail_on_second = fail_on_second
                self.comparisons = 0

            def __deepcopy__(self, _memo):
                return type(self)(self.fail_on_second)

            def __eq__(self, other):
                self.comparisons += 1
                if self.comparisons > 1:
                    if self.fail_on_second:
                        raise RuntimeError
                    return False
                return isinstance(other, UnstableEquality)

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        values = (
            {HashFailsAfterCopy(): "value"},
            {HashFailsAfterCopy()},
            [UnstableEquality(fail_on_second=True)],
            [UnstableEquality(fail_on_second=False)],
        )
        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            for index, value in enumerate(values):
                with self.subTest(index=index):
                    user = self.user_model._default_manager.get(pk=self.user.pk)
                    user.email = value
                    with self.assertRaises(AuthConfigurationError) as caught:
                        django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)
                    self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")

        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_rejects_field_equality_error(self):
        class FailingEquality:
            __hash__ = None

            def __eq__(self, _other):
                raise RuntimeError

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.email = FailingEquality()
            with self.assertRaises(AuthConfigurationError) as caught:
                django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_rejects_changed_field_comparison_error(self):
        class FailingComparison:
            pass

        class InitiallyComparable:
            __hash__ = None

            def __eq__(self, other):
                if isinstance(other, FailingComparison):
                    raise RuntimeError  # ruff: ignore[type-check-without-type-error]
                return isinstance(other, InitiallyComparable)

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value
            user.email = FailingComparison()

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.email = InitiallyComparable()
            with self.assertRaises(AuthConfigurationError) as caught:
                django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "")

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_uses_snapshot_equality_for_unchanged_field(self):
        class InconsistentComparisons:
            __hash__ = None

            def __init__(self, value):
                self.value = value

            def __eq__(self, other):
                return isinstance(other, InconsistentComparisons) and self.value == other.value

            def __ne__(self, _other):
                return True

        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            user.email = InconsistentComparisons("unchanged")
            self.user_model._default_manager.filter(pk=user.pk).update(email="concurrent@example.com")
            django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.user.refresh_from_db()
        self.assertEqual((self.user.first_name, self.user.email), ("Updated", "concurrent@example.com"))

    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"first_name": "display_name"})
    def test_mapped_property_preserves_field_evicted_from_user_cache(self):
        def display_name(user):
            return user.first_name

        def set_display_name(user, value):
            user.first_name = value
            del user.__dict__["last_name"]

        self.user_model._default_manager.filter(pk=self.user.pk).update(last_name="Existing")
        with mock.patch.object(self.user_model, "display_name", property(display_name, set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            django_user_details(DjangoStrategy(DjangoStorage), {"first_name": "Updated"}, None, user)

        self.user.refresh_from_db()
        self.assertEqual((self.user.first_name, self.user.last_name), ("Updated", "Existing"))

    def test_changed_fields_skips_plain_attributes(self):
        user = self.user_model._default_manager.get(pk=self.user.pk)
        user.fullname = "Only in memory"
        self.user_model._default_manager.filter(pk=user.pk).update(is_active=False)

        UserSocialAuth.changed_fields(user, {"fullname"})
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)

        user.first_name = "Updated"
        UserSocialAuth.changed_fields(user, {"fullname", "first_name"})
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Updated")
        self.assertFalse(self.user.is_active)

    def test_changed_fields_rejects_write_only_property(self):
        def set_display_name(user, value):
            user.first_name = value

        with mock.patch.object(self.user_model, "display_name", property(fset=set_display_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            with storage.preserve_user_primary_key(user):
                user.display_name = "Updated"
                self.user_model._default_manager.filter(pk=user.pk).update(is_active=False)

                with self.assertRaises(AuthConfigurationError) as caught:
                    UserSocialAuth.changed_fields(user, {"display_name"})

            self.assertEqual(caught.exception.parameter, "USER_FIELD_MAPPING")
            self.user.refresh_from_db()
            self.assertFalse(self.user.is_active)
            self.assertEqual(self.user.first_name, "")

    def test_changed_fields_rejects_primary_key_change_by_property(self):
        def set_key_name(user, value):
            user.pk = int(value)

        with mock.patch.object(self.user_model, "key_name", property(fset=set_key_name), create=True):
            user = self.user_model._default_manager.get(pk=self.user.pk)
            with storage.preserve_user_primary_key(user):
                user.key_name = str(user.pk + 1)
                with self.assertRaises(AuthConfigurationError) as caught:
                    UserSocialAuth.changed_fields(user, {"key_name"})

            self.assertEqual(caught.exception.parameter, "PROTECTED_USER_FIELDS")
            self.assertEqual(
                list(self.user_model._default_manager.values_list("pk", "username", "email")),
                [(self.user.pk, "randomtester", "user@example.com")],
            )

    def test_changed_fields_calls_custom_changed_hook(self):
        called = []

        class CustomStorage(storage.DjangoUserMixin):
            @classmethod
            def changed(cls, user):
                called.append(user)
                user.save(update_fields=["first_name"])

        self.user.first_name = "Updated"
        CustomStorage.changed_fields(self.user, {"first_name"})

        self.assertEqual(called, [self.user])
        self.user.refresh_from_db()
        self.assertEqual(self.user.first_name, "Updated")

    def test_changed_fields_calls_static_changed_hook(self):
        called = []

        class CustomStorage(storage.DjangoUserMixin):
            @staticmethod
            def changed(user):
                called.append(user)

        CustomStorage.changed_fields(self.user, {"first_name"})
        self.assertEqual(called, [self.user])

    @isolate_apps()
    def test_changed_fields_rejects_primary_key(self):
        class NaturalKeyUser(models.Model):
            username = models.CharField(max_length=150, primary_key=True)

            class Meta:
                app_label = "tests"

        class ChildUser(NaturalKeyUser):
            class Meta:
                app_label = "tests"

        class CompositeKeyUser(models.Model):
            pk = models.CompositePrimaryKey("tenant", "name")
            tenant = models.ForeignKey(NaturalKeyUser, on_delete=models.CASCADE)
            name = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"

        class CustomStorage(storage.DjangoUserMixin):
            changed = mock.Mock()

        for model, names in (
            (self.user_model, ("pk", "id")),
            (NaturalKeyUser, ("pk", "username")),
            (ChildUser, ("pk", "username", "naturalkeyuser_ptr", "naturalkeyuser_ptr_id")),
            (CompositeKeyUser, ("pk", "tenant", "tenant_id", "name")),
        ):
            for name in names:
                for user_storage in (UserSocialAuth, CustomStorage):
                    user = model()
                    with (
                        self.subTest(model=model, name=name, storage=user_storage),
                        mock.patch.object(user, "save") as save,
                    ):
                        with self.assertRaises(AuthConfigurationError) as caught:
                            user_storage.changed_fields(user, {name, "other"})
                        self.assertEqual(caught.exception.code, "invalid_setting")
                        self.assertEqual(caught.exception.parameter, "PROTECTED_USER_FIELDS")
                        self.assertEqual(caught.exception.stage, "pipeline")
                        save.assert_not_called()
                        CustomStorage.changed.assert_not_called()

    @isolate_apps()
    def test_changed_fields_saves_image_dimensions(self):
        class Profile(models.Model):
            image = models.ImageField(width_field="width", height_field="height")
            width = models.PositiveIntegerField(default=0)
            height = models.PositiveIntegerField(default=0)

            class Meta:
                app_label = "tests"

        profile = Profile()
        with mock.patch.object(profile, "save") as save:
            UserSocialAuth.changed_fields(profile, {"image"})
        self.assertEqual(save.call_args.kwargs["update_fields"], {"image", "width", "height"})

    def test_set_extra_data(self):
        self.usa.set_extra_data({"a": "b"})
        self.usa.refresh_from_db()
        db_data = UserSocialAuth.objects.get(id=self.usa.id).extra_data
        self.assertEqual(db_data, {"a": "b"})

    def test_set_extra_data_saves_new_association(self):
        social = UserSocialAuth(user=self.user, provider="another-provider", uid="5678")
        social.set_extra_data({"a": "b"})
        self.assertEqual(UserSocialAuth.objects.get(pk=social.pk).extra_data, {"a": "b"})

    def test_set_extra_data_keeps_concurrent_changes(self):
        UserSocialAuth.objects.filter(pk=self.usa.pk).update(uid="5678", id_key="sub")
        self.usa.set_extra_data({"a": "b"})
        self.usa.refresh_from_db()
        self.assertEqual((self.usa.uid, self.usa.id_key, self.usa.extra_data), ("5678", "sub", {"a": "b"}))

    def test_set_extra_data_uses_write_router_after_replica_read(self):
        self.usa._state.db = "replica"

        with mock.patch("social_django.storage.router.db_for_write", return_value="default") as db_for_write:
            self.usa.set_extra_data({"a": "b"})

        db_for_write.assert_called_once_with(UserSocialAuth, instance=self.usa)
        self.assertEqual(UserSocialAuth.objects.get(pk=self.usa.pk).extra_data, {"a": "b"})

    def test_set_extra_data_does_not_recreate_disconnected_association(self):
        pk = self.usa.pk
        UserSocialAuth.objects.filter(pk=pk).delete()
        with self.assertRaises(AuthCredentialError) as error:
            self.usa.set_extra_data({"access_token": "new"})
        self.assertEqual(error.exception.code, "reauthentication_required")
        self.assertFalse(UserSocialAuth.objects.filter(pk=pk).exists())

    def test_set_extra_data_preserves_unrelated_database_error(self):
        with (
            mock.patch.object(self.usa, "save", side_effect=DatabaseError("write failed")),
            self.assertRaisesRegex(DatabaseError, "write failed"),
        ):
            self.usa.set_extra_data({"a": "b"})

    def test_disconnect(self):
        m = mock.Mock()
        UserSocialAuth.disconnect(m)
        self.assertListEqual(m.method_calls, [mock.call.delete()])

    @mock.patch("social_django.storage.load_backends", return_value={"facebook": mock.sentinel.backend})
    def test_allowed_to_disconnect_requires_configured_remaining_backend(self, load_backends):
        facebook = UserSocialAuth.objects.create(user=self.user, provider="facebook", uid="facebook-user")

        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "my-provider"))
        self.assertFalse(UserSocialAuth.allowed_to_disconnect(self.user, "facebook"))
        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "unused", self.usa.pk))
        self.assertFalse(UserSocialAuth.allowed_to_disconnect(self.user, "unused", facebook.pk))

        self.user.set_password("password")
        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "facebook"))
        load_backends.assert_called_with(settings.AUTHENTICATION_BACKENDS)

    @mock.patch("social_django.storage.load_backends", return_value={"facebook": mock.sentinel.backend})
    def test_allowed_to_disconnect_matches_backend_name_exactly(self, _load_backends):
        user = self.user_model._default_manager.create_user(username="case-sensitive")
        UserSocialAuth.objects.create(user=user, provider="FACEBOOK", uid="uppercase-provider")

        self.assertFalse(UserSocialAuth.allowed_to_disconnect(user, "unused"))

    @mock.patch(
        "social_django.storage.load_backends",
        return_value={"facebook": mock.sentinel.backend, "drip": mock.Mock(ASSOCIATION_ONLY=True)},
    )
    def test_allowed_to_disconnect_ignores_association_only_backend(self, _load_backends):
        facebook = UserSocialAuth.objects.create(user=self.user, provider="facebook", uid="facebook-user")
        drip = UserSocialAuth.objects.create(user=self.user, provider="drip", uid="drip-user")

        self.assertFalse(UserSocialAuth.allowed_to_disconnect(self.user, "facebook"))
        self.assertFalse(UserSocialAuth.allowed_to_disconnect(self.user, "unused", facebook.pk))
        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "drip"))
        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "unused", drip.pk))

        self.user.set_password("password")
        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "facebook"))
        self.assertTrue(UserSocialAuth.allowed_to_disconnect(self.user, "unused", facebook.pk))

    def test_username_field(self):
        self.assertEqual(UserSocialAuth.username_field(), "username")
        with mock.patch(
            "social_django.models.UserSocialAuth.user_model",
            return_value=mock.Mock(USERNAME_FIELD="test"),
        ):
            self.assertEqual(UserSocialAuth.username_field(), "test")

    def test_user_exists(self):
        self.assertTrue(UserSocialAuth.user_exists(username=self.user.username))
        self.assertFalse(UserSocialAuth.user_exists(username="test"))

    def test_get_username(self):
        self.assertEqual(UserSocialAuth.get_username(self.user), self.user.username)

    def test_create_user(self):
        UserSocialAuth.create_user(username="testuser")

    def test_create_user_reraise(self):
        with self.assertRaises(AuthAssociationError):
            UserSocialAuth.create_user(username=self.user.username, email=None)

    @mock.patch("social_django.models.UserSocialAuth.username_field", return_value="email")
    @mock.patch("django.contrib.auth.models.UserManager.create_user", return_value="<User>")
    def test_create_user_custom_username(self, *args):
        UserSocialAuth.create_user(username=self.user.email)

    @mock.patch("django.contrib.auth.models.UserManager.create_user", side_effect=IntegrityError)
    def test_create_user_existing(self, *args):
        with self.assertRaises(IntegrityError):
            UserSocialAuth.create_user(username=self.user.email)

    def test_get_user(self):
        self.assertEqual(UserSocialAuth.get_user(pk=self.user.pk), self.user)
        self.assertIsNone(UserSocialAuth.get_user(pk=123))

    def test_get_users_by_email(self):
        qs = UserSocialAuth.get_users_by_email(email=self.user.email)
        self.assertEqual(qs.count(), 1)
        self.user.is_active = False
        self.user.save()
        qs = UserSocialAuth.get_users_by_email(email=self.user.email)
        self.assertEqual(qs.count(), 0)
        with override_settings(SOCIAL_AUTH_ACTIVE_USERS_FILTER={}):
            qs = UserSocialAuth.get_users_by_email(email=self.user.email)
            self.assertEqual(qs.count(), 1)

    def test_get_users_by_email_ignores_case(self):
        self.assertEqual(list(UserSocialAuth.get_users_by_email(email="User@EXAMPLE.com")), [self.user])

    def test_get_users_by_email_rechecks_database_match(self):
        # SQLite compiles iexact to LIKE, which stops reading its pattern at U+0000
        self.assertEqual(list(UserSocialAuth.get_users_by_email(email="user@example.com\x00.evil.example")), [])
        # PostgreSQL/Oracle uppercase both sides, MySQL follows the column collation
        self.user.email = "kiss@example.com"
        self.user.save()
        loose_match = self.user_model._default_manager.all()
        for email in (
            "k\u0131ss@example.com",
            "ki\u017fs@example.com",
            "kiß@example.com",
            "\u212aiss@example.com",  # KELVIN SIGN, which str.lower() maps to "k"
            "kíss@example.com",
        ):
            with (
                self.subTest(email=email),
                mock.patch.object(UserSocialAuth, "filter_active_users", return_value=loose_match),
            ):
                self.assertEqual(list(UserSocialAuth.get_users_by_email(email=email)), [])

    def test_get_social_auth(self):
        usa = self.usa
        # Model
        self.assertEqual(UserSocialAuth.get_social_auth(provider=usa.provider, uid=usa.uid), usa)
        self.assertIsNone(UserSocialAuth.get_social_auth(provider="a", uid="1"))

        # Mixin
        self.assertEqual(
            super(AbstractUserSocialAuth, usa).get_social_auth(provider=usa.provider, uid=usa.uid),
            usa,
        )
        self.assertIsNone(super(AbstractUserSocialAuth, usa).get_social_auth(provider="a", uid="1"))

        # Manager
        self.assertEqual(
            UserSocialAuth.objects.get_social_auth(provider=usa.provider, uid=usa.uid),
            usa,
        )
        self.assertIsNone(UserSocialAuth.objects.get_social_auth(provider="a", uid="1"))

        usa.id_key = "id"
        usa.save(update_fields=["id_key"])
        self.assertEqual(
            UserSocialAuth.get_social_auth(provider=usa.provider, uid=usa.uid, id_key="id"),
            usa,
        )
        self.assertIsNone(UserSocialAuth.get_social_auth(provider=usa.provider, uid=usa.uid, id_key="email"))
        self.assertIsNone(UserSocialAuth.get_social_auth(provider=usa.provider, uid=usa.uid, id_key="ID"))

    def test_get_social_auth_int_uid(self):
        usa = self.usa
        int_uid = int(usa.uid)

        # Model
        self.assertEqual(UserSocialAuth.get_social_auth(provider=usa.provider, uid=int_uid), usa)

        # Mixin
        self.assertEqual(
            super(AbstractUserSocialAuth, usa).get_social_auth(provider=usa.provider, uid=usa.uid),
            usa,
        )

        # Manager
        self.assertEqual(
            UserSocialAuth.get_social_auth(provider=usa.provider, uid=int_uid),
            usa,
        )

    def test_get_social_auth_rejects_case_insensitive_id_key_match(self):
        self.usa.id_key = "id"
        filtered = mock.Mock()
        filtered.filter.return_value = [self.usa]
        manager = mock.Mock()
        manager.select_related.return_value.filter.return_value = filtered

        with mock.patch.object(UserSocialAuth, "objects", manager):
            self.assertIsNone(
                UserSocialAuth.get_social_auth(
                    provider=self.usa.provider,
                    uid=self.usa.uid,
                    id_key="ID",
                )
            )

    def test_mixin_lookup_preserves_deferred_user(self):
        manager = UserSocialAuth.objects.defer("user")
        with mock.patch.object(UserSocialAuth, "_manager", return_value=manager):
            social = storage.DjangoUserMixin.get_social_auth.__func__(UserSocialAuth, "my-provider", "1234")
        self.assertEqual(social.pk, self.usa.pk)

    def test_manager_rejects_case_insensitive_id_key_match(self):
        self.usa.id_key = "id"
        filtered = mock.Mock()
        filtered.filter.return_value = [self.usa]

        with mock.patch.object(
            UserSocialAuthManager,
            "select_related",
            return_value=mock.Mock(filter=mock.Mock(return_value=filtered)),
        ):
            self.assertIsNone(
                UserSocialAuth.objects.get_social_auth(
                    provider=self.usa.provider,
                    uid=self.usa.uid,
                    id_key="ID",
                )
            )

    def test_indexed_lookups_reject_case_insensitive_provider_matches(self):
        manager = mock.Mock()
        manager.select_related.return_value.filter.return_value = [self.usa]
        manager.filter.return_value = [self.usa]
        wrong_provider = self.usa.provider.upper()
        with mock.patch.object(UserSocialAuth, "objects", manager):
            self.assertIsNone(UserSocialAuth.get_social_auth(wrong_provider, self.usa.uid))
            # Exercise the storage mixin directly, bypassing the model override.
            self.assertIsNone(
                storage.DjangoUserMixin.get_social_auth.__func__(UserSocialAuth, wrong_provider, self.usa.uid)
            )
        with mock.patch.object(UserSocialAuthManager, "select_related", return_value=manager):
            self.assertIsNone(UserSocialAuth.objects.get_social_auth(wrong_provider, self.usa.uid))

    def test_get_social_auth_for_user(self):
        other = UserSocialAuth.objects.create(user=self.user, provider=self.usa.provider, uid="5678")
        for association_id, expected in ((None, [self.usa, other]), (self.usa.id, [self.usa]), (0, [])):
            with self.subTest(association_id=association_id):
                qs = UserSocialAuth.get_social_auth_for_user(
                    user=self.user, provider=self.usa.provider, id=association_id
                )
                self.assertCountEqual(qs, expected)

    def test_create_social_auth(self):
        usa = UserSocialAuth.create_social_auth(user=self.user, provider="test", uid=1, id_key="id")
        self.assertEqual(usa.uid, "1")
        self.assertEqual(usa.id_key, "id")
        self.assertEqual(str(usa), str(self.user))

    def test_get_social_auth_by_extra_data(self):
        self.usa.extra_data = {"stable_id": "stable-user"}
        self.usa.save(update_fields=["extra_data"])

        self.assertEqual(
            UserSocialAuth.get_social_auth_by_extra_data(self.usa.provider, "stable_id", "stable-user"),
            self.usa,
        )

        UserSocialAuth.objects.create(
            user=self.user,
            provider=self.usa.provider,
            uid="another-legacy-id",
            extra_data={"stable_id": "stable-user"},
        )
        with self.assertRaisesRegex(ValueError, "Multiple social-auth"):
            UserSocialAuth.get_social_auth_by_extra_data(self.usa.provider, "stable_id", "stable-user")

    def test_get_social_auth_by_numeric_extra_data(self):
        self.usa.extra_data = {"stable_id": 1234}
        self.usa.save(update_fields=["extra_data"])

        self.assertEqual(
            UserSocialAuth.get_social_auth_by_extra_data(self.usa.provider, "stable_id", "1234"),
            self.usa,
        )

    def test_get_social_auth_by_extra_data_requires_present_key(self):
        self.assertIsNone(UserSocialAuth.get_social_auth_by_extra_data(self.usa.provider, "missing", None))
        self.assertIsNone(UserSocialAuth.get_social_auth_by_extra_data(self.usa.provider, "missing", "None"))

    def test_get_social_auth_by_extra_data_rejects_case_insensitive_id_key_match(self):
        self.usa.id_key = "id"
        self.usa.extra_data = {"stable_id": "stable-user"}
        manager = mock.Mock()
        manager.filter.return_value.annotate.return_value.filter.return_value = [self.usa]

        with mock.patch.object(UserSocialAuth, "_manager", return_value=manager):
            self.assertIsNone(
                UserSocialAuth.get_social_auth_by_extra_data(
                    self.usa.provider,
                    "stable_id",
                    "stable-user",
                    id_key="ID",
                )
            )

    def test_get_social_auth_by_extra_data_rejects_case_insensitive_provider_match(
        self,
    ):
        self.usa.extra_data = {"stable_id": "stable-user"}
        manager = mock.Mock()
        manager.filter.return_value.annotate.return_value.filter.return_value = [self.usa]

        with mock.patch.object(UserSocialAuth, "_manager", return_value=manager):
            self.assertIsNone(
                UserSocialAuth.get_social_auth_by_extra_data(
                    self.usa.provider.upper(),
                    "stable_id",
                    "stable-user",
                )
            )

    def test_migrate_social_auth(self):
        migrated = UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "stable_id")

        self.assertEqual(migrated.uid, "stable-user")
        self.assertEqual(migrated.id_key, "stable_id")

    def test_migrate_social_auth_rejects_concurrent_change(self):
        UserSocialAuth.objects.filter(pk=self.usa.pk).update(uid="changed")

        with self.assertRaisesRegex(IntegrityError, "changed during"):
            UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "stable_id")

    def test_migrate_social_auth_revalidates_identifier_evidence(self):
        self.usa.extra_data = {"stable_id": "stable-user"}
        self.usa.save(update_fields=["extra_data"])
        UserSocialAuth.objects.filter(pk=self.usa.pk).update(extra_data={"stable_id": "changed-user"})

        with self.assertRaisesRegex(IntegrityError, "identifier evidence changed"):
            UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "stable_id")

    def test_migrate_social_auth_revalidates_aliased_evidence(self):
        self.usa.extra_data = {"id": "stable-user"}
        self.usa.save(update_fields=["extra_data"])
        migrated = UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "sub", evidence_key="id")
        self.assertEqual((migrated.uid, migrated.id_key), ("stable-user", "sub"))

    def test_migrate_social_auth_requires_requested_evidence(self):
        for value in (None, True, "another-user"):
            with self.subTest(value=value):
                self.usa.extra_data = {"id": value}
                with self.assertRaisesRegex(IntegrityError, "identifier evidence changed"):
                    UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "sub", evidence_key="id")

    def test_unverified_migration_rejects_concurrently_added_evidence(self):
        UserSocialAuth.objects.filter(pk=self.usa.pk).update(extra_data={"sub": "someone-else"})
        with self.assertRaisesRegex(IntegrityError, "identifier evidence changed"):
            UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "sub")

    def test_migrate_social_auth_rejects_identifier_conflict(self):
        UserSocialAuth.objects.create(
            user=self.user,
            provider=self.usa.provider,
            uid="stable-user",
        )

        with self.assertRaisesRegex(IntegrityError, "migration conflict"):
            UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "stable_id")

    @mock.patch("social_django.storage.transaction.atomic")
    @mock.patch("social_django.storage.router.db_for_write", return_value="primary")
    def test_migrate_social_auth_uses_write_database(self, db_for_write, atomic):
        manager = mock.Mock()
        manager.model = UserSocialAuth
        query = manager.using.return_value
        locked = query.select_for_update.return_value.get.return_value
        locked.uid = self.usa.uid
        locked.id_key = self.usa.id_key
        locked.extra_data = self.usa.extra_data
        locked.provider = self.usa.provider
        locked.pk = self.usa.pk
        query.filter.return_value.exclude.return_value.exists.return_value = False

        with mock.patch.object(UserSocialAuth, "_manager", return_value=manager):
            UserSocialAuth.migrate_social_auth(self.usa, "stable-user", "stable_id")

        db_for_write.assert_called_once_with(UserSocialAuth, instance=self.usa)
        manager.using.assert_called_once_with("primary")
        atomic.assert_called_once_with(using="primary")

    def test_username_max_length(self):
        self.assertEqual(UserSocialAuth.username_max_length(), 150)

    @isolate_apps()
    def test_uuid_username_max_length(self):
        class CustomUUIDField(models.UUIDField):
            pass

        class UUIDUser(models.Model):
            USERNAME_FIELD = "identifier"
            identifier = models.UUIDField(unique=True)
            custom_identifier = CustomUUIDField(unique=True)

            class Meta:
                app_label = "tests"

        with mock.patch.object(UserSocialAuth, "user_model", return_value=UUIDUser):
            for name in ("identifier", "custom_identifier"):
                with self.subTest(field=name), mock.patch.object(UUIDUser, "USERNAME_FIELD", name):
                    self.assertEqual(UserSocialAuth.username_max_length(), 36)

    @isolate_apps()
    def test_custom_char_username_max_length(self):
        class CustomUser(models.Model):
            USERNAME_FIELD = "identifier"
            identifier = models.CharField(max_length=42, unique=True)

            class Meta:
                app_label = "tests"

        with mock.patch.object(UserSocialAuth, "user_model", return_value=CustomUser):
            self.assertEqual(UserSocialAuth.username_max_length(), 42)

    @isolate_apps()
    def test_cognito_uuid_username(self):
        class UUIDUser(models.Model):
            USERNAME_FIELD = "identifier"
            identifier = models.UUIDField(unique=True)

            class Meta:
                app_label = "tests"

        identifier = UUID("01e5206c-5e37-4548-bf59-cffd34d0d296")
        strategy = DjangoStrategy(DjangoStorage)
        backend = CognitoOAuth2(strategy)
        field = UUIDUser._meta.get_field("identifier")
        with (
            mock.patch.object(UserSocialAuth, "user_model", return_value=UUIDUser),
            mock.patch.object(UserSocialAuth, "user_exists", return_value=False),
        ):
            for username in (str(identifier), identifier.hex):
                with self.subTest(username=username):
                    details = backend.get_user_details({"username": username})
                    result = get_username(strategy, details, backend)
                    self.assertEqual(result["username"], username)
                    self.assertEqual(field.to_python(result["username"]), identifier)


class TestCustomAssociationStorage(TransactionTestCase):
    @isolate_apps()
    def test_extra_data_saves_without_default_timestamp_field(self):
        class CustomAssociation(models.Model, storage.DjangoUserMixin):
            extra_data = models.JSONField(default=dict)
            refreshed = models.DateTimeField(auto_now=True)

            class Meta:
                app_label = "tests"

        with connection.schema_editor() as editor:
            editor.create_model(CustomAssociation)
        try:
            social = CustomAssociation.objects.create()
            previous = timezone.now() - timedelta(days=1)
            CustomAssociation.objects.filter(pk=social.pk).update(refreshed=previous)

            social.set_extra_data({"token": "new"})

            social.refresh_from_db()
            self.assertEqual(social.extra_data, {"token": "new"})
            self.assertGreater(social.refreshed, previous)
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(CustomAssociation)


class TestPrimaryKeyUserDetails(TransactionTestCase):
    @isolate_apps()
    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"name": "display_name"})
    def test_mapped_property_preserves_unchanged_nan_fields(self):
        class NumericProfile(models.Model):
            name = models.CharField(max_length=50)
            score = models.FloatField()
            amount = models.DecimalField(max_digits=5, decimal_places=2)

            class Meta:
                app_label = "tests"

            @property
            def display_name(self):
                return self.name

            @display_name.setter
            def display_name(self, value):
                self.name = value

        with connection.schema_editor() as editor:
            editor.create_model(NumericProfile)
        try:
            profile = NumericProfile.objects.create(name="Before", score=1.0, amount=Decimal("1.00"))
            loaded = NumericProfile.objects.get(pk=profile.pk)
            loaded.score = float("nan")
            loaded.amount = Decimal("NaN")
            django_user_details(DjangoStrategy(DjangoStorage), {"name": "After"}, None, loaded)
            profile.refresh_from_db()
            self.assertEqual((profile.name, profile.score, profile.amount), ("After", 1.0, Decimal("1.00")))
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(NumericProfile)

    @isolate_apps()
    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"name": "display_name"})
    def test_mapped_property_accepts_django_scalar_choices(self):
        class Status(models.TextChoices):
            ACTIVE = "active"

        class Level(models.IntegerChoices):
            ONE = 1

        class ChoiceProfile(models.Model):
            name = models.CharField(max_length=50)
            status = models.CharField(max_length=8, choices=Status.choices)
            level = models.IntegerField(choices=Level.choices)

            class Meta:
                app_label = "tests"

            @property
            def display_name(self):
                return self.name

            @display_name.setter
            def display_name(self, value):
                self.name = value

        with connection.schema_editor() as editor:
            editor.create_model(ChoiceProfile)
        try:
            profile = ChoiceProfile.objects.create(name="Before", status=Status.ACTIVE, level=Level.ONE)
            loaded = ChoiceProfile.objects.get(pk=profile.pk)
            loaded.status = Status.ACTIVE
            loaded.level = Level.ONE
            django_user_details(DjangoStrategy(DjangoStorage), {"name": "After"}, None, loaded)
            profile.refresh_from_db()
            self.assertEqual((profile.name, profile.status, profile.level), ("After", "active", 1))
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(ChoiceProfile)

    @isolate_apps()
    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"name": "display_name"})
    def test_mapped_property_accepts_snapshottable_container_field_values(self):
        class JSONProfile(models.Model):
            name = models.CharField(max_length=50)
            metadata = models.JSONField(default=tuple)

            class Meta:
                app_label = "tests"

            @property
            def display_name(self):
                return self.name

            @display_name.setter
            def display_name(self, value):
                self.name = value

        with connection.schema_editor() as editor:
            editor.create_model(JSONProfile)
        try:
            shared = [1]
            for value in ((), ("a", 1), frozenset(("a", "b")), (shared, shared)):
                with self.subTest(value=value):
                    profile = JSONProfile.objects.create(name="Before")
                    self.assertEqual(profile.metadata, ())
                    profile.metadata = value
                    django_user_details(DjangoStrategy(DjangoStorage), {"name": "After"}, None, profile)
                    profile.refresh_from_db()
                    self.assertEqual((profile.name, profile.metadata), ("After", []))

            nested = {"outer": [1, {"name": "value"}]}
            profile = JSONProfile.objects.create(name="Before", metadata=nested)
            loaded = JSONProfile.objects.get(pk=profile.pk)
            django_user_details(DjangoStrategy(DjangoStorage), {"name": "After"}, None, loaded)
            profile.refresh_from_db()
            self.assertEqual((profile.name, profile.metadata), ("After", nested))
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(JSONProfile)

    @isolate_apps()
    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"name": "display_name"})
    def test_mapped_property_with_binary_memoryview(self):
        class BinaryProfile(models.Model):
            name = models.CharField(max_length=50)
            data = models.BinaryField()

            class Meta:
                app_label = "tests"

            @property
            def display_name(self):
                return self.name

            @display_name.setter
            def display_name(self, value):
                self.name = value

        with connection.schema_editor() as editor:
            editor.create_model(BinaryProfile)
        try:
            profile = BinaryProfile.objects.create(name="Before", data=b"binary")
            loaded = BinaryProfile.objects.get(pk=profile.pk)
            loaded.data = memoryview(b"binary")
            django_user_details(DjangoStrategy(DjangoStorage), {"name": "After"}, None, loaded)
            profile.refresh_from_db()
            self.assertEqual(profile.name, "After")
            self.assertEqual(profile.data, b"binary")
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(BinaryProfile)

    def test_django_detail_step_accepts_absent_user(self):
        # A first-time sign-in reaches this step without a selected local user.
        strategy = DjangoStrategy(DjangoStorage)
        self.assertIsNone(django_user_details(strategy, {"first_name": "New"}, None, None))

    @isolate_apps()
    @override_settings(SOCIAL_AUTH_NO_DEFAULT_PROTECTED_USER_FIELDS=True)
    def test_user_details_does_not_save_under_another_primary_key(self):
        class NaturalKeyUser(models.Model):
            username = models.CharField(max_length=150, primary_key=True)
            first_name = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"

        with connection.schema_editor() as editor:
            editor.create_model(NaturalKeyUser)
        try:
            users = NaturalKeyUser._default_manager
            users.create(username="victim", first_name="Victim")
            users.create(username="attacker", first_name="Attacker")
            strategy = DjangoStrategy(DjangoStorage)
            # An existing key would overwrite that user, an unused one would add a copy.
            for username in ("victim", "unused"):
                with self.subTest(username=username):
                    with self.assertRaises(AuthConfigurationError):
                        user_details(strategy, {"username": username}, None, users.get(pk="attacker"))
                    self.assertEqual(
                        list(users.order_by("pk").values_list("pk", "first_name")),
                        [("attacker", "Attacker"), ("victim", "Victim")],
                    )
            user_details(strategy, {"first_name": "Updated"}, None, users.get(pk="attacker"))
            self.assertEqual(users.get(pk="attacker").first_name, "Updated")
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(NaturalKeyUser)

    @isolate_apps()
    @override_settings(SOCIAL_AUTH_USER_FIELD_MAPPING={"username": "display_name"})
    def test_mapped_property_cannot_change_natural_primary_key(self):
        class NaturalKeyUser(models.Model):
            username = models.CharField(max_length=150, primary_key=True)
            first_name = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"

            @property
            def display_name(self):
                return self.username

            @display_name.setter
            def display_name(self, value):
                self.username = value

        with connection.schema_editor() as editor:
            editor.create_model(NaturalKeyUser)
        try:
            users = NaturalKeyUser._default_manager
            users.create(username="victim", first_name="Victim")
            users.create(username="attacker", first_name="Attacker")
            strategy = DjangoStrategy(DjangoStorage)
            self.assertIn("social_django.pipeline.user_details", strategy.get_pipeline())
            for name in ("victim", "unused"):
                with self.subTest(name=name):
                    with self.assertRaises(AuthConfigurationError):
                        django_user_details(strategy, {"username": name}, None, users.get(pk="attacker"))
                    self.assertEqual(
                        list(users.order_by("pk").values_list("pk", "first_name")),
                        [("attacker", "Attacker"), ("victim", "Victim")],
                    )
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(NaturalKeyUser)


class TestPrimaryKeyIdentifierUserCreation(TransactionTestCase):
    def test_concurrent_save_signal_does_not_enter_creation_tracking(self):
        user_model = get_user_model()
        manager = user_model._default_manager
        original_create = manager.create_user

        def create_with_interleaved_signal(*args, **kwargs):
            user = original_create(*args, **kwargs)

            # The receiver also sees a save signal from a distinct context
            # while the creation call is active in this thread.
            Context().run(models.signals.pre_save.send, sender=user_model, instance=user)
            Context().run(models.signals.post_save.send, sender=user_model, instance=user, created=False)

            def other_thread():
                # A save begun before our receiver was connected can
                # deliver its post_save while this creation is active.
                models.signals.post_save.send(sender=user_model, instance=user, created=False)

            with ThreadPoolExecutor(max_workers=1) as executor:
                executor.submit(other_thread).result()
            return user

        with mock.patch.object(manager, "create_user", side_effect=create_with_interleaved_signal):
            user = UserSocialAuth.create_user(username="interleaved-save")
        self.assertEqual(user_model.objects.get(pk=user.pk).username, "interleaved-save")

    def test_nested_post_save_does_not_reject_new_user(self):
        user_model = get_user_model()

        def save_again(*, sender, instance, created, **kwargs):
            if created:
                instance.save()

        models.signals.post_save.connect(save_again, sender=user_model, weak=False)
        try:
            user = UserSocialAuth.create_user(username="nested-save")
            self.assertEqual(user_model.objects.get(pk=user.pk).username, "nested-save")
        finally:
            models.signals.post_save.disconnect(save_again, sender=user_model)

    @isolate_apps()
    def test_create_user_does_not_overwrite_existing_primary_key(self):
        class SavingManager(models.Manager):
            def create_user(self, identifier, **extra):
                # Like Django's UserManager: normalize, build an instance and save() it.
                user = self.model(**{self.model._meta.pk.name: identifier.lower()}, **extra)
                user.save(using=self._db)
                # Saving the created user again is not a conflict.
                user.save(using=self._db)
                # The manager may return an equivalent instance from a later
                # lookup instead of the instance that sent the save signals.
                return self.get(pk=user.pk)

        class UsernamePrimaryKeyUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, primary_key=True)
            note = models.CharField(max_length=150, default="")

            objects = SavingManager()

            class Meta:
                app_label = "tests"

        class EmailPrimaryKeyUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, default="")
            email = models.EmailField(primary_key=True)
            note = models.CharField(max_length=150, default="")

            objects = SavingManager()

            class Meta:
                app_label = "tests"

        class OtherPrimaryKeyUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, default="")
            key = models.CharField(max_length=150, primary_key=True)
            note = models.CharField(max_length=150, default="")

            objects = SavingManager()

            class Meta:
                app_label = "tests"

        for model, expected, code in (
            (UsernamePrimaryKeyUser, AuthAssociationError, "username_in_use"),
            (EmailPrimaryKeyUser, AuthAssociationError, "email_in_use"),
            (OtherPrimaryKeyUser, IntegrityError, None),
        ):
            with connection.schema_editor() as editor:
                editor.create_model(model)
            try:
                with self.subTest(model=model), mock.patch.object(UserSocialAuth, "user_model", return_value=model):
                    created = UserSocialAuth.create_user("existing", note="victim")
                    self.assertEqual((created.pk, created.note), ("existing", "victim"))
                    with self.assertRaises(expected) as caught:
                        UserSocialAuth.create_user("Existing", note="attacker")
                    self.assertEqual(getattr(caught.exception, "code", None), code)
                    self.assertEqual(list(model.objects.values_list("pk", "note")), [("existing", "victim")])
                    self.assertEqual(UserSocialAuth.create_user("other").pk, "other")
                    for signal in (models.signals.pre_save, models.signals.post_save):
                        self.assertFalse(signal.has_listeners(model))
            finally:
                with connection.schema_editor() as editor:
                    editor.delete_model(model)

    @isolate_apps()
    def test_create_user_rejects_overwrite_when_manager_returns_another_user(self):
        class ReturningDifferentManager(models.Manager):
            def create_user(self, identifier, **extra):
                user = self.model(username=identifier, **extra)
                user.save(using=self._db)
                return self.create(username="unrelated", note="new")

        class UsernamePrimaryKeyUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, primary_key=True)
            note = models.CharField(max_length=150, default="")

            objects = ReturningDifferentManager()

            class Meta:
                app_label = "tests"

        with connection.schema_editor() as editor:
            editor.create_model(UsernamePrimaryKeyUser)
        try:
            UsernamePrimaryKeyUser.objects.create(username="existing", note="victim")
            with (
                mock.patch.object(UserSocialAuth, "user_model", return_value=UsernamePrimaryKeyUser),
                self.assertRaises(AuthAssociationError) as caught,
            ):
                UserSocialAuth.create_user("existing", note="attacker")
            self.assertEqual(caught.exception.code, "username_in_use")
            self.assertEqual(list(UsernamePrimaryKeyUser.objects.values_list("pk", "note")), [("existing", "victim")])
        finally:
            with connection.schema_editor() as editor:
                editor.delete_model(UsernamePrimaryKeyUser)


class TestNonce(TestCase):
    def test_use(self):
        self.assertEqual(Nonce.objects.count(), 0)
        self.assertTrue(Nonce.use(server_url="/", timestamp=1, salt="1"))
        self.assertFalse(Nonce.use(server_url="/", timestamp=1, salt="1"))
        self.assertEqual(Nonce.objects.count(), 1)

    def test_clearsocial_removes_old_nonces_in_all_scopes(self):
        now = int(timezone.now().timestamp())
        scopes = (
            "social_core.oauth2.google-oauth2",
            "https://openid.example.com",
            "https://discourse.example.com",
        )
        for scope in scopes:
            Nonce.use(server_url=scope, timestamp=now - 3 * 86400, salt="old")
            Nonce.use(server_url=scope, timestamp=now - 86400, salt="recent")

        call_command("clearsocial", age=2)

        self.assertEqual(
            set(Nonce.objects.values_list("server_url", "salt")),
            {(scope, "recent") for scope in scopes},
        )


class TestAssociation(TestCase):
    def test_cleanup_expired(self):
        for handle, secret, issued, lifetime in (
            ("active-nonce", "", 1000, 1800),
            ("expired-nonce", "", 999, 1800),
            ("active-openid", "c2VjcmV0", 1000, 1801),
            ("expired-openid", "c2VjcmV0", 900, 1900),
            ("zero-lifetime", "", 3000, 0),
            ("negative-lifetime", "", 3000, -1),
            ("large-expiry", "c2VjcmV0", 2147483640, 3600),
        ):
            Association.objects.create(
                server_url="https://example.com",
                handle=handle,
                secret=secret,
                issued=issued,
                lifetime=lifetime,
                assoc_type="state",
            )
        with mock.patch("social_django.storage._time", return_value=2799):
            self.assertEqual(Association.cleanup_expired(), 3)
        self.assertEqual(Association.cleanup_expired(now=2800), 2)
        self.assertEqual(Association.cleanup_expired(now=2800), 0)
        self.assertEqual(
            set(Association.objects.values_list("handle", flat=True)),
            {"active-openid", "large-expiry"},
        )

    def test_clearsocial_uses_association_lifetime(self):
        for handle, lifetime in (("expired", 60), ("active", 1800)):
            Association.objects.create(
                server_url="https://example.com",
                handle=handle,
                secret="",
                issued=1000,
                lifetime=lifetime,
                assoc_type="state",
            )
        with mock.patch("social_django.storage._time", return_value=1060):
            call_command("clearsocial", age=30)
        self.assertEqual(list(Association.objects.values_list("handle", flat=True)), ["active"])

    def test_store_get_remove(self):
        Association.store(
            server_url="/",
            association=mock.Mock(handle="a", secret=b"b", issued=1, lifetime=2, assoc_type="c"),
        )

        qs = Association.get(handle="a")
        self.assertEqual(qs.count(), 1)
        self.assertEqual(Association.get().count(), 1)
        self.assertEqual(qs[0].secret, "Yg==\n")

        Association.store(
            server_url="/",
            association=mock.Mock(handle="a", secret=b"c", issued=3, lifetime=4, assoc_type="c"),
        )
        self.assertEqual(Association.get(server_url="/", handle="a").get().secret, "Yw==\n")
        self.assertEqual(Association.objects.count(), 1)

        Association.remove(ids_to_delete=[qs.first().id])
        self.assertEqual(Association.objects.count(), 0)

    def test_get_store_compare_exactly(self):
        other = Association.objects.create(
            server_url="https://lögin.example/openid",
            handle="a",
            secret="Yg==\n",  # ruff: ignore[hardcoded-password-argument]
            issued=1,
            lifetime=2,
            assoc_type="c",
        )
        # Simulate a case- and accent-insensitive collation (MySQL/MariaDB)
        everything = Association.objects.all
        with mock.patch.object(Association.objects, "filter", side_effect=lambda *_args, **_kwargs: everything()):
            self.assertFalse(Association.get(server_url="https://login.example/openid", handle="a").exists())
            self.assertFalse(Association.get(server_url="https://lögin.example/openid", handle="A").exists())
            self.assertEqual(Association.get(server_url="https://lögin.example/openid", handle="a").get(), other)
            Association.store(
                server_url="https://login.example/openid",
                association=mock.Mock(handle="a", secret=b"x", issued=1, lifetime=2, assoc_type="c"),
            )
        other.refresh_from_db()
        self.assertEqual(other.secret, "Yg==\n")
        self.assertEqual(Association.objects.count(), 2)

    @skipUnless(connection.vendor == "sqlite", "SQLite NOCASE index models a case-insensitive unique constraint")
    def test_store_rejects_colliding_association_under_case_insensitive_constraint(self):
        with connection.cursor() as cursor:
            cursor.execute(
                "CREATE UNIQUE INDEX test_association_nocase ON social_auth_association "
                "(server_url COLLATE NOCASE, handle COLLATE NOCASE)"
            )
        try:
            previous = Association.objects.create(
                server_url="https://LOGIN.example/openid",
                handle="A",
                secret="b2xk\n",  # ruff: ignore[hardcoded-password-argument]
                issued=1,
                lifetime=2,
                assoc_type="HMAC-SHA1",
            )
            with self.assertRaises(AuthAssociationError) as caught:
                Association.store(
                    server_url="https://login.example/openid",
                    association=mock.Mock(handle="a", secret=b"new", issued=3, lifetime=4, assoc_type="HMAC-SHA256"),
                )
            self.assertEqual(caught.exception.code, "openid_association_collision")
            previous.refresh_from_db()
            self.assertEqual(
                (previous.server_url, previous.handle, previous.secret),
                ("https://LOGIN.example/openid", "A", "b2xk\n"),
            )
            self.assertEqual(Association.get(server_url="https://LOGIN.example/openid", handle="A").get(), previous)
            self.assertFalse(Association.get(server_url="https://login.example/openid", handle="a").exists())
            self.assertEqual(Association.objects.count(), 1)
        finally:
            with connection.cursor() as cursor:
                cursor.execute("DROP INDEX test_association_nocase")

    def test_store_preserves_unrelated_integrity_error(self):
        query = mock.Mock()
        query.create.side_effect = IntegrityError("unrelated failure")
        query.select_for_update.return_value.get.side_effect = Association.DoesNotExist
        with (
            mock.patch.object(Association.objects, "using", return_value=query),
            self.assertRaisesRegex(IntegrityError, "unrelated failure"),
        ):
            Association.store(
                server_url="https://login.example/openid",
                association=mock.Mock(handle="a", secret=b"new", issued=3, lifetime=4, assoc_type="HMAC-SHA256"),
            )

    def test_store_retries_when_conflicting_row_is_removed(self):
        error = IntegrityError("duplicate key")
        error.__cause__ = sqlite3.IntegrityError("UNIQUE constraint failed: social_auth_association.server_url")
        query = mock.Mock()
        query.create.side_effect = [error, None]
        query.select_for_update.return_value.get.side_effect = Association.DoesNotExist
        with mock.patch.object(Association.objects, "using", return_value=query):
            Association.store(
                server_url="https://login.example/openid",
                association=mock.Mock(handle="a", secret=b"new", issued=3, lifetime=4, assoc_type="HMAC-SHA256"),
            )
        self.assertEqual(query.create.call_count, 2)

    def test_store_rejects_collation_match_after_unique_conflict(self):
        previous = Association.objects.create(
            server_url="https://lögin.example/openid",
            handle="a",
            secret="b2xk\n",  # ruff: ignore[hardcoded-password-argument]
            issued=1,
            lifetime=2,
            assoc_type="HMAC-SHA1",
        )
        query = mock.Mock()
        query.create.side_effect = IntegrityError("colliding key")
        query.select_for_update.return_value.get.return_value = previous
        with (
            mock.patch.object(Association.objects, "using", return_value=query),
            self.assertRaises(AuthAssociationError) as caught,
        ):
            Association.store(
                server_url="https://login.example/openid",
                association=mock.Mock(handle="a", secret=b"new", issued=3, lifetime=4, assoc_type="HMAC-SHA256"),
            )
        self.assertEqual(caught.exception.code, "openid_association_collision")
        query.create.assert_called_once()
        previous.refresh_from_db()
        self.assertEqual(previous.secret, "b2xk\n")


class TestCode(TestCase):
    def test_get_code(self):
        code1 = Code.objects.create(email="test@example.com", code="abc")
        code2 = Code.get_code(code="abc")
        self.assertEqual(code1, code2)
        self.assertIsNone(Code.get_code(code="xyz"))

    def test_verify_claims_code_once(self):
        Code.objects.create(email="test@example.com", code="abc")
        first = Code.get_code(code="abc")
        second = Code.get_code(code="abc")  # read before the first request marks it used
        first.verify()
        self.assertTrue(first.verified)
        self.assertTrue(Code.objects.get(pk=first.pk).verified)
        with self.assertRaises(AuthCredentialError) as ctx:
            second.verify()
        self.assertEqual(ctx.exception.code, "email_verification_rejected")

    def test_verify_uses_write_router_after_replica_read(self):
        code = Code.objects.create(email="test@example.com", code="abc")
        code._state.db = "replica"

        with mock.patch("social_django.storage.router.db_for_write", return_value="default") as db_for_write:
            code.verify()

        db_for_write.assert_called_once_with(Code, instance=code)
        self.assertTrue(Code.objects.get(pk=code.pk).verified)


class TestPartial(TestCase):
    def test_load_destroy(self):
        token_value = "x"  # ruff: ignore[hardcoded-password-string]
        p = Partial.objects.create(token=token_value, backend="y", data={})
        self.assertEqual(Partial.load(token=token_value), p)
        self.assertIsNone(Partial.load(token="y"))  # ruff: ignore[hardcoded-password-argument]
        self.assertIsNone(DjangoStrategy(DjangoStorage).partial_load("missing"))

        Partial.destroy(token=token_value)
        self.assertEqual(Partial.objects.count(), 0)

    @staticmethod
    def create_partial(age: timedelta, *, now: datetime | None = None) -> Partial:
        partial = Partial.objects.create(
            token="x",  # ruff: ignore[hardcoded-password-argument]
            backend="y",
            data={"args": [], "kwargs": {}},
        )
        timestamp = (now if now is not None else partial.timestamp) - age
        if now is not None and not settings.USE_TZ:
            timestamp = timestamp.replace(tzinfo=None)
        Partial.objects.filter(pk=partial.pk).update(timestamp=timestamp)
        partial.refresh_from_db()
        return partial

    @override_settings(TIME_ZONE="Europe/Prague")
    def test_load_expired(self):
        strategy = DjangoStrategy(DjangoStorage)
        now = datetime(2026, 2, 1, 12, tzinfo=ZoneInfo("Europe/Prague"))
        for use_tz in (True, False):
            with self.subTest(use_tz=use_tz), override_settings(USE_TZ=use_tz):
                clock = now if use_tz else now.replace(tzinfo=None)
                partial = self.create_partial(timedelta(days=7) - timedelta(microseconds=1), now=now)
                with mock.patch("social_django.storage.timezone.now", return_value=clock):
                    self.assertEqual(strategy.partial_load(partial.token), partial)
                Partial.destroy(partial.token)

                partial = self.create_partial(timedelta(days=7), now=now)
                with mock.patch("social_django.storage.timezone.now", return_value=clock):
                    self.assertIsNone(strategy.partial_load(partial.token))
                self.assertFalse(Partial.objects.exists())

    def test_undated_partial_is_expired(self):
        partial = self.create_partial(timedelta(0))
        partial.timestamp = None
        self.assertTrue(partial.is_expired(60))

    def test_destroy_expired(self):
        Partial.destroy(self.create_partial(timedelta(days=30)).token)
        self.assertFalse(Partial.objects.exists())

    @override_settings(SOCIAL_AUTH_EMAIL_VALIDATION_EXPIRED_THRESHOLD=60)
    def test_expiry_does_not_follow_email_validation(self):
        partial = self.create_partial(timedelta(seconds=61))
        self.assertEqual(DjangoStrategy(DjangoStorage).partial_load(partial.token), partial)

    @override_settings(
        SOCIAL_AUTH_EMAIL_VALIDATION_EXPIRED_THRESHOLD=60,
        SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=120,
    )
    def test_configured_expiry(self):
        strategy = DjangoStrategy(DjangoStorage)
        partial = self.create_partial(timedelta(seconds=61))
        self.assertEqual(strategy.partial_load(partial.token), partial)
        Partial.objects.filter(pk=partial.pk).update(timestamp=partial.timestamp - timedelta(seconds=121))
        self.assertIsNone(strategy.partial_load(partial.token))

    @override_settings(SOCIAL_AUTH_EMAIL_VALIDATION_EXPIRED_THRESHOLD=10 * 24 * 60 * 60)
    def test_longer_email_lifetime_does_not_extend_partial(self):
        partial = self.create_partial(timedelta(days=8))
        self.assertIsNone(DjangoStrategy(DjangoStorage).partial_load(partial.token))

    def test_disabled_expiry(self):
        for threshold in (None, 0):
            with (
                self.subTest(threshold=threshold),
                override_settings(SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=threshold),
            ):
                partial = self.create_partial(timedelta(days=30))
                self.assertEqual(DjangoStrategy(DjangoStorage).partial_load(partial.token), partial)
                Partial.destroy(partial.token)

    def test_cleanup_expired_uses_default_lifetime(self):
        active = self.create_partial(timedelta(days=6))
        expired = self.create_partial(timedelta(days=8))

        self.assertEqual(Partial.cleanup_expired(), 1)
        self.assertEqual(list(Partial.objects.values_list("pk", flat=True)), [active.pk])
        self.assertFalse(Partial.objects.filter(pk=expired.pk).exists())

    @override_settings(
        SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=30 * 24 * 60 * 60,
        SOCIAL_AUTH_GITHUB_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=24 * 60 * 60,
    )
    def test_cleanup_expired_uses_saved_backend_setting(self):
        global_active = self.create_partial(timedelta(days=15))
        github_expired = self.create_partial(timedelta(days=2))
        Partial.objects.filter(pk=github_expired.pk).update(backend="github")

        self.assertEqual(Partial.cleanup_expired(), 1)
        self.assertEqual(list(Partial.objects.values_list("pk", flat=True)), [global_active.pk])

    def test_cleanup_expired_honors_disabled_settings(self):
        for threshold in (None, 0):
            with (
                self.subTest(threshold=threshold),
                override_settings(SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=threshold),
            ):
                partial = self.create_partial(timedelta(days=30))
                self.assertEqual(Partial.cleanup_expired(), 0)
                self.assertTrue(Partial.objects.filter(pk=partial.pk).exists())
                partial.delete()

    @override_settings(
        SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=60,
        SOCIAL_AUTH_GITHUB_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=None,
    )
    def test_cleanup_expired_honors_disabled_backend(self):
        github = self.create_partial(timedelta(days=30))
        Partial.objects.filter(pk=github.pk).update(backend="github")
        global_expired = self.create_partial(timedelta(days=1))

        self.assertEqual(Partial.cleanup_expired(), 1)
        self.assertEqual(list(Partial.objects.values_list("pk", flat=True)), [github.pk])
        self.assertFalse(Partial.objects.filter(pk=global_expired.pk).exists())

    def test_cleanup_expired_uses_configured_strategy(self):
        partial = self.create_partial(timedelta(days=8))
        with mock.patch("social_django.utils.STRATEGY", "tests.test_models.ExtendedPartialCleanupStrategy"):
            self.assertEqual(Partial.cleanup_expired(), 0)
        self.assertTrue(Partial.objects.filter(pk=partial.pk).exists())

    def test_cleanup_expired_honors_strategy_disabled_expiry(self):
        partial = self.create_partial(timedelta(days=30))
        with mock.patch("social_django.utils.STRATEGY", "tests.test_models.DisabledPartialCleanupStrategy"):
            self.assertEqual(Partial.cleanup_expired(), 0)
        self.assertTrue(Partial.objects.filter(pk=partial.pk).exists())

    def test_cleanup_expired_uses_original_pause_time(self):
        partial = self.create_partial(timedelta(0))
        partial.data = {
            "args": [],
            "kwargs": {"partial_pipeline_timestamp": int(timezone.now().timestamp()) - 8 * 86400},
        }
        partial.save(update_fields=["data"])

        self.assertEqual(Partial.cleanup_expired(), 1)
        self.assertFalse(Partial.objects.exists())

    @override_settings(SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD=30 * 24 * 60 * 60)
    def test_clearsocial_age_does_not_shorten_partial_lifetime(self):
        active = self.create_partial(timedelta(days=2))
        expired = self.create_partial(timedelta(days=31))

        call_command("clearsocial", age=1)

        self.assertEqual(list(Partial.objects.values_list("pk", flat=True)), [active.pk])
        self.assertFalse(Partial.objects.filter(pk=expired.pk).exists())


class TestDjangoStorage(TestCase):
    def test_is_integrity_error(self):
        self.assertTrue(DjangoStorage.is_integrity_error(IntegrityError()))


class UserCreationIntegrityTest(TestCase):
    def test_unrelated_integrity_error_is_preserved(self):
        error = IntegrityError("Unrelated constraint")
        manager = get_user_model().objects
        with mock.patch.object(manager, "create_user", side_effect=error), self.assertRaises(IntegrityError) as caught:
            UserSocialAuth.create_user(username="new-user")
        self.assertIs(caught.exception, error)

    def test_unique_username_has_structured_reason(self):
        UserSocialAuth.create_user(username="existing-user")
        with self.assertRaises(AuthAssociationError) as caught:
            UserSocialAuth.create_user(username="existing-user")
        self.assertEqual(caught.exception.code, "username_in_use")
        self.assertEqual(caught.exception.stage, "pipeline")
        self.assertIsInstance(caught.exception.__cause__, IntegrityError)

    def test_unrelated_unique_constraint_is_preserved(self):
        UserSocialAuth.create_user(username="existing-user")
        cause = sqlite3.IntegrityError("UNIQUE constraint failed: auth_user.other_field")
        cause.sqlite_errorcode = SQLITE_UNIQUE_ERROR_CODE
        error = IntegrityError("Unrelated uniqueness failure")
        error.__cause__ = cause
        with (
            mock.patch.object(get_user_model().objects, "create_user", side_effect=error),
            self.assertRaises(IntegrityError) as caught,
        ):
            UserSocialAuth.create_user(username="existing-user")
        self.assertIs(caught.exception, error)

    def test_positional_username_conflict(self):
        UserSocialAuth.create_user("existing-user")
        with self.assertRaises(AuthAssociationError) as caught:
            UserSocialAuth.create_user("existing-user")
        self.assertEqual(caught.exception.code, "username_in_use")

    def test_sqlite_without_extended_error_code(self):
        cause = sqlite3.IntegrityError("UNIQUE constraint failed: auth_user.username")
        self.assertFalse(hasattr(cause, "sqlite_errorcode"))
        error = IntegrityError("Username uniqueness failure")
        error.__cause__ = cause
        with (
            mock.patch.object(get_user_model().objects, "create_user", side_effect=error),
            self.assertRaises(AuthAssociationError) as caught,
        ):
            UserSocialAuth.create_user("existing-user")
        self.assertEqual(caught.exception.code, "username_in_use")

    def test_import_without_python_311_sqlite_constant(self):
        with mock.patch.dict(sqlite3.__dict__):
            sqlite3.__dict__.pop("SQLITE_CONSTRAINT_UNIQUE", None)
            sqlite3.__dict__.pop("SQLITE_CONSTRAINT_PRIMARYKEY", None)
            namespace = runpy.run_path(storage.__file__)
        self.assertEqual(namespace["SQLITE_UNIQUE_ERROR_CODE"], 2067)
        self.assertEqual(namespace["SQLITE_PRIMARY_KEY_ERROR_CODE"], 1555)

    @isolate_apps()
    def test_sqlite_primary_key_identifiers(self):
        class UsernamePrimaryKeyUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, primary_key=True)

            class Meta:
                app_label = "tests"
                db_table = "primary_identifier"

        class EmailPrimaryKeyUser(models.Model):
            USERNAME_FIELD = "email"
            EMAIL_FIELD = "address"
            email = models.CharField(max_length=150)
            address = models.EmailField(primary_key=True)

            class Meta:
                app_label = "tests"
                db_table = "primary_identifier"

        for model, field, code in (
            (UsernamePrimaryKeyUser, "username", "username_in_use"),
            (EmailPrimaryKeyUser, "address", "email_in_use"),
        ):
            with self.subTest(field=field):
                database = sqlite3.connect(":memory:")
                try:
                    database.execute(f"CREATE TABLE primary_identifier ({field} TEXT PRIMARY KEY)")
                    database.execute("INSERT INTO primary_identifier VALUES ('existing')")
                    with self.assertRaises(sqlite3.IntegrityError) as caught:
                        database.execute("INSERT INTO primary_identifier VALUES ('existing')")
                finally:
                    database.close()
                cause = caught.exception
                self.assertEqual(getattr(cause, "sqlite_errorcode", SQLITE_PRIMARY_KEY_ERROR_CODE), 1555)
                error = IntegrityError("Primary key uniqueness failure")
                error.__cause__ = cause
                with (
                    mock.patch.object(UserSocialAuth, "user_model", return_value=model),
                    mock.patch.object(model.objects, "create_user", side_effect=error, create=True),
                    self.assertRaises(AuthAssociationError) as caught,
                ):
                    UserSocialAuth.create_user("existing")
                self.assertEqual(caught.exception.code, code)
                self.assertIs(caught.exception.__cause__, error)

                cause = sqlite3.IntegrityError("UNIQUE constraint failed: primary_identifier.other_field")
                cause.sqlite_errorcode = SQLITE_PRIMARY_KEY_ERROR_CODE
                error.__cause__ = cause
                with (
                    mock.patch.object(UserSocialAuth, "user_model", return_value=model),
                    mock.patch.object(model.objects, "create_user", side_effect=error, create=True),
                    self.assertRaises(IntegrityError) as caught,
                ):
                    UserSocialAuth.create_user("existing")
                self.assertIs(caught.exception, error)

    def test_common_named_username_constraint_is_recognized_without_introspection(self):
        for diagnostic in (
            SimpleNamespace(sqlstate="23505", diag=SimpleNamespace(constraint_name="auth_user_username_key")),
            SimpleNamespace(pgcode="23505", diag=SimpleNamespace(constraint_name="auth_user_username_key")),
            Exception(1062, "Duplicate entry 'private-value' for key 'username'"),
            Exception(1062, "Duplicate entry 'private-value' for key 'auth_user.username'"),
        ):
            error = IntegrityError("Username conflict")
            # Exception chaining requires an exception, including for structured diagnostics.
            if not isinstance(diagnostic, Exception):
                wrapped = Exception("Duplicate identifier")
                wrapped.__dict__.update(vars(diagnostic))
                cause = wrapped
            else:
                cause = diagnostic
            error.__cause__ = cause
            with (
                self.subTest(cause=cause),
                mock.patch.object(get_user_model().objects, "create_user", side_effect=error),
                self.assertRaises(AuthAssociationError) as caught,
            ):
                UserSocialAuth.create_user("existing")
            self.assertEqual(caught.exception.code, "username_in_use")
            self.assertIs(caught.exception.__cause__, error)
            self.assertNotIn("private-value", str(caught.exception))

    @isolate_apps()
    def test_explicit_single_field_constraint_names(self):
        class IdentifierUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150)
            email = models.EmailField()
            other = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"
                constraints: ClassVar[list[models.BaseConstraint]] = [
                    models.UniqueConstraint(fields=["username"], name="unique_username"),
                    models.UniqueConstraint(fields=["email"], name="unique_email"),
                    models.UniqueConstraint(fields=["other"], name="unrelated"),
                    models.UniqueConstraint(fields=["username", "email"], name="composite"),
                ]

        for name, code in (
            ("unique_username", "username_in_use"),
            ("unique_email", "email_in_use"),
            ("unrelated", None),
            ("composite", None),
        ):
            error = IntegrityError("Unique constraint")
            cause = Exception("Duplicate identifier")
            cause.sqlstate = "23505"
            cause.diag = SimpleNamespace(constraint_name=name)
            error.__cause__ = cause
            family = AuthAssociationError if code is not None else IntegrityError
            with (
                self.subTest(name=name),
                mock.patch.object(UserSocialAuth, "user_model", return_value=IdentifierUser),
                mock.patch.object(IdentifierUser.objects, "create_user", side_effect=error, create=True),
                self.assertRaises(family) as caught,
            ):
                UserSocialAuth.create_user("existing")
            if code is not None:
                self.assertEqual(caught.exception.code, code)
            else:
                self.assertIs(caught.exception, error)

    def test_unrecognized_diagnostics_propagate_without_introspection(self):
        causes = [
            sqlite3.IntegrityError("UNIQUE constraint failed: index 'unique_lower_email'"),
            Exception(SimpleNamespace(code=1, message="ORA-00001: unique constraint (AUTH.EMAIL) violated")),
            Exception(1062, "Unknown duplicate diagnostic"),
            Exception(1048, "Column cannot be null"),
        ]
        for sqlstate, name in (("23505", "unknown_constraint"), ("23503", "auth_user_username_key")):
            cause = Exception("Storage failure")
            cause.sqlstate = sqlstate
            cause.diag = SimpleNamespace(constraint_name=name)
            causes.append(cause)
        for cause in causes:
            error = IntegrityError("Unrecognized constraint")
            error.__cause__ = cause
            with (
                self.subTest(cause=cause),
                mock.patch.object(get_user_model().objects, "create_user", side_effect=error),
                self.assertRaises(IntegrityError) as caught,
            ):
                UserSocialAuth.create_user("existing")
            self.assertIs(caught.exception, error)

    @isolate_apps()
    def test_inherited_identifier_conflicts_use_parent_table(self):
        class ParentUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, unique=True)
            email = models.EmailField(unique=True)

            class Meta:
                app_label = "tests"

        class ChildUser(ParentUser):
            extra = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"

        for field, code in (("username", "username_in_use"), ("email", "email_in_use")):
            for vendor in ("sqlite", "postgresql", "mysql"):
                if vendor == "sqlite":
                    cause = sqlite3.IntegrityError(f"UNIQUE constraint failed: tests_parentuser.{field}")
                elif vendor == "postgresql":
                    cause = Exception("Duplicate identifier")
                    cause.sqlstate = "23505"
                    cause.diag = SimpleNamespace(constraint_name=f"tests_parentuser_{field}_key")
                else:
                    cause = Exception(1062, f"Duplicate entry 'existing' for key '{field}'")
                error = IntegrityError("Inherited identifier conflict")
                error.__cause__ = cause
                with (
                    self.subTest(field=field, vendor=vendor),
                    mock.patch.object(UserSocialAuth, "user_model", return_value=ChildUser),
                    mock.patch.object(ChildUser.objects, "create_user", side_effect=error, create=True),
                    self.assertRaises(AuthAssociationError) as caught,
                ):
                    UserSocialAuth.create_user("existing")
                self.assertEqual(caught.exception.code, code)

    def test_migration_generated_constraint_names_need_no_database_queries(self):
        field = get_user_model()._meta.get_field("username")
        statement = connection.schema_editor()._create_unique_sql(field.model, [field])
        name = str(statement.parts["name"]).strip('"`')
        self.assertTrue(name.endswith("_uniq"))
        for vendor in ("postgresql", "mysql"):
            if vendor == "postgresql":
                cause = Exception("Duplicate identifier")
                cause.sqlstate = "23505"
                cause.diag = SimpleNamespace(constraint_name=name)
            else:
                cause = Exception(1062, f"Duplicate entry 'private-value' for key '{name}'")
            error = IntegrityError("Identifier conflict")
            error.__cause__ = cause
            with self.subTest(vendor=vendor), self.assertNumQueries(0):
                self.assertEqual(UserSocialAuth._user_creation_conflict(error), "username_in_use")

    @isolate_apps()
    def test_single_identifier_unique_together_needs_no_database_queries(self):
        class TogetherUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150)
            email = models.EmailField()
            other = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"
                unique_together = (("username",), ("email",), ("username", "other"))

        for fields, code in (
            (("username",), "username_in_use"),
            (("email",), "email_in_use"),
            (("username", "other"), None),
        ):
            columns = [TogetherUser._meta.get_field(field) for field in fields]
            statement = connection.schema_editor()._create_unique_sql(TogetherUser, columns)
            name = str(statement.parts["name"]).strip('"`')
            for vendor in ("postgresql", "mysql"):
                if vendor == "postgresql":
                    cause = Exception("Duplicate identifier")
                    cause.sqlstate = "23505"
                    cause.diag = SimpleNamespace(constraint_name=name)
                else:
                    cause = Exception(1062, f"Duplicate entry 'private-value' for key '{name}'")
                error = IntegrityError("Identifier conflict")
                error.__cause__ = cause
                with (
                    self.subTest(fields=fields, vendor=vendor),
                    mock.patch.object(UserSocialAuth, "user_model", return_value=TogetherUser),
                    self.assertNumQueries(0),
                ):
                    self.assertEqual(UserSocialAuth._user_creation_conflict(error), code)
        # unique_together does not create inline field constraints.
        field = TogetherUser._meta.get_field("username")
        self.assertNotIn("username", UserSocialAuth._identifier_constraint_names(field, "mysql"))
        self.assertNotIn(
            f"{TogetherUser._meta.db_table}_username_key",
            UserSocialAuth._identifier_constraint_names(field, "postgresql"),
        )

    @isolate_apps()
    def test_mysql_primary_key_is_recognized_only_for_identifier_fields(self):
        class PrimaryUsernameUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, primary_key=True)

            class Meta:
                app_label = "tests"

        class PrimaryEmailUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150)
            email = models.EmailField(primary_key=True)

            class Meta:
                app_label = "tests"

        for model, code in (
            (PrimaryUsernameUser, "username_in_use"),
            (PrimaryEmailUser, "email_in_use"),
            (get_user_model(), None),
        ):
            error = IntegrityError("Primary key conflict")
            error.__cause__ = Exception(1062, "Duplicate entry 'private-value' for key 'PRIMARY'")
            family = IntegrityError if code is None else AuthAssociationError
            with (
                self.subTest(model=model),
                mock.patch.object(UserSocialAuth, "user_model", return_value=model),
                mock.patch.object(model.objects, "create_user", side_effect=error, create=True),
                self.assertRaises(family) as caught,
            ):
                UserSocialAuth.create_user("existing")
            if code is None:
                self.assertIs(caught.exception, error)
            else:
                self.assertEqual(caught.exception.code, code)

    @isolate_apps()
    def test_explicit_unrelated_constraint_does_not_match_identifier_defaults(self):
        class ConstraintUser(models.Model):
            USERNAME_FIELD = "username"
            username = models.CharField(max_length=150, unique=True)
            email = models.EmailField(unique=True)
            other = models.CharField(max_length=150)

            class Meta:
                app_label = "tests"
                constraints: ClassVar[list[models.BaseConstraint]] = [
                    models.UniqueConstraint(fields=["other"], name="username"),
                    models.UniqueConstraint(fields=["other"], name="email"),
                ]

        for vendor in ("postgresql", "mysql"):
            for name in ("username", "email"):
                error = IntegrityError("Unrelated conflict")
                if vendor == "postgresql":
                    cause = Exception("Duplicate unrelated field")
                    cause.sqlstate = "23505"
                    cause.diag = SimpleNamespace(constraint_name=name)
                else:
                    cause = Exception(1062, f"Duplicate entry 'private-value' for key '{name}'")
                error.__cause__ = cause
                with (
                    self.subTest(vendor=vendor, name=name),
                    mock.patch.object(UserSocialAuth, "user_model", return_value=ConstraintUser),
                    mock.patch.object(ConstraintUser.objects, "create_user", side_effect=error, create=True),
                    self.assertRaises(IntegrityError) as caught,
                ):
                    UserSocialAuth.create_user("existing")
                self.assertIs(caught.exception, error)

    def test_postgresql_bare_column_names_are_not_inferred_to_be_identifiers(self):
        for name in ("username", "email"):
            error = IntegrityError("Unknown constraint")
            cause = Exception("Duplicate unrelated field")
            cause.sqlstate = "23505"
            cause.diag = SimpleNamespace(constraint_name=name)
            error.__cause__ = cause
            with (
                self.subTest(name=name),
                mock.patch.object(get_user_model().objects, "create_user", side_effect=error),
                self.assertRaises(IntegrityError) as caught,
            ):
                UserSocialAuth.create_user("existing")
            self.assertIs(caught.exception, error)
