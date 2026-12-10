from __future__ import annotations

import logging
from collections.abc import Iterable
from enum import StrEnum
from http import HTTPStatus
from typing import TYPE_CHECKING, cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from asgiref.sync import iscoroutinefunction, markcoroutinefunction
from django.apps import apps
from django.conf import settings
from django.contrib import messages
from django.contrib.messages.api import MessageFailure
from django.contrib.sessions.backends.base import SessionBase, UpdateError
from django.shortcuts import redirect, render
from django.utils.cache import add_never_cache_headers
from django.utils.decorators import sync_and_async_middleware
from social_core.exceptions import (
    AuthAssociationError,
    AuthCanceled,
    AuthCredentialError,
    AuthInputError,
    AuthPolicyError,
    AuthProviderError,
    AuthResponseError,
    AuthSessionError,
    SocialAuthBaseException,
)
from social_core.utils import social_logger

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from typing import ClassVar

    from django.http import HttpRequest, HttpResponse


class ErrorTransport(StrEnum):
    """Transport mechanisms for delivering social auth error messages to the client."""

    MESSAGES = "messages"
    QUERY = "query"


@sync_and_async_middleware
class SocialAuthExceptionMiddleware:
    """
    Middleware that handles Social Auth AuthExceptions by providing the user
    with a message, logging an error, and redirecting to some next location.

    By default, the exception message itself is sent to the user and they are
    redirected to the location specified in the SOCIAL_AUTH_LOGIN_ERROR_URL
    setting. Without an error URL, a page is rendered using the overridable
    social_django/error.html template and a status appropriate to the failure.

    Error transport can be configured via the SOCIAL_AUTH_ERROR_TRANSPORT setting
    as a list of ErrorTransport enum values or strings:
    - ErrorTransport.MESSAGES ('messages', default): Uses django.contrib.messages framework.
    - ErrorTransport.QUERY ('query'): Encodes error message and backend into the redirect URL query parameters.

    This middleware can be extended by overriding get_message, get_redirect_uri,
    get_error_status, or render_error, which each accept request and exception.
    """

    DEFAULT_TRANSPORT: ClassVar[list[ErrorTransport]] = [ErrorTransport.MESSAGES]
    ERROR_PARAM_NAME: ClassVar[str] = "message"
    BACKEND_PARAM_NAME: ClassVar[str] = "backend"

    get_response: Callable[[HttpRequest], HttpResponse | Awaitable[HttpResponse]]

    def __init__(
        self,
        get_response: Callable[[HttpRequest], HttpResponse | Awaitable[HttpResponse]],
    ) -> None:
        """Initialize the middleware with the next response handler.

        Marks the middleware as coroutine function if get_response is async.
        """
        self.get_response = get_response

        if iscoroutinefunction(get_response):
            markcoroutinefunction(self)

    def __call__(self, request: HttpRequest) -> HttpResponse | Awaitable[HttpResponse]:
        """Process the incoming request and return the response."""
        return self.get_response(request)

    def process_exception(self, request: HttpRequest, exception: Exception) -> HttpResponse | None:
        """Process caught SocialAuthBaseException instances.

        Dispatches error messages across configured transports (messages, query parameters)
        and redirects to the error URL, or renders an error page when no URL is set.
        """
        strategy = getattr(request, "social_strategy", None)
        # Guard 1: Skip if no strategy is available or if the exception should be re-raised
        if strategy is None or self.raise_exception(request, exception):
            return None

        # Guard 2: Skip if the exception is not a SocialAuthBaseException
        if not isinstance(exception, SocialAuthBaseException):
            return None

        backend = getattr(request, "backend", None)
        backend_name = getattr(backend, "name", "unknown-backend")

        url = self.get_redirect_uri(request, exception)
        if not url:
            response = self.render_error(request, exception)
            self._keep_session_changes(request, response)
            return response

        status = self.get_error_status(request, exception)
        if status >= HTTPStatus.INTERNAL_SERVER_ERROR:
            self._log_error(exception, status)

        message = self.get_message(request, exception)
        transports = self.get_transport_modes(request)

        metadata = None
        if strategy.setting("ERROR_INCLUDE_METADATA", False, backend=backend):
            metadata = exception.public_metadata()
        url = self.dispatch_error(request, transports, url, message, backend_name, metadata=metadata)

        if url:
            return redirect(url)
        return None

    def get_error_status(self, request: HttpRequest, exception: SocialAuthBaseException) -> int:
        """Map local authentication failures to HTTP statuses, independently of provider statuses."""
        code_statuses = {
            "invalid_expiry": HTTPStatus.INTERNAL_SERVER_ERROR,
            "response_expired": HTTPStatus.FORBIDDEN,
            "nonce_mismatch": HTTPStatus.FORBIDDEN,
        }
        if exception.code in code_statuses:
            return code_statuses[exception.code]

        if isinstance(exception, AuthProviderError):
            return {
                "timeout": HTTPStatus.GATEWAY_TIMEOUT,
                "tls_error": HTTPStatus.BAD_GATEWAY,
                "http_error": HTTPStatus.BAD_GATEWAY,
            }.get(exception.code, HTTPStatus.SERVICE_UNAVAILABLE)

        family_statuses = (
            (AuthInputError, HTTPStatus.BAD_REQUEST),
            (AuthSessionError, HTTPStatus.FORBIDDEN),
            (AuthCredentialError, HTTPStatus.FORBIDDEN),
            (AuthPolicyError, HTTPStatus.FORBIDDEN),
            (AuthCanceled, HTTPStatus.FORBIDDEN),
            (AuthAssociationError, HTTPStatus.CONFLICT),
            (AuthResponseError, HTTPStatus.BAD_GATEWAY),
        )
        for family, status in family_statuses:
            if isinstance(exception, family):
                return status
        return HTTPStatus.INTERNAL_SERVER_ERROR

    @staticmethod
    def _log_error(exception: SocialAuthBaseException, status: int) -> None:
        social_logger.log(
            logging.ERROR if status >= HTTPStatus.INTERNAL_SERVER_ERROR else logging.WARNING,
            "Social authentication failure: code=%s source=%s stage=%s status=%s",
            exception.code,
            exception.source,
            exception.stage,
            status,
            exc_info=(type(exception), exception, exception.__traceback__)
            if status >= HTTPStatus.INTERNAL_SERVER_ERROR
            else None,
        )

    @staticmethod
    def _keep_session_changes(request: HttpRequest, response: HttpResponse) -> None:
        """Persist the failed request's session changes, as an error redirect would.

        SessionMiddleware does not save sessions for 5xx responses, which would
        bring back one-time flow values (state, request tokens) that the failed
        callback has already consumed.
        """
        session = getattr(request, "session", None)
        if (
            response.status_code < HTTPStatus.INTERNAL_SERVER_ERROR
            or not isinstance(session, SessionBase)
            or not session.modified
            or session.is_empty()
        ):
            return
        try:
            session.save()
        except UpdateError:
            # The session was deleted meanwhile, so there is nothing left to reuse.
            return
        response.set_cookie(
            settings.SESSION_COOKIE_NAME,
            cast("str", session.session_key),
            max_age=None if session.get_expire_at_browser_close() else session.get_expiry_age(),
            domain=settings.SESSION_COOKIE_DOMAIN,
            path=settings.SESSION_COOKIE_PATH,
            secure=settings.SESSION_COOKIE_SECURE,
            httponly=settings.SESSION_COOKIE_HTTPONLY,
            samesite=settings.SESSION_COOKIE_SAMESITE,
        )

    def render_error(self, request: HttpRequest, exception: SocialAuthBaseException) -> HttpResponse:
        """Render a safe failure page and retain server error tracebacks in logs."""
        status = self.get_error_status(request, exception)
        self._log_error(exception, status)
        response = render(
            request,
            "social_django/error.html",
            {"message": self.get_message(request, exception), **exception.public_metadata()},
            status=status,
        )
        add_never_cache_headers(response)
        return response

    def dispatch_error(  # ruff: ignore[too-many-parameters]
        self,
        request: HttpRequest,
        transports: list[ErrorTransport],
        url: str | None,
        message: str,
        backend_name: str,
        *,
        metadata: dict[str, str] | None = None,
    ) -> str | None:
        """Dispatch the error across the configured error transport mechanisms.

        Handles Django messages and URL query parameter appending, returning
        the potentially updated redirect URL.
        """
        # 1. Handle Django Messages transport if enabled
        if ErrorTransport.MESSAGES in transports:
            if apps.is_installed("django.contrib.messages"):
                social_logger.info(message)
                try:
                    messages.error(request, message, extra_tags=f"social-auth {backend_name}")
                except MessageFailure:
                    # Fallback to query parameter if message backend storage fails
                    if ErrorTransport.QUERY not in transports:
                        url = self.append_query_params(request, url, message, backend_name, metadata=metadata)
            elif ErrorTransport.QUERY not in transports:
                social_logger.error(message)

        # 2. Handle Query Parameter transport if enabled
        if ErrorTransport.QUERY in transports:
            if ErrorTransport.MESSAGES not in transports or not apps.is_installed("django.contrib.messages"):
                social_logger.info(message)
            url = self.append_query_params(request, url, message, backend_name, metadata=metadata)

        return url

    def get_transport_modes(self, request: HttpRequest) -> list[ErrorTransport]:
        """Resolve and return the configured list of ErrorTransport modes for the request/backend.

        Checks the ERROR_TRANSPORT setting (backend-specific if available),
        normalizing single items and iterables. Falls back to DEFAULT_TRANSPORT
        if no valid modes are found.
        """
        strategy = getattr(request, "social_strategy", None)
        backend = getattr(request, "backend", None)
        if strategy is None:
            return list(self.DEFAULT_TRANSPORT)

        raw_transports = strategy.setting("ERROR_TRANSPORT", self.DEFAULT_TRANSPORT, backend=backend)
        if isinstance(raw_transports, (str, ErrorTransport)):
            candidates = [raw_transports]
        elif isinstance(raw_transports, Iterable):
            candidates = list(raw_transports)
        else:
            candidates = [raw_transports]

        transports: list[ErrorTransport] = []
        for item in candidates:
            if isinstance(item, ErrorTransport):
                mode = item
            else:
                try:
                    mode = ErrorTransport(str(item).lower().strip())
                except ValueError:
                    continue
            if mode not in transports:
                transports.append(mode)

        return transports or list(self.DEFAULT_TRANSPORT)

    def get_error_param_name(self, request: HttpRequest) -> str:
        """Return the query parameter name used for error messages."""
        strategy = getattr(request, "social_strategy", None)
        backend = getattr(request, "backend", None)
        if strategy is not None:
            return strategy.setting("ERROR_PARAM_NAME", self.ERROR_PARAM_NAME, backend=backend)
        return self.ERROR_PARAM_NAME

    def get_backend_param_name(self, request: HttpRequest) -> str:
        """Return the query parameter name used for the backend identifier."""
        strategy = getattr(request, "social_strategy", None)
        backend = getattr(request, "backend", None)
        if strategy is not None:
            return strategy.setting("BACKEND_PARAM_NAME", self.BACKEND_PARAM_NAME, backend=backend)
        return self.BACKEND_PARAM_NAME

    def append_query_params(
        self,
        request: HttpRequest,
        url: str | None,
        message: str,
        backend_name: str,
        *,
        metadata: dict[str, str] | None = None,
    ) -> str | None:
        """Append or update error message and backend query parameters in the redirect URL.

        Preserves any existing URL fragments and other parameters while updating
        configured error parameter names.
        """
        if not url:
            return url

        error_param = self.get_error_param_name(request)
        backend_param = self.get_backend_param_name(request)

        scheme, netloc, path, query, fragment = urlsplit(url)
        query_params = parse_qsl(query, keep_blank_values=True)

        # Overwrite existing parameters so the latest failure details from the
        # current request are passed to the redirect target rather than stale values.
        values = {error_param: message, backend_param: backend_name}
        for key, value in (metadata or {}).items():
            # Configured message/backend names retain their established meaning.
            values.setdefault(key, value)
        replaced_keys = set(values)
        if metadata is not None:
            replaced_keys.update(("error_code", "error_source", "error_stage", "error_recovery"))
        updated_params = [(k, v) for k, v in query_params if k not in replaced_keys]
        updated_params.extend(values.items())

        new_query = urlencode(updated_params, quote_via=quote)
        return urlunsplit((scheme, netloc, path, new_query, fragment))

    def raise_exception(self, request: HttpRequest, exception: Exception) -> bool | None:
        """Return True if the caught exception should be re-raised instead of caught."""
        strategy = getattr(request, "social_strategy", None)
        if strategy is not None:
            backend = getattr(request, "backend", None)
            return strategy.setting("RAISE_EXCEPTIONS", settings.DEBUG, backend=backend)
        return None

    def get_message(self, request: HttpRequest, exception: Exception) -> str:
        """Return the error message string from the caught exception."""
        return str(exception)

    def get_redirect_uri(self, request: HttpRequest, exception: Exception) -> str | None:
        """Return the redirect URL target for the exception."""
        strategy = getattr(request, "social_strategy", None)
        backend = getattr(request, "backend", None)
        if strategy is None:
            return None
        return strategy.setting("LOGIN_ERROR_URL", backend=backend)
