from __future__ import annotations

import re
from datetime import timedelta
from typing import TYPE_CHECKING
from urllib.parse import unquote, urljoin, urlsplit

from django.conf import settings
from django.contrib.auth import REDIRECT_FIELD_NAME, login
from django.contrib.auth.decorators import login_not_required, login_required
from django.core.exceptions import BadRequest
from django.http import Http404, HttpResponseRedirect
from django.shortcuts import render, resolve_url
from django.urls import Resolver404, get_script_prefix, resolve, reverse
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.cache import never_cache
from django.views.decorators.clickjacking import xframe_options_deny
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from django.views.decorators.http import require_GET, require_POST
from social_core.actions import do_auth, do_complete, do_disconnect
from social_core.backends.legacy import LegacyAuth
from social_core.utils import (
    PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME,
    PARTIAL_TOKEN_PENDING_SESSION_NAME,
    PARTIAL_TOKEN_SESSION_NAME,
    setting_name,
    social_logger,
)

from .constants import IDP_LAUNCH_FIELD, LaunchBridge, RedirectParamName
from .storage import REJECT_ADOPTED_ASSOCIATION
from .utils import (
    apply_framing_protection,
    check_fetch_metadata,
    get_allowed_redirect_hosts,
    get_app_launch_forwarded_params,
    get_backend_issuer,
    is_launch_bridge_enabled,
    psa,
    resolve_redirect_uri,
    validate_app_launch_origin,
    validate_idp_issuer,
)

if TYPE_CHECKING:
    from social_core.storage import UserMixin

NAMESPACE = getattr(settings, setting_name("URL_NAMESPACE"), None) or "social"

# Calling `session.set_expiry(None)` results in a session lifetime equal to
# platform default session lifetime.
DEFAULT_SESSION_TIMEOUT = None

# Session value mapping backends to values saved for anonymously begun requests.
ANONYMOUS_FLOW_SESSION_NAME = "social_auth_anonymous_flow"


def _discard_session_flows_begun_anonymously(request):
    """
    Forget the session's pending authentication requests begun before the user signed in.

    ``login()`` keeps the data of an anonymous session, so the session may
    still hold the state, nonce or PKCE verifier of a request begun while no
    user was signed in, possibly by somebody else using the same browser.
    Backends bind a provider callback to the session that began the request,
    not to a local user, so completing it now would link whichever provider
    identity answered it to the signed-in user.
    """
    if not request.user.is_authenticated:
        return
    strategy = request.social_strategy
    pending = strategy.session_pop(ANONYMOUS_FLOW_SESSION_NAME) or {}
    for names in pending.values():
        for name in names:
            strategy.session_pop(name)


def _remember_session_flow_begun_anonymously(request):
    """Record the session values saved by a request begun while no user was signed in."""
    if request.user.is_authenticated:
        return
    strategy = request.social_strategy
    pending = strategy.session_get(ANONYMOUS_FLOW_SESSION_NAME) or {}
    names = strategy.session_names_saved.union(pending.get(request.backend.name, ()))
    # Completed and expired requests have already removed their values.
    names = sorted(name for name in names if strategy.session_get(name) is not None)
    if names:
        pending[request.backend.name] = names
    else:
        pending.pop(request.backend.name, None)
    if pending:
        strategy.session_set(ANONYMOUS_FLOW_SESSION_NAME, pending)
    else:
        strategy.session_pop(ANONYMOUS_FLOW_SESSION_NAME)


def _redirect_authenticated_idp_launch(request, backend, target):
    if target and (
        not url_has_allowed_host_and_scheme(
            target,
            allowed_hosts=get_allowed_redirect_hosts(request, backend=request.backend),
            require_https=request.is_secure(),
        )
        or _leads_to_launch_bridge(request, backend, target)
    ):
        target = None
    if target:
        social_logger.info("idp_launch: Redirecting authenticated user to validated target")
        return HttpResponseRedirect(target)

    # resolve_url supports named URL patterns in LOGIN_REDIRECT_URL; request targets
    # have already been validated and must not be interpreted as URL pattern names.
    fallback = resolve_url(settings.LOGIN_REDIRECT_URL)
    if _leads_to_launch_bridge(request, backend, fallback):
        social_logger.warning("idp_launch: LOGIN_REDIRECT_URL reaches a launch bridge; using site root")
        fallback = "/"
        if _leads_to_launch_bridge(request, backend, fallback):
            raise BadRequest
    social_logger.info("idp_launch: Redirecting authenticated user to login redirect")
    return HttpResponseRedirect(fallback)


@never_cache
@login_not_required
@require_POST
@psa(f"{NAMESPACE}:complete")
def auth(request, backend):
    # Do not let a signed-in request complete a flow begun anonymously in this
    # session, including a marked IdP launch POST that bypasses authentication.
    _discard_session_flows_begun_anonymously(request)
    if (
        IDP_LAUNCH_FIELD in request.POST
        and is_launch_bridge_enabled(LaunchBridge.IDP)
        and request.user.is_authenticated
    ):
        target = resolve_redirect_uri(
            request,
            request.POST.get(REDIRECT_FIELD_NAME),
            RedirectParamName.NEXT,
            "idp_launch",
            backend=request.backend,
        )
        return _redirect_authenticated_idp_launch(request, backend, target)
    try:
        return do_auth(request.backend, redirect_name=REDIRECT_FIELD_NAME, user=request.user)
    finally:
        _remember_session_flow_begun_anonymously(request)


@never_cache
@login_not_required
@require_GET
@xframe_options_deny  # Layer 1: Framing protection
@psa()
def idp_launch(request, backend):
    """
    Bridge IdP-initiated GET redirects to the CSRF-protected `social:begin` POST flow.

    Provides a layered security approach:
    1. Framing protection: Applies X-Frame-Options: DENY and CSP frame-ancestors 'none'.
    2. Open redirect prevention: Validates target_link_uri parameter using `is_safe_url`,
       logging and dropping invalid external URLs.
    3. Parameter whitelisting: Strictly accepts only `iss` and `target_link_uri` per OIDC spec.
    4. Authenticated session bypass: Immediately redirects authenticated users to
       `safe_target_link_uri` or `settings.LOGIN_REDIRECT_URL`, skipping the backend roundtrip.
    5. Fetch Metadata validation: Inspects `Sec-Fetch-*` headers to detect embedding or non-document requests.
    6. Manual confirmation fallback: Disables automatic JavaScript submission if Fetch Metadata indicates
       a framed or non-top-level navigation context.
    7. CSRF protection: Form POSTs to `social:begin` with a valid Django CSRF token.

    Args:
        request: The HttpRequest object.
        backend: The social backend to initiate authentication for.

    Returns:
        An HttpResponse rendering the launch form template with appropriate security headers, or
        redirecting authenticated users.

    Raises:
        Http404: If the IDP launch bridge is not enabled.
        BadRequest: If the ID token issuer URL is invalid.
        BadRequest: If the `iss` parameter doesn't match the configured ID token issuer(s).
    """
    if not is_launch_bridge_enabled(LaunchBridge.IDP):
        raise Http404

    backend_obj = request.backend
    iss = request.GET.get("iss")

    # Layer 3: Parameter whitelisting — Verify the 'iss' query parameter against backend ID token issuer(s)
    validated_iss, iss_error = validate_idp_issuer(backend_obj, backend, iss)
    if iss_error:
        social_logger.error("idp_launch: %s", iss_error)
        raise BadRequest(iss_error)

    # Layer 2: Open redirect prevention — Validate target_link_uri against allowed hosts
    # before setting redirect parameter
    raw_target_link_uri = request.GET.get(RedirectParamName.TARGET_LINK_URI.value)
    safe_target_link_uri = resolve_redirect_uri(
        request,
        raw_target_link_uri,
        RedirectParamName.TARGET_LINK_URI,
        "idp_launch",
        backend=backend_obj,
    )

    if safe_target_link_uri and _leads_to_launch_bridge(request, backend, safe_target_link_uri):
        social_logger.warning("idp_launch: discarded launch bridge target_link_uri")
        safe_target_link_uri = None

    # Layer 4: Authenticated session bypass — Skip authentication roundtrip if session is already authenticated
    user = getattr(request, "user", None)
    if user and user.is_authenticated:
        return _redirect_authenticated_idp_launch(request, backend, safe_target_link_uri)

    # Layers 5 & 6: Fetch Metadata validation & Manual confirmation fallback — Inspect Sec-Fetch-* headers
    auto_submit, _ = check_fetch_metadata(request, "idp_launch")

    # Whitelist parameters passed to social:begin
    params = {"iss": validated_iss, IDP_LAUNCH_FIELD: "1"}
    if safe_target_link_uri:
        params[REDIRECT_FIELD_NAME] = safe_target_link_uri

    # Layer 7: CSRF protection — Render launch template targeting social:begin with CSRF token
    response = render(
        request,
        "social_django/launch.html",
        {
            "action_url": reverse(f"{NAMESPACE}:begin", args=[backend]),
            "params": params,
            # Pairs avoid template lookups such as `params.items` resolving forwarded fields
            "fields": list(params.items()),
            "auto_submit": auto_submit,
        },
    )

    # Layer 1: Framing protection — Enforce CSP frame-ancestors 'none' (X-Frame-Options: DENY applied via decorator)
    return apply_framing_protection(response)


@never_cache
@login_not_required
@require_GET
@xframe_options_deny  # Layer 3: Framing protection
@psa()
def app_launch(request, backend):
    """
    Bridge app-initiated (e.g., SPA) GET redirects to the CSRF-protected `social:begin` POST flow.

    Provides a layered security approach for app-initiated requests:
    1. Origin validation: Accepts 'same-origin' or 'none' Sec-Fetch-Site headers; other values
       require a Referer from an origin in `SOCIAL_AUTH_APP_LAUNCH_ALLOWED_ORIGINS`.
    2. Referer validation: Verifies Referer header against the request host or allowed origins when present.
    3. Framing protection: Applies X-Frame-Options: DENY and CSP frame-ancestors 'none'.
    4. Open redirect prevention: Validates next parameter using `is_safe_url`; forwards only `iss`
       and parameters listed in `SOCIAL_AUTH_APP_LAUNCH_FORWARDED_PARAMS`.
    5. Fetch Metadata validation: Inspects `Sec-Fetch-*` headers to detect embedding or non-document requests.
    6. Manual confirmation fallback: Disables automatic JavaScript submission if Fetch Metadata indicates
       a framed or non-top-level navigation context.
    7. CSRF protection: Form POSTs to `social:begin` with a valid Django CSRF token.

    Authenticated users also launch through `social:begin`, as from a login form, so the
    flow can link accounts or reauthenticate. Applications that want to skip redundant
    launches must check before redirecting to this view.

    Args:
        request: The HttpRequest object.
        backend: The social backend to initiate authentication for.

    Returns:
        An HttpResponse rendering the launch form template with appropriate security headers.

    Raises:
        Http404: If the App launch bridge is not enabled.
        BadRequest: If origin or referer validation fails.
        BadRequest: If the backend's ID token issuer configuration or the requested issuer is invalid.
    """
    if not is_launch_bridge_enabled(LaunchBridge.APP):
        raise Http404

    # Layer 1 & 2: Origin and Referer validation — Verify trusted Sec-Fetch-Site and Referer
    backend_obj = request.backend
    is_valid_origin, origin_error = validate_app_launch_origin(request, backend=backend_obj)
    if not is_valid_origin:
        social_logger.error(origin_error)
        raise BadRequest(origin_error)

    # Backends without an ID token issuer launch without `iss`
    configured_issuers, issuer_error = get_backend_issuer(backend_obj, backend, required=False)
    if issuer_error or configured_issuers is None:
        message = f"app_launch: {issuer_error}"
        social_logger.error(message)
        raise BadRequest(message)

    # Layer 4: Open redirect prevention — Validate 'next' parameter against allowed hosts
    raw_next_url = request.GET.get(RedirectParamName.NEXT.value)
    safe_next_url = resolve_redirect_uri(
        request,
        raw_next_url,
        RedirectParamName.NEXT,
        "app_launch",
        backend=backend_obj,
    )

    # Layers 5 & 6: Fetch Metadata validation & Manual confirmation fallback — Inspect Sec-Fetch-* headers
    auto_submit, _ = check_fetch_metadata(request, "app_launch")

    # Whitelist parameters passed to social:begin
    params = get_app_launch_forwarded_params(request, backend=backend_obj)

    # Select issuer (defaults to primary configured issuer or validated optional query param)
    requested_iss = request.GET.get("iss")
    if configured_issuers:
        if requested_iss:
            _, iss_err = validate_idp_issuer(backend_obj, backend, requested_iss)
            if iss_err:
                social_logger.error("app_launch: %s", iss_err)
                raise BadRequest(iss_err)
        params["iss"] = requested_iss or configured_issuers[0]
    elif requested_iss:
        message = f"app_launch: Backend `{backend}` does not support ID token issuer validation"
        social_logger.error(message)
        raise BadRequest(message)

    if safe_next_url:
        params[REDIRECT_FIELD_NAME] = safe_next_url

    # Layer 7: CSRF protection — Render launch template targeting social:begin with CSRF token
    response = render(
        request,
        "social_django/launch.html",
        {
            "action_url": reverse(f"{NAMESPACE}:begin", args=[backend]),
            "params": params,
            # Pairs avoid template lookups such as `params.items` resolving forwarded fields
            "fields": list(params.items()),
            "auto_submit": auto_submit,
        },
    )

    # Layer 3: Framing protection — Enforce CSP frame-ancestors 'none' (X-Frame-Options: DENY applied via decorator)
    return apply_framing_protection(response)


def _leads_to_launch_bridge(request, backend, url):
    """Whether a post-login redirect reaches either launch bridge."""
    complete_url = request.build_absolute_uri(reverse(f"{NAMESPACE}:complete", args=[backend]))
    # Browsers resolve encoded dot segments before navigation. Avoid an
    # additional normpath pass: it would miss root-relative //%2e%2e paths.
    browser_url = re.sub(r"%2e", ".", url, flags=re.IGNORECASE)
    resolved_url = urlsplit(urljoin(complete_url, browser_url))
    local_url = urlsplit(complete_url)
    # Allowed redirect hosts can serve another application with the same path.
    if (resolved_url.scheme, resolved_url.netloc) != (local_url.scheme, local_url.netloc):
        return False
    path = unquote(resolved_url.path)
    script_prefix = get_script_prefix()
    if not path.startswith(script_prefix):
        return False
    path = "/" + path[len(script_prefix) :]
    for candidate in (path, f"{path}/"):
        try:
            match = resolve(candidate)
        except Resolver404:
            continue
        if match.func in (idp_launch, app_launch):
            return True
    return False


def _discard_session_partial_of_other_user(request):
    """
    Forget the session's halted pipeline unless it was saved for the signed-in user.

    ``login()`` keeps the data of an anonymous session, so the session may
    still hold a pipeline halted before the user signed in, including one
    planted there through an external resume link. Core resumes a pipeline
    selected from the session as the user it is given, without confirmation,
    which would bind that pipeline's identity to the signed-in user.
    """
    if not request.user.is_authenticated:
        return
    strategy = request.social_strategy
    token = strategy.session_get(PARTIAL_TOKEN_SESSION_NAME)
    partial = strategy.partial_load(token) if token else None
    if partial is None:
        return
    # Newer social-core partials save the initiating ID even when a custom
    # user's primary key cannot be serialized into partial.kwargs.
    partial_user_id = partial.data.get("initiating_user_id")
    if partial_user_id is None:
        partial_user = partial.kwargs.get("user")
        partial_user_id = None if partial_user is None else str(partial_user.pk)
    if partial_user_id != str(request.user.pk):
        strategy.clean_partial_pipeline(token)


def _submits_session_partial_input(request):
    """
    Tell whether the request hands its parameters to the session's halted pipeline.

    Core resumes a pipeline selected from the session without confirmation,
    with the request's parameters as the input of the halted step. Only the
    session cookie authorizes that, so the request is a local form submission.
    Provider responses are validated by the backend and external resumes by
    the confirmation page instead.
    """
    strategy = request.social_strategy
    backend = request.backend
    data = backend.data
    token = strategy.session_get(PARTIAL_TOKEN_SESSION_NAME)
    # A provider response starts its own pipeline.
    if not token or backend.answers_pending_request(data):
        return False
    token_name = backend.setting("PARTIAL_PIPELINE_TOKEN_NAME", "partial_token")
    # Another pipeline's token asks for an external resume, and the session's
    # own token alone gives the step no input.
    if (data.get(token_name) or token) != token or all(name == token_name for name in data):
        return False
    confirmation_parameter = backend.setting(
        "PARTIAL_PIPELINE_EXTERNAL_RESUME_CONFIRMATION_PARAMETER",
        "partial_pipeline_confirm",
    )
    # A confirmation answers the pending external resume, which core binds to
    # a session nonce.
    if (
        confirmation_parameter
        and confirmation_parameter in data
        and strategy.session_get(PARTIAL_TOKEN_PENDING_SESSION_NAME)
    ):
        return False
    partial = strategy.partial_load(token)
    if partial is None or partial.backend != backend.name or partial.pipeline_type != "authentication":
        return False
    # Core does not resume a pipeline with another identity's response.
    id_key = backend.id_key()
    if id_key and id_key in data and data.get(id_key) != partial.kwargs.get("uid"):
        return False
    # Pipelines that allow external resumes confirm request parameters first.
    return not partial.data.get(PARTIAL_PIPELINE_ALLOW_EXTERNAL_RESUME)


def _complete(request, backend, *args, **kwargs):
    _discard_session_partial_of_other_user(request)
    kwargs.update(
        user=request.user,
        redirect_name=REDIRECT_FIELD_NAME,
        request=request,
    )
    pending = request.social_strategy.session_get(ANONYMOUS_FLOW_SESSION_NAME) or {}
    adopted = request.user.is_authenticated and bool(pending.get(request.backend.name))
    token = REJECT_ADOPTED_ASSOCIATION.set(adopted)
    try:
        return do_complete(request.backend, _do_login, *args, **kwargs)
    finally:
        REJECT_ADOPTED_ASSOCIATION.reset(token)
        if adopted:
            _discard_session_flows_begun_anonymously(request)
        else:
            # GitHub App can start a new OAuth request from social:complete.
            _remember_session_flow_begun_anonymously(request)


# Legacy backends have no provider callback. A request carrying their identity
# field is a local form submission and needs the same protections as
# ``social:begin``. So does a request carrying input for a pipeline step
# halted in the session; GET input is stripped before redisplaying the step.
_complete_local_form = require_POST(csrf_protect(_complete))


@never_cache
@login_not_required
@csrf_exempt
@psa(f"{NAMESPACE}:complete")
def complete(request, backend, *args, **kwargs):
    """Authentication complete view"""
    if isinstance(request.backend, LegacyAuth) and request.backend.id_key() in request.backend.data:
        return _complete_local_form(request, backend, *args, **kwargs)
    if _submits_session_partial_input(request):
        if request.method == "GET":
            # Drop request parameters and redisplay the paused step. A stale
            # callback or bookmarked step URL should not strand the user on
            # a method error, and its parameters must not reach the pipeline.
            return HttpResponseRedirect(reverse(f"{NAMESPACE}:complete", args=[backend]))
        return _complete_local_form(request, backend, *args, **kwargs)
    return _complete(request, backend, *args, **kwargs)


@never_cache
@login_required
@psa()
@require_POST
@csrf_protect
def disconnect(request, backend, association_id=None):
    """Disconnects given backend from current logged in user."""
    return do_disconnect(request.backend, request.user, association_id, redirect_name=REDIRECT_FIELD_NAME)


def get_session_timeout(
    social_user: UserMixin,
    *,
    enable_session_expiration: bool = False,
    max_session_length: int | None = None,
) -> float | None:
    session_expiry: float | None
    if enable_session_expiration:
        # Retrieve an expiration date from the social user who just finished
        # logging in; this value was set by the social auth backend, and was
        # typically received from the server.
        expiration = social_user.expiration_datetime()

        # We've enabled session expiration. Check to see if we got
        # a specific expiration time from the provider for this user;
        # if not, use the platform default expiration.
        received_expiration_time: float | None = expiration.total_seconds() if expiration else DEFAULT_SESSION_TIMEOUT

        # Check to see if the backend set a value as a maximum length
        # that a session may be; if they did, then we should use the minimum
        # of that and the received session expiration time, if any, to
        # set the session length.
        if received_expiration_time is None:
            # Use the maximum session length, or the platform default if unset.
            session_expiry = max_session_length
        elif max_session_length is None:
            # We only have an expiration time received by the backend
            # from the provider, with no set maximum. Use that.
            session_expiry = received_expiration_time
        else:
            # We received an expiration time from the backend, and we also
            # have a set maximum session length. Use the smaller of the two.
            session_expiry = min(received_expiration_time, max_session_length)
    # If there's an explicitly-set maximum session length, use that
    # even if we don't want to retrieve session expiry times from
    # the backend. If there isn't, then use the platform default.
    elif max_session_length is None:
        session_expiry = DEFAULT_SESSION_TIMEOUT
    else:
        session_expiry = max_session_length

    return session_expiry


def _do_login(backend, user, social_user):
    user.backend = f"{backend.__module__}.{backend.__class__.__name__}"
    # Get these details early to avoid any issues involved in the
    # session switch that happens when we call login().
    enable_session_expiration = backend.setting("SESSION_EXPIRATION", False)
    max_session_length_setting = backend.setting("MAX_SESSION_LENGTH", None)

    # Make sure that the max_session_length value is either an integer or
    # None. Because we get this as a setting from the backend, it can be set
    # to whatever the backend creator wants; we want to be resilient against
    # unexpected types being presented to us.
    try:
        max_session_length = int(max_session_length_setting)
    except (TypeError, ValueError):
        # We got a response that doesn't look like a number; use the default.
        max_session_length = None

    # Get the session expiration length based on the maximum session length
    # setting, combined with any session length received from the backend.
    # Resolve invalid expiry errors before authenticating the session.
    session_expiry = get_session_timeout(
        social_user,
        enable_session_expiration=enable_session_expiration,
        max_session_length=max_session_length,
    )

    # Log the user in, creating a new session.
    login(backend.strategy.request, user)

    try:
        # Set the session length to our previously determined expiry length.
        # Django treats a number of seconds as an inactivity timeout that is
        # renewed on every session save, which would let the session outlive
        # the configured maximum; a timedelta instead fixes the end time.
        # None (platform default) and 0 (expire on browser close) keep their
        # Django meaning.
        backend.strategy.request.session.set_expiry(
            timedelta(seconds=session_expiry) if session_expiry else session_expiry
        )
    except OverflowError:
        if session_expiry is not None and session_expiry < 0:
            # An unrepresentable past date is still expired. The platform
            # default would give this session a fresh lifetime instead.
            backend.strategy.request.session.set_expiry(timedelta(seconds=-1))
        else:
            # Django cannot represent a future expiry this large.
            backend.strategy.request.session.set_expiry(DEFAULT_SESSION_TIMEOUT)
