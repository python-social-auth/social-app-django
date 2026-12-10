# Change Log

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](http://keepachangelog.com/)
and this project adheres to [Semantic Versioning](http://semver.org/).

## [8.3.0](https://github.com/python-social-auth/social-app-django/releases/tag/8.3.0) - 2026-12-10

### Security

- Preserve concurrent account changes when provider profile data updates a
  property-backed user field. Plain attributes, including removed inherited
  name fields, no longer trigger a full-row save. A write-only mapped property
  now fails with a configuration error because its value cannot be transferred
  safely to a fresh user row. Mapped properties through the Django user-details
  pipeline apply their setter once and copy its changed model fields to the
  current row. Direct calls that bypass that pipeline cannot safely identify
  those changes and raise a configuration error. A custom field value that
  cannot be copied likewise prevents safe property transfer, while binary
  field values remain supported. Routine profile updates do not load or copy
  unrelated deferred user fields. Property transfer rejects custom field
  values without stable equality instead of treating them as changed and
  overwriting a concurrent update. Immutable NaN values, Django scalar
  choices, and built-in containers of safely copied values remain supported;
  cyclic or excessively nested containers and custom values that return
  themselves when copied or raise during comparison fail closed.
- Recheck authentication when the marked IdP launch form reaches `social:begin`.
  Under `SameSite=Strict`, this POST can carry a session cookie absent from the
  cross-site GET. Custom launch templates must render every `fields` entry.
  Redirects for signed-in users cannot lead to another launch bridge.
  The `idp_launch` marker is reserved and cannot be forwarded from an app launch
  query string even if named in `SOCIAL_AUTH_APP_LAUNCH_FORWARDED_PARAMS`.
- Reject user creation when saving the new user would overwrite an existing
  user that has the same primary key, such as a username or email address.
- Prevent a provider request begun before local sign-in from creating a new
  association for the subsequently signed-in user. An already-linked identity
  can still complete; new links must be started again after sign-in.
- Refuse to update a primary key of the user model from provider data. With a
  natural primary key, such as `username`, that is not listed in
  `SOCIAL_AUTH_PROTECTED_USER_FIELDS`, a provider account whose profile name
  matched another user's key was saved over that user and logged in as them;
  an unused key created a copy. This could happen on first sign-up when the
  local name was suffixed. Such logins now fail with
  `AuthConfigurationError` until the field is protected. The Django pipeline
  also rejects mapped properties whose setters change the user's primary key.
- Discard IdP launch targets that lead to either launch bridge before saving a
  post-login redirect. This prevents a cross-site IdP launch from acquiring a
  same-origin app launch after an intervening form sign-in.
- Compare provider names exactly in the identifier-key migrations 0020 and 0021.
  On databases with case-insensitive comparisons, such as the MySQL and MariaDB
  defaults, a custom provider whose name differs from a built-in one only in
  letter case received the built-in key instead of its `SOCIAL_AUTH_OLD_ID_KEYS`
  entry. Case-variant custom providers without an override now remain unlabelled
  and need saved identifier evidence or an explicit historical-key override to
  log in. Databases that already applied migration 0020 are not relabelled;
  review `id_key` on the associations of such providers.

### Breaking

- Require social-auth-core 7.4.0 or later within the 7.x series.
- Require CSRF-protected POST requests for parameters submitted to
  `social:complete` for a pipeline step halted in the session, preventing
  cross-site requests from answering the step for the user. Forms of custom
  `@partial` steps must POST with a CSRF token; redirects that resume without
  parameters are unaffected. GET requests carrying step input return to the
  paused step without submitting that input.

### Fixed

- Keep sessions expired when a provider expiry is too far in the past for
  Django to represent, instead of giving them the default session lifetime.

## [8.2.0](https://github.com/python-social-auth/social-app-django/releases/tag/8.2.0) - 2026-11-27

### Added

- Allow `app_launch` to forward query parameters named in the new
  `SOCIAL_AUTH_APP_LAUNCH_FORWARDED_PARAMS` setting to `social:begin`, such as
  SAML `idp` or fields listed in `SOCIAL_AUTH_FIELDS_STORED_IN_SESSION`. The
  `iss`, `next`, and CSRF token fields cannot be overridden.
- Accept `app_launch` navigations from other subdomains or sites when their
  `Referer` matches the new `SOCIAL_AUTH_APP_LAUNCH_ALLOWED_ORIGINS` setting.
- Both launch bridges provide a `fields` list of name-value pairs for custom
  `social_django/launch.html` templates. Use it to render hidden fields so
  a forwarded parameter named `items` cannot shadow `params.items`. For automatic
  submission, call `HTMLFormElement.prototype.submit.call(form)` to handle
  forwarded fields named `submit`.

### Changed

- Support `app_launch` with backends that have no ID token issuer, such as
  OAuth2 and SAML backends. These launches omit `iss` and reject a requested
  `iss`; invalid issuer configuration is still rejected.
- Accept `app_launch` navigations with `Sec-Fetch-Site: none`, which browsers
  send for user-initiated navigations such as links opened from native apps.
  Missing Fetch Metadata still requires a trusted `Referer`.
- Partial pipelines now default to seven days independently of the email
  verification lifetime. Set `SOCIAL_AUTH_PARTIAL_PIPELINE_EXPIRED_THRESHOLD`
  to override the lifetime globally or for a specific backend.

### Breaking

- Require social-auth-core 7.3.0 for partial-pipeline expiry and initiator binding.
- `clearsocial --age` applies only to verification codes and nonces. Partial
  cleanup follows the same expiry policy as resuming a partial, including
  per-backend overrides and disabled expiry.

### Security

- Preserve the original expiry time when a legacy Django partial resumes and
  halts again.

### Fixed

- Launch authentication for signed-in users in `app_launch` so the bridge can
  link accounts and reauthenticate like a login form. Applications that relied
  on the redirect to `next` or `LOGIN_REDIRECT_URL` should check authentication
  before sending users to the bridge. `idp_launch` still redirects signed-in users.

## [8.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/8.1.0) - 2026-11-12

### Security

- Restrict default user-details pipeline saves and association data saves to
  changed fields so concurrent account changes are preserved.
- Discard session-held partial flows whose saved user differs from the signed-in user.
- Persist consumed callback state when the exception middleware renders a 5xx page.
- Expire suspended partial pipelines when resumed; by default they follow the email verification lifetime.
- Recheck email matches in Python before associating accounts under database collations.
- Compare OpenID association server URLs and handles exactly before using
  stored secrets, and reject new associations that collide under database collation.

### Breaking

- Require social-auth-core 7.2.0 for partial-pipeline ownership binding with UUID
  user IDs and shared partial-pipeline expiry policy.

### Fixed

- Keep migration 0013 forward and reverse writes on the database alias being migrated.
- Treat configured social login session limits as fixed end times rather than sliding inactivity timeouts.
- Claim email verification codes atomically so simultaneous uses cannot both succeed.

## [8.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/8.0.0) - 2026-11-09

### Security

- Support social-auth-core's SAML browser return page and its security headers,
  allowing callbacks to use the initiating browser's SameSite=Lax session for
  AuthnRequest correlation in service-provider-initiated flows.

### Breaking

- Drop Python 3.10 support; Python 3.11 or later is required.
- Require social-auth-core 7.x.
- Remove `DjangoStrategy.get_session_id()` and `DjangoStrategy.restore_session()`.
  Custom strategies and backends using these methods must migrate to
  browser-bound callback correlation.
- Make `get_session_timeout()` options keyword-only. Pass
  `enable_session_expiration` and `max_session_length` by name in custom callers.

### Fixed

- Preserve Django response types through strategies, backends, authentication
  actions, and decorated partial pipeline steps.
- Improve type annotations for social authentication managers, lazy dictionaries,
  template rendering, session timeouts, and bundled icon storage.

## [7.2.0](https://github.com/python-social-auth/social-app-django/releases/tag/7.2.0) - 2026-10-20

### Added

- Support Python 3.15 and Django 6.1.

### Changed

- Consolidate the Django threat model around integration security boundaries,
  linking deployment and configuration guidance to the
  [project documentation](https://python-social-auth.readthedocs.io/en/latest/security.html).
- Resolve sign-in labels through the strategy-aware backend `get_title()`
  method when available, including Hosted Weblate and custom Weblate issuers.

### Fixed

- Require launch bridge redirect targets and application launch `Referer` headers to
  match allowed hosts exactly, including explicit ports.
- Preserve request and provider dictionaries resembling model references when
  resuming partial pipelines. New saved values distinguish model references
  from ordinary data while retaining support for existing partials. Deploy
  all workers together; older versions cannot read the new encoded values.
- Treat authenticated launch-bridge redirect targets as literal URLs, fixing
  errors for relative targets and unintended resolution as URL pattern names.
- Validate provider session expiry before logging in so invalid expiry data
  cannot leave an authenticated session after an error redirect or bypass
  `SOCIAL_AUTH_MAX_SESSION_LENGTH`.
- Do not count associations for association-only backends, which cannot log a
  user in, as a remaining login method when disconnecting.
- Repair historical Twitch OpenID Connect identifier labels in a new migration,
  restoring login for accounts affected by the 7.1.0 backfill. Historical
  `SOCIAL_AUTH_OLD_ID_KEYS` overrides take precedence over backend detection;
  review any user accounts orphaned by earlier failed logins separately.
- Treat association ID `0` as a specific ID when disconnecting, preventing
  accidental removal of all associations for the backend.
- Handle reused Discourse callbacks and missing nonces through the configured
  authentication error page or redirect instead of returning HTTP 500.

### Security

- Atomically claim OAuth2 transaction state through the existing Nonce model,
  preventing simultaneous callbacks from consuming the same state. Expired
  claims are removed by `clearsocial`, which now applies its `--age` retention
  limit to all stored nonces using an indexed timestamp.
- Retain original exception tracebacks in server logs when authentication 5xx
  failures are handled through an error redirect.
- Prevent passwordless users from disconnecting their last association backed
  by a configured authentication backend when only stale provider rows remain.
- Reject authentication callbacks when their authenticated cookie session
  belongs to a different user than the restored flow session, preventing a
  provider identity from being associated with the wrong local account.
- Require CSRF-protected POST requests for e-mail and username login forms
  submitted to `social:complete`, preventing cross-site requests from starting
  an association flow for the signed-in user.
- Document the integration's security boundaries, assumptions, downstream
  responsibilities, and triage dispositions in the
  [threat model](https://github.com/python-social-auth/social-app-django/blob/master/THREAT_MODEL.md).

## [7.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/7.1.0) - 2026-10-08

### Changed

- Require social-auth-core 6.1 for indexed identifier migration without
  authentication-time JSON searches.
- Add readable string representations for nonce, association, code, and partial
  pipeline models.

### Deprecated

- Importing `social_django.config` now emits a deprecation warning. Use
  `social_django.apps` instead.

### Fixed

- Backfill historical association identifier keys using set-based database
  updates, with `SOCIAL_AUTH_OLD_ID_KEYS` overrides for previous custom setups.
  Revalidate identifier evidence under the
  association lock, including historical aliases and concurrent changes.
- Enforce exact provider matching when looking up social associations on
  databases with case-insensitive comparisons.

## [7.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/7.0.0) - 2026-10-06

### Added

- `Association.cleanup_expired()` removes expired OpenID associations and OIDC
  nonces. The `clearsocial` command now includes this cleanup independently of
  its `--age` option. Existing undated OIDC nonces receive a 30-minute grace
  period during migration.

- Strategy-based, opt-in synchronization of external memberships to existing
  Django groups using backend-scoped `GROUPS_MAP` configuration.

- Render an overridable authentication error page with an appropriate HTTP status
  when exception middleware is installed without `SOCIAL_AUTH_LOGIN_ERROR_URL`.

- Opt-in `SOCIAL_AUTH_ERROR_INCLUDE_METADATA` for safe code/source/stage/recovery
  fields in error redirects, including message-storage fallback.

- Backend display metadata in the `backends.metadata` template context and
  `social_django.finders.SocialAuthIconFinder` for social-core's bundled SVGs.
  Register the finder after Django's standard finders to collect the icons.

### Breaking

- Use the structured exception contract from social-auth-core 6. Removed
  specialized exception classes must be migrated. Only recognized identifier
  uniqueness failures become account conflicts; other integrity failures propagate.
  Detection uses cheap driver diagnostics and model metadata without database
  introspection.
- Require social-auth-core 6.x and migrate custom strategy overrides from
  `request_data()` to `get_request_data()`.
- Pipeline steps no longer receive a Django request argument. Use
  `strategy.request` for the HTTP request and `strategy.request_data()` for
  effective pipeline parameters, including replayed external-link data.
- Custom exception middleware overrides of `dispatch_error()` and
  `append_query_params()` must accept the keyword-only `metadata` argument.

### Security

- Support upstream email-validation code expiry using the existing creation
  timestamp, including deployments with `USE_TZ=False`. No migration is needed.
- Added identifier-key metadata and atomic identifier migration for social
  associations, supporting migration away from mutable provider identifiers.

### Fixed

- Explicitly package runtime modules, templates, and typing metadata in wheels;
  retain tests only in source distributions for downstream testing.
- Preserve email verification data when resuming a confirmed partial pipeline
  while keeping the native HTTP request available to Django authentication.
- Preserve concrete social-auth model types in inherited manager operations.
- Preserve hyphenated UUID usernames for user models with a `UUIDField` username,
  including Cognito users.
- Preserve tracebacks in logs for server errors rendered by the exception
  middleware.

## [6.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/6.1.0) - 2026-09-30

### Added

- Pass the current Django user to the social-core authentication initiation hook.
- Added configurable error transport (`ErrorTransport.MESSAGES`, `ErrorTransport.QUERY`) via `SOCIAL_AUTH_ERROR_TRANSPORT` to `SocialAuthExceptionMiddleware`.
- Add secure GET-to-POST bridge endpoints (`idp-launch/` and `app-launch/`) to re-enable GET initiation flows into CSRF-protected `social:begin`.

### Fixed

- Preserve the Django request during authentication when partial pipeline data contains a request argument.
- Use an explicit related field in the social authentication admin to avoid a Django 6.0 deprecation warning.

## [6.0.1](https://github.com/python-social-auth/social-app-django/releases/tag/6.0.1) - 2026-07-24

### Fixed

- Created sessions before authentication so cross-site SAML POST callbacks can restore authentication request IDs.

## [6.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/6.0.0) - 2026-06-23

### Security

- Added the default Django confirmation page for externally resumed partial pipelines.

### Breaking

- Login views now always require POST requests, and the `SOCIAL_AUTH_REQUIRE_POST` setting was removed.

### Changed

- Raised the `social-auth-core` dependency to the next major release with the required `Strategy` hooks.

## [5.9.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.9.0) - 2026-04-29

### Changed

- Added async support to `SocialAuthExceptionMiddleware`
- Dropped support for Django 5.1, Django 5.2 is now the minimum supported version
- Loosened the `social-auth-core` dependency to allow compatible 4.x releases
- Improved release automation and GitHub release asset publishing

## [5.8.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.8.0) - 2026-04-20

### Changed

- Added explicit Django 5.1, 5.2, and 6.0 package classifiers
- `DjangoStrategy` now lazily creates a session when initialized without a request
- Removed legacy `replaces` metadata from historical squashed migrations
- Updated historical `unique_together` migration declarations for newer Django compatibility

## [5.7.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.7.0) - 2025-12-18

### Changed

- Integrated with `social_core` using registry instead of monkey patching it

## [5.6.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.6.0) - 2025-10-09

### Changed

- Fixed possibly unsafe account association ([CVE-2025-61783](https://github.com/python-social-auth/social-app-django/security/advisories/GHSA-wv4w-6qv2-qqfg))
- Storage now filters for active users, you might need to customize `SOCIAL_AUTH_ACTIVE_USERS_FILTER` if your custom model does not have the `is_active` field

### Added

- Django 6.0 and Python 3.14 compatibility
- Type annotations
- LoginRequiredMiddleware compatibility
- `RAISE_EXCEPTIONS` and `LOGIN_ERROR_URL` can be configured per backend

## [5.5.1](https://github.com/python-social-auth/social-app-django/releases/tag/5.5.1) - 2025-06-27

### Changed

- Fixed authentication with OpenID based services

## [5.5.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.5.0) - 2025-06-27

### Changed

- Dropped support for older Django versions.
- Added non-empty constraint on `uid`.
- Added support for session restore with stricter SameSite cookie policy.

## [5.4.3](https://github.com/python-social-auth/social-app-django/releases/tag/5.4.3) - 2025-02-13

### Changed

- Tested with recent Django and Python
- Modernized build system
- Fixed rollback of migrations

## [5.4.2](https://github.com/python-social-auth/social-app-django/releases/tag/5.4.2) - 2024-07-12

### Changed

- Fixed `UserSocialAuth` creation by allowing `JSONField` to be blank
- Fixed the assumption that UID can only be an integer (#571)
- Fixed revert of migration `0013_migrate_extra_data.py`

## [5.4.1](https://github.com/python-social-auth/social-app-django/releases/tag/5.4.1) - 2024-04-24

### Changed

- Added reverse migration for JSON field
- Fixed improper handling of case sensitivity with MySQL/MariaDB (CVE-2024-32879)

## [5.4.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.4.0) - 2023-10-17

### Changed

- Improved JSON field migration performance
- Introduce configuration to request POST only requests for social authentication
- Updated list of supported Django and Python versions

## [5.3.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.3.0) - 2023-09-01

### Changed

- Uses Django native JSON field

## [5.2.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.2.0) - 2023-03-31

### Changed

- Removed support for Django\<3.2
- Fixed missing migration issue

## [5.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.1.0) - 2023-03-15

### Changed

- Compatibility with recent Django and Python versions
- Coding style improvements
- Improved error handling in SocialAuthExceptionMiddleware

## [5.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/5.0.0) - 2021-08-05

### Changed

- Removed compat shims for obsolete Django versions
- Switch from deprecated `django.conf.urls.url` to `django.urls.path`
- Use query `.exists()` instead of `.count() > 0`
- Added testing for Django 3.0
- Drop support for Python 2
- Django generic `JSONField` support, see [documentation](https://python-social-auth.readthedocs.io/en/latest/configuration/django.html#json-field-support)
- Django 3.2+ compatibility
- Use `_default_manager` instead of `objects`

## [4.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/4.0.0) - 2020-06-20

### Changed

- Dropped support for older Django versions (1.8, 1.9, 1.10, 2.0)
- Fix `TypeError` when continuing a pipeline in Django 2.1

## [3.4.0](https://github.com/python-social-auth/social-app-django/releases/tag/3.4.0) - 2020-05-30

### Changed

- Correct release mechanism

## [3.3.0](https://github.com/python-social-auth/social-app-django/releases/tag/3.3.0) - 2020-05-30

### Changed

- Updated release and tests mechanism

## [3.2.0](https://github.com/python-social-auth/social-app-django/releases/tag/3.2.0) - 2020-05-30

### Changed

- Increase social-core dependency version

### Added

- Implement `get` and `delete` class methods for `DjangoNonceMixin`
- Added `created` and `modified` fields to `UserSocialAuth` model

## [3.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/3.1.0) - 2018-10-31

### Changed

- Updated `JSONField.from_db_value` signature to support multiple Django
  versions by accepting just the needed parameters.

## [3.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/3.0.0) - 2018-10-28

### Changed

- Reduce log level of exceptions to `INFO` if messages app is installed
- Encode association secret with `encodebytes` if available
- Decode association secret for proper storage
- Remove obsolete code from JSONField
- Pass `user` as keyword argument to `do_complete`
- Cleanup `username` when using email as username
- Drop Python 3.3 support
- Correct spelling errors
- Correct version that renamed `field.rel`
- Reduce error logs in `SocialAuthExceptionMiddleware`

## [2.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/2.1.0) - 2017-12-22

### Changed

- Use Django `urlquote` since it handles unicode
- Remove version check in favor of import error catch
- Remove call to deprecated method `_get_val_from_obj()`
- Drop Python 3.3 support

## [2.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/2.0.0) - 2017-10-28

### Changed

- Better default when checking if the middleware should raise the exception
- Update `JSONField` default value to `dict` callable
- Updated `authenticate()` parameters cleanup to avoid double arguments errors
- Fix imports to bring Django 2.0 support
- Admin friendly label
- Old Django versions (1.8 and below) compatibility dropped
- Python 3.6 and Django 2.0 tests
- Management command to clean stale data (partial sessions and codes)

### Added

- Added `JSONField` support PostgreSQL builtin option if configured
- Added strategy / models / views tests
- Added timestamps to Partial and Code models

## [1.2.0](https://github.com/python-social-auth/social-app-django/releases/tag/1.2.0) - 2017-05-06

### Added

- Check for a `MAX_SESSION_LENGTH` setting when logging in and setting session expiry.

### Changed

- Added `on_cascade` clauses to migrations.
- Restrict association URL to just integer ids

## [1.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/1.1.0) - 2017-02-10

### Added

- Authenticate cleanup method override to discard request parameter
  getting passed starting from Django 1.11

## [1.0.1](https://github.com/python-social-auth/social-app-django/releases/tag/1.0.1) - 2017-01-29

### Changed

- Remove migration replacement to nonexistent reference
- Ensure atomic transaction if active

## [1.0.0](https://github.com/python-social-auth/social-app-django/releases/tag/1.0.0) - 2017-01-22

### Added

- Partial pipeline DB storage implementation
- Explicit app_label definition in model classes

### Changed

- Monkey patch BaseAuth to load the current strategy to workaround django load_backend() call
- Remove usage of set/get current strategy methods
- Remove usage of `social_auth` related name since it should be consider a simple helper.

## [0.1.0](https://github.com/python-social-auth/social-app-django/releases/tag/0.1.0) - 2016-12-28

### Added

- Let Django resolve URL when getting from settings (port of [#905](https://github.com/omab/python-social-auth/pull/905)
  by webjunkie)
- Add setting to fine-tune admin search fields (port of [#1035](https://github.com/omab/python-social-auth/pull/1035)
  by atugushev)

### Changed

- Fixed `REDIRECT_URL_VALUE` value to be quoted by default.
  Refs [#875](https://github.com/omab/python-social-auth/issues/875)
- Django strategy should respect X-Forwarded-Port (port of [#841](https://github.com/omab/python-social-auth/pull/841)
  by omarkhan)
- Fixed use of old private API (port of [#822](https://github.com/omab/python-social-auth/pull/822)
  by eranmarom)
- Add ON DELETE CASCADE for user fk (port of [#1015](https://github.com/omab/python-social-auth/pull/1015)
  by artofhuman)
- Avoid usage of SubfieldBase on 1.8 and 1.9 versions (port of [#1008](https://github.com/omab/python-social-auth/pull/1008)
  by tom-dalton-fanduel)

## [0.0.1](https://github.com/python-social-auth/social-app-django/releases/tag/0.0.1) - 2016-11-27

### Changed

- Split from the monolitic [python-social-auth](https://github.com/omab/python-social-auth)
  codebase
