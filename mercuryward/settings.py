import os
import sys
from pathlib import Path

import dj_database_url
from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get('SECRET_KEY', '').strip()
DEBUG = os.environ.get('DEBUG', 'False').lower() in ('true', '1', 'yes', 'on')

# Placeholder and development keys that appear in this repository. The app
# refuses to start with one of them when DEBUG is False.
_KNOWN_DEV_SECRET_KEYS = frozenset({
    'insecure-dev-key-do-not-use-in-production',
    'dev-secret-key-change-me-in-production',
    'change-me-to-a-long-random-string',
    'change-me',
})


def _production_secret_key_problem(key: str):
    """Why ``key`` must not be used with DEBUG False, or None if it is fine.

    Same rules as Django's deploy check (security.W009): at least 50
    characters, at least 5 different ones, no ``django-insecure-`` prefix;
    plus none of the placeholder keys in this repository.
    """
    if not key:
        return 'SECRET_KEY must be set when DEBUG is False'
    if key in _KNOWN_DEV_SECRET_KEYS:
        return 'SECRET_KEY is a development placeholder; set a random production key'
    if len(key) < 50 or len(set(key)) < 5 or key.startswith('django-insecure-'):
        return ('SECRET_KEY is too weak for production: use at least 50 random '
                'characters (python -c "import secrets; print(secrets.token_urlsafe(64))")')
    return None


def _csv_env(name: str, default: str = '') -> list:
    """Comma-separated list from the environment; unset or blank means ``default``."""
    raw = os.environ.get(name, '').strip() or default
    return [item.strip() for item in raw.split(',') if item.strip()]


if DEBUG:
    if not SECRET_KEY:
        SECRET_KEY = 'insecure-dev-key-do-not-use-in-production'
else:
    _problem = _production_secret_key_problem(SECRET_KEY)
    if _problem:
        raise ImproperlyConfigured(_problem)

if DEBUG:
    ALLOWED_HOSTS = _csv_env('ALLOWED_HOSTS', 'localhost,127.0.0.1')
    if '*' in ALLOWED_HOSTS:
        ALLOWED_HOSTS = ['*']
else:
    # Production: the host names must be given explicitly; nothing is assumed.
    ALLOWED_HOSTS = _csv_env('ALLOWED_HOSTS')
    if not ALLOWED_HOSTS:
        raise ImproperlyConfigured(
            'ALLOWED_HOSTS must be set when DEBUG is False (comma-separated host '
            'names, e.g. "app.example.com")')
    if any('*' in host for host in ALLOWED_HOSTS):
        raise ImproperlyConfigured(
            'ALLOWED_HOSTS must not contain "*" when DEBUG is False; list the host names')

DATABASES = {
    'default': dj_database_url.config(
        default=os.environ.get(
            'DATABASE_URL',
            'postgres://mercuryward:mercuryward@localhost:5432/mercuryward',
        ),
        conn_max_age=600,
    )
}

CELERY_BROKER_URL = os.environ.get('REDIS_URL', 'redis://localhost:6379/0')


def _cache_url(broker_url: str) -> str:
    """Redis URL for the cache: WEB_CACHE_URL, else the broker's server, database 1.

    The cache gets its own Redis database so that clearing it (``cache.clear()``
    is FLUSHDB) can never drop queued Celery tasks in database 0.
    """
    explicit = os.environ.get('WEB_CACHE_URL', '').strip()
    if explicit:
        return explicit
    from urllib.parse import urlsplit, urlunsplit
    parts = urlsplit(broker_url)
    return urlunsplit((parts.scheme, parts.netloc, '/1', parts.query, ''))


# Rate-limit and login-failure counters (W-05) are shared by every web and
# worker process through Redis. The test runner uses a local-memory cache, so
# tests never need Redis and never clear a real one.
TESTING = len(sys.argv) > 1 and sys.argv[1] == 'test'
if TESTING:
    CACHES = {'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
                          'LOCATION': 'mercuryward-tests'}}
else:
    CACHES = {
        'default': {
            'BACKEND': 'django.core.cache.backends.redis.RedisCache',
            'LOCATION': _cache_url(CELERY_BROKER_URL),
            'KEY_PREFIX': 'mw',
            'TIMEOUT': 300,
            'OPTIONS': {'socket_connect_timeout': 2, 'socket_timeout': 2},
        }
    }
CELERY_RESULT_BACKEND = CELERY_BROKER_URL
CELERY_ACCEPT_CONTENT = ['json']
CELERY_TASK_SERIALIZER = 'json'
CELERY_RESULT_SERIALIZER = 'json'
CELERY_TIMEZONE = 'UTC'
# A scan may never hold a worker forever: soft limit -> the task records a
# failure; hard limit -> the worker process is killed and replaced.
CELERY_TASK_SOFT_TIME_LIMIT = int(os.environ.get('SCAN_SOFT_TIME_LIMIT', '300'))
CELERY_TASK_TIME_LIMIT = int(os.environ.get('SCAN_HARD_TIME_LIMIT', '360'))

# Housekeeping (W-05, apps/scans/maintenance.py): run by `celery beat` (the
# "beat" service in docker-compose.yml) and by `manage.py cleanup`.
CELERY_BEAT_SCHEDULE = {
    'maintenance': {
        'task': 'apps.scans.tasks.run_maintenance',
        'schedule': 15 * 60,
    },
    # W-06: start due weekly/monthly passive checks, e-mail finished summaries.
    'monitoring': {
        'task': 'apps.web.tasks.run_monitoring',
        'schedule': 15 * 60,
    },
    # W-07: look for pending verification records (back-off in apps/web/autoverify.py).
    'auto-verify': {
        'task': 'apps.web.tasks.run_auto_verify',
        'schedule': 5 * 60,
    },
}
# Scans, findings, discovered assets and PDF reports are deleted after this
# many days; the audit log keeps its own (longer) period.
SCAN_RETENTION_DAYS = int(os.environ.get('SCAN_RETENTION_DAYS', '90'))
# A scan still queued / running after this long is marked failed.
SCAN_STUCK_QUEUED_MINUTES = int(os.environ.get('SCAN_STUCK_QUEUED_MINUTES', '60'))
SCAN_STUCK_RUNNING_MINUTES = int(os.environ.get('SCAN_STUCK_RUNNING_MINUTES', '30'))
# A PDF report still being prepared after this long is marked failed.
REPORT_STUCK_MINUTES = int(os.environ.get('REPORT_STUCK_MINUTES', '30'))
if SCAN_STUCK_RUNNING_MINUTES * 60 <= CELERY_TASK_TIME_LIMIT:
    raise ImproperlyConfigured(
        'SCAN_STUCK_RUNNING_MINUTES must be longer than the Celery hard time limit')

INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',
    'apps.core',
    'apps.scans',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

ROOT_URLCONF = 'mercuryward.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]

WSGI_APPLICATION = 'mercuryward.wsgi.application'

AUTH_PASSWORD_VALIDATORS = [
    {'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'},
    {'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'},
    {'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'},
    {'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'},
]

LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'UTC'
USE_I18N = True
USE_TZ = True

STATIC_URL = 'static/'
# collectstatic writes here (the Docker image runs it at build time).
STATIC_ROOT = BASE_DIR / 'staticfiles'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

# Production (DEBUG False): gunicorn serves no files, so WhiteNoise serves
# STATIC_ROOT from the app, with hashed file names (cached for a year) and
# compressed copies. Development and the test runner keep Django's default
# storage and runserver's static view, so nothing changes there.
if not DEBUG and not TESTING:
    MIDDLEWARE.insert(MIDDLEWARE.index('django.middleware.security.SecurityMiddleware') + 1,
                      'whitenoise.middleware.WhiteNoiseMiddleware')
    STORAGES = {
        'default': {'BACKEND': 'django.core.files.storage.FileSystemStorage'},
        'staticfiles': {'BACKEND': 'whitenoise.storage.CompressedManifestStaticFilesStorage'},
    }

# /healthz answers before any other middleware: Railway's health check
# comes from its own host name (healthcheck.railway.app), which is not in
# ALLOWED_HOSTS, over plain HTTP (no SSL redirect). See apps/core/middleware.py.
MIDDLEWARE.insert(0, 'apps.core.middleware.HealthzMiddleware')

# Our other public names (www., the bare domain) get a 301 to PUBLIC_SITE_URL
# before anything else, so they need no ALLOWED_HOSTS entry: SecurityMiddleware's
# SSL redirect would call get_host() and answer 400 for them. Comma-separated
# exact host names; empty means the root domain of PUBLIC_SITE_URL and its
# www. name. Off without a usable PUBLIC_SITE_URL. See apps/core/middleware.py.
WEB_REDIRECT_HOSTS = _csv_env('WEB_REDIRECT_HOSTS')
MIDDLEWARE.insert(0, 'apps.core.middleware.CanonicalHostRedirectMiddleware')

# Logs go to the console (Docker / Railway collect stdout). Secrets and
# personal data are redacted in every record (S2-04): ``apps.scans`` installs
# ``scanners.redact.install_log_redaction()`` in ``ready()``, which redacts
# each record when it is created (so handlers added later by Celery or tests
# are covered too) and adds ``RedactingFilter`` to the handlers configured
# here. The filter cannot be named in this dict: importing ``scanners`` needs
# the app registry, which is not ready while logging is configured.
LOG_LEVEL = os.environ.get('LOG_LEVEL', 'INFO').upper()
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'plain': {'format': '%(asctime)s %(levelname)s %(name)s: %(message)s'},
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'plain',
        },
    },
    'root': {'handlers': ['console'], 'level': LOG_LEVEL},
    'loggers': {
        'django': {'handlers': ['console'], 'level': LOG_LEVEL, 'propagate': False},
    },
}


def _env_bool(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    # Unset or blank (a variable created empty in a hosting panel) means the
    # default, so an empty WEB_SECURE_COOKIES cannot turn secure cookies off.
    if value is None or not value.strip():
        return default
    return value.strip().lower() in ('true', '1', 'yes', 'on')


# --- Mercuryward safety settings -------------------------------------------
# Active (intrusive) scanners only run when this is True AND the target's
# ownership is verified. Keep False on Railway until the hosting provider has
# approved active scanning.
ACTIVE_SCANS_ENABLED = _env_bool('ACTIVE_SCANS_ENABLED', False)

# Whether the browser-based scanners (privacy-trackers, privacy-consent,
# privacy-data-leaks; ``uses_browser = True``) are offered. They run Chromium
# with its sandbox in the worker, so the worker needs the full image.
#   local  offered; the worker runs them (default with the full image)
#   off    not offered: they cannot be started, the quick check and the public
#          check leave them out (default in the browser-free image)
# On Railway web and beat run the browser-free image, the worker the full one,
# so set BROWSER_SCANS=local on all three (docs/deploy-railway.md).
BROWSER_SCANS = os.environ.get('BROWSER_SCANS', '').strip().lower() or (
    'off' if os.environ.get('MW_IMAGE_VARIANT', '').strip().lower() == 'app' else 'local'
)
if BROWSER_SCANS not in ('local', 'off'):
    raise ImproperlyConfigured('BROWSER_SCANS must be "local" or "off"')

# Block scans of private, loopback, link-local and other non-public addresses
# (SSRF protection). Only set True locally to scan a lab target such as
# OWASP Juice Shop running in docker-compose.
SCAN_ALLOW_PRIVATE_TARGETS = _env_bool('SCAN_ALLOW_PRIVATE_TARGETS', False)

# Local lab only: comma-separated single-label hostnames (e.g. "juice-shop",
# the docker-compose "lab" profile) that the policy treats as verified
# without a DNS TXT record. Empty by default, and ignored unless
# SCAN_ALLOW_PRIVATE_TARGETS is True. Names with a dot are never accepted, so
# a public domain cannot be listed here.
LAB_TARGETS = tuple(
    name.strip().lower() for name in os.environ.get('LAB_TARGETS', '').split(',') if name.strip()
)

# The scan API requires a logged-in user unless explicitly disabled
# (local development only).
SCAN_API_REQUIRE_AUTH = _env_bool('SCAN_API_REQUIRE_AUTH', not DEBUG)

# Identifies our traffic to scanned sites and points to the abuse contact.
SCANNER_USER_AGENT = os.environ.get(
    'SCANNER_USER_AGENT', 'Mercuryward/0.1 (+https://mercuryward.co.uk)'
)


# --- web ---------------------------------------------------------------------
# Server-rendered interface (apps/web, Sprint 5). Only web settings below.
INSTALLED_APPS += ['apps.web']
# Content-Security-Policy and Permissions-Policy (Django 5.2 has no built-in CSP).
MIDDLEWARE += ['apps.web.middleware.SecurityHeadersMiddleware']

LOGIN_URL = 'web:login'
LOGIN_REDIRECT_URL = 'web:domains'
LOGOUT_REDIRECT_URL = 'web:login'

# Our own pages must pass our own http-headers checks. HSTS is sent on HTTPS
# responses only; it is off in DEBUG so a local browser never pins localhost.
def _hsts_default(debug):
    """HSTS max-age when WEB_HSTS_SECONDS is not set: off in DEBUG, one year otherwise."""
    return 0 if debug else 31536000


SECURE_HSTS_SECONDS = int(os.environ.get('WEB_HSTS_SECONDS', _hsts_default(DEBUG)))
SECURE_HSTS_INCLUDE_SUBDOMAINS = _env_bool('WEB_HSTS_INCLUDE_SUBDOMAINS', False)
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = 'same-origin'
X_FRAME_OPTIONS = 'DENY'

# Behind Railway's TLS proxy: trust its X-Forwarded-Proto header so Django
# knows the request was HTTPS (HSTS, secure redirects). Only set this when a
# proxy that overwrites the header is in front; otherwise clients could fake it.
if _env_bool('WEB_BEHIND_TLS_PROXY', False):
    SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')
SECURE_SSL_REDIRECT = _env_bool('WEB_SSL_REDIRECT', False)
SECURE_REDIRECT_EXEMPT = [r'^healthz$']
CSRF_TRUSTED_ORIGINS = _csv_env('WEB_CSRF_TRUSTED_ORIGINS')
if not DEBUG:
    # Production: the HTTPS origins the site is reached on must be listed
    # (the same host names as ALLOWED_HOSTS, with https://).
    if not CSRF_TRUSTED_ORIGINS:
        raise ImproperlyConfigured(
            'WEB_CSRF_TRUSTED_ORIGINS must be set when DEBUG is False '
            '(comma-separated, e.g. "https://app.example.com")')
    _bad_origins = [o for o in CSRF_TRUSTED_ORIGINS if not o.startswith('https://') or '*' in o]
    if _bad_origins:
        raise ImproperlyConfigured(
            'WEB_CSRF_TRUSTED_ORIGINS entries must start with https:// and contain no "*": '
            + ', '.join(_bad_origins))

# HSTS preload (security.W021) is deliberately not set: a preload entry is
# made for a whole registrable domain (mercuryward.co.uk and every
# subdomain), is hard to undo, and is the domain owner's decision, not this
# app's. Everything else `check --deploy` asks for is met in production.
SECURE_HSTS_PRELOAD = False
SILENCED_SYSTEM_CHECKS = ['security.W021']

# Cookies: HttpOnly, SameSite=Lax, Secure outside DEBUG; sessions last 12 hours.
SESSION_COOKIE_SECURE = _env_bool('WEB_SECURE_COOKIES', not DEBUG)
CSRF_COOKIE_SECURE = SESSION_COOKIE_SECURE
SESSION_COOKIE_HTTPONLY = True
CSRF_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CSRF_COOKIE_SAMESITE = 'Lax'
SESSION_COOKIE_AGE = 12 * 60 * 60

# Failed-login limits for the web and the admin login (apps/web/throttle.py):
# per username, and per client IP address.
WEB_LOGIN_MAX_FAILURES = int(os.environ.get('WEB_LOGIN_MAX_FAILURES', '5'))
WEB_LOGIN_MAX_FAILURES_PER_IP = int(os.environ.get('WEB_LOGIN_MAX_FAILURES_PER_IP', '30'))
WEB_LOGIN_LOCKOUT_SECONDS = int(os.environ.get('WEB_LOGIN_LOCKOUT_SECONDS', '900'))

# Number of our own proxies in front of the app that append the client address
# to X-Forwarded-For (apps/core/clientip.py). 0 = use REMOTE_ADDR only. Set to 1
# on Railway only after checking that its edge appends to the header.
WEB_TRUSTED_PROXY_HOPS = int(os.environ.get('WEB_TRUSTED_PROXY_HOPS', '0'))

# Scans started per hour (web interface and API, apps/core/ratelimit.py):
# per account, per target hostname (all accounts together) and per client IP.
# The test runner's cache lives as long as the process, across tests, so the
# defaults there are high; the tests of these limits set their own values.
_SCAN_LIMIT_SCALE = 1000 if TESTING else 1
SCAN_LIMIT_PER_USER = int(os.environ.get('SCAN_LIMIT_PER_USER', 120 * _SCAN_LIMIT_SCALE))
SCAN_LIMIT_PER_TARGET = int(os.environ.get('SCAN_LIMIT_PER_TARGET', 60 * _SCAN_LIMIT_SCALE))
SCAN_LIMIT_PER_IP = int(os.environ.get('SCAN_LIMIT_PER_IP', 240 * _SCAN_LIMIT_SCALE))

# "Send to my web person" e-mails per recipient address a day, all accounts
# together (W-05); per account the limits are 5 a day and 3 per domain.
WEB_MAIL_LIMIT_PER_RECIPIENT = int(os.environ.get('WEB_MAIL_LIMIT_PER_RECIPIENT', '3'))

# Monitoring (W-06, apps/web/monitoring.py): summary e-mails a day per address,
# and how long a run waits for its checks before the summary goes out anyway.
MONITOR_EMAILS_PER_RECIPIENT = int(os.environ.get('MONITOR_EMAILS_PER_RECIPIENT', '10'))
MONITOR_RUN_TIMEOUT_MINUTES = int(os.environ.get('MONITOR_RUN_TIMEOUT_MINUTES', '180'))
# Public address of the web interface for links in e-mails, e.g.
# https://app.mercuryward.co.uk (no link in e-mails when empty).
WEB_BASE_URL = os.environ.get('WEB_BASE_URL', '').strip()

# E-mail (W-02 "send to my web person"; later W-06/W-07 notifications).
# In DEBUG mails go to files in WEB_EMAIL_FILE_PATH, not to the console, so a
# verification token in a mail never lands in the logs. Outside DEBUG:
# SendGrid's HTTP API when SENDGRID_API_KEY is set (Railway blocks SMTP on
# its Free, Trial and Hobby plans), otherwise SMTP with the WEB_EMAIL_*
# settings below. WEB_EMAIL_BACKEND overrides the choice.
SENDGRID_API_KEY = os.environ.get('SENDGRID_API_KEY', '').strip()
# https://api.eu.sendgrid.com/v3/mail/send for an EU regional subuser.
SENDGRID_API_URL = (os.environ.get('SENDGRID_API_URL', '').strip()
                    or 'https://api.sendgrid.com/v3/mail/send')
if not SENDGRID_API_URL.startswith('https://'):
    raise ImproperlyConfigured('SENDGRID_API_URL must start with https://')
EMAIL_BACKEND = os.environ.get('WEB_EMAIL_BACKEND', '').strip() or (
    'django.core.mail.backends.filebased.EmailBackend' if DEBUG
    else 'apps.core.sendgrid.SendGridBackend' if SENDGRID_API_KEY
    else 'django.core.mail.backends.smtp.EmailBackend'
)
EMAIL_FILE_PATH = os.environ.get('WEB_EMAIL_FILE_PATH', '/tmp/mercuryward-mail')
EMAIL_HOST = os.environ.get('WEB_EMAIL_HOST', 'localhost')
EMAIL_PORT = int(os.environ.get('WEB_EMAIL_PORT', '587'))
EMAIL_HOST_USER = os.environ.get('WEB_EMAIL_HOST_USER', '')
EMAIL_HOST_PASSWORD = os.environ.get('WEB_EMAIL_HOST_PASSWORD', '')
EMAIL_USE_TLS = _env_bool('WEB_EMAIL_USE_TLS', True)
EMAIL_TIMEOUT = 10
# MAIL_FROM (same name as Iceberg's V1) wins: with SendGrid it must be a
# verified sender. "Name <address>" or a bare address.
DEFAULT_FROM_EMAIL = (os.environ.get('MAIL_FROM', '').strip()
                      or os.environ.get('WEB_DEFAULT_FROM_EMAIL',
                                        'Mercury Ward <no-reply@mercuryward.co.uk>'))

# --- public check (apps/public) ---------------------------------------------
# Form at /check/ without an account: passive checks only, results by e-mail.
INSTALLED_APPS += ['apps.public']
# Double opt-in: the checks start only after the link in the e-mail is used.
PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION = _env_bool('PUBLIC_SCAN_REQUIRE_EMAIL_CONFIRMATION', True)
PUBLIC_CONFIRMATION_HOURS = int(os.environ.get('PUBLIC_CONFIRMATION_HOURS', '24'))
# Our own site, the only host e-mails link to ("https://app.example.com"; a
# shared *.railway.app name is refused). Without it no link can be sent and
# the form says the check is not available.
PUBLIC_SITE_URL = os.environ.get('PUBLIC_SITE_URL', '').strip() or (
    'http://localhost:8000' if DEBUG else '')
# The result e-mail is sent when every check has finished, at the latest
# after this many minutes (unfinished checks are listed as not carried out).
PUBLIC_SCAN_TIMEOUT_MINUTES = int(os.environ.get('PUBLIC_SCAN_TIMEOUT_MINUTES', '30'))
PUBLIC_WATCH_SECONDS = int(os.environ.get('PUBLIC_WATCH_SECONDS', '30'))
# Retention: unconfirmed requests (days); leads with contact consent (days).
# Confirmed requests follow SCAN_RETENTION_DAYS.
PUBLIC_UNCONFIRMED_RETENTION_DAYS = int(os.environ.get('PUBLIC_UNCONFIRMED_RETENTION_DAYS', '7'))
PUBLIC_LEAD_RETENTION_DAYS = int(os.environ.get('PUBLIC_LEAD_RETENTION_DAYS', '365'))
# Optional: a short notice (name, company, e-mail, website, traffic light; no
# report) to this address for every new confirmed request with contact consent.
PUBLIC_LEADS_NOTIFY_EMAIL = os.environ.get('PUBLIC_LEADS_NOTIFY_EMAIL', '').strip()
# Shown on /privacy/ as the contact for data requests.
PUBLIC_PRIVACY_CONTACT_EMAIL = os.environ.get('PUBLIC_PRIVACY_CONTACT_EMAIL', '').strip()
# The free check's reports and e-mail end with "Want the full check? Contact
# Iceberg Digital." This is the contact shown with it: an e-mail address or an
# https:// link. Empty (or invalid): the sentence is shown without a link.
PUBLIC_FULL_CHECK_CONTACT = os.environ.get('PUBLIC_FULL_CHECK_CONTACT', '').strip()
# Limits (hashed counters, apps/core/ratelimit.py): form posts per IP an hour,
# requests (= confirmation e-mails) per IP an hour, per e-mail address and per
# website a day. High in the test runner, like the scan limits.
PUBLIC_FORM_LIMIT_PER_IP = int(os.environ.get('PUBLIC_FORM_LIMIT_PER_IP', 30 * _SCAN_LIMIT_SCALE))
PUBLIC_LIMIT_PER_IP = int(os.environ.get('PUBLIC_LIMIT_PER_IP', 5 * _SCAN_LIMIT_SCALE))
PUBLIC_LIMIT_PER_EMAIL = int(os.environ.get('PUBLIC_LIMIT_PER_EMAIL', 5 * _SCAN_LIMIT_SCALE))
PUBLIC_LIMIT_PER_TARGET = int(os.environ.get('PUBLIC_LIMIT_PER_TARGET', 10 * _SCAN_LIMIT_SCALE))

# Temporary deployment check page (/ops/client-ip/, apps/core/views.py):
# shows a staff user the address headers of their own request and how the
# app reads them, so WEB_TRUSTED_PROXY_HOPS can be set from evidence. Off by
# default; 404 for everyone while off and for non-staff while on. Nothing on
# it is logged or stored. Turn it off again after the measurement.
DIAG_CLIENT_IP_ENABLED = _env_bool('DIAG_CLIENT_IP_ENABLED', False)
