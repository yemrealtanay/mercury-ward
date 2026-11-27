import os
from pathlib import Path

import dj_database_url
from django.core.exceptions import ImproperlyConfigured
from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get('SECRET_KEY')
DEBUG = os.environ.get('DEBUG', 'False').lower() in ('true', '1', 'yes', 'on')

if not SECRET_KEY:
    if not DEBUG:
        raise ImproperlyConfigured('SECRET_KEY must be set when DEBUG is False')
    SECRET_KEY = 'insecure-dev-key-do-not-use-in-production'

ALLOWED_HOSTS = [
    h.strip()
    for h in os.environ.get('ALLOWED_HOSTS', 'localhost,127.0.0.1').split(',')
    if h.strip()
]
if DEBUG and '*' in ALLOWED_HOSTS:
    ALLOWED_HOSTS = ['*']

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
CELERY_RESULT_BACKEND = CELERY_BROKER_URL
CELERY_ACCEPT_CONTENT = ['json']
CELERY_TASK_SERIALIZER = 'json'
CELERY_RESULT_SERIALIZER = 'json'
CELERY_TIMEZONE = 'UTC'
# A scan may never hold a worker forever: soft limit -> the task records a
# failure; hard limit -> the worker process is killed and replaced.
CELERY_TASK_SOFT_TIME_LIMIT = int(os.environ.get('SCAN_SOFT_TIME_LIMIT', '300'))
CELERY_TASK_TIME_LIMIT = int(os.environ.get('SCAN_HARD_TIME_LIMIT', '360'))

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
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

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
    if value is None:
        return default
    return value.strip().lower() in ('true', '1', 'yes', 'on')


# --- Mercuryward safety settings -------------------------------------------
# Active (intrusive) scanners only run when this is True AND the target's
# ownership is verified. Keep False on Railway until the hosting provider has
# approved active scanning.
ACTIVE_SCANS_ENABLED = _env_bool('ACTIVE_SCANS_ENABLED', False)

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
