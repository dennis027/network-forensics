"""Single settings module, configured entirely from environment variables.

See ``.env.example`` at the repository root for every supported variable.
"""

from pathlib import Path

import environ

BASE_DIR = Path(__file__).resolve().parent.parent

env = environ.Env(
    DJANGO_DEBUG=(bool, False),
    DJANGO_ALLOWED_HOSTS=(list, ["localhost", "127.0.0.1"]),
    DJANGO_CSRF_TRUSTED_ORIGINS=(list, []),
    DJANGO_SECURE_COOKIES=(bool, True),
    DJANGO_ADMIN_ENABLED=(bool, True),
    DEMO_MODE=(bool, False),
)

SECRET_KEY = env("DJANGO_SECRET_KEY")
DEBUG = env("DJANGO_DEBUG")
ALLOWED_HOSTS = env("DJANGO_ALLOWED_HOSTS")
CSRF_TRUSTED_ORIGINS = env("DJANGO_CSRF_TRUSTED_ORIGINS")
ADMIN_ENABLED = env("DJANGO_ADMIN_ENABLED")
DEMO_MODE = env("DEMO_MODE")
# The guided demo capture shipped in the hosted image (see hosted_boot).
DEMO_CAPTURE = env("DEMO_CAPTURE", default=str(BASE_DIR / "demo" / "lab.pcap"))

# --- Deployment mode ------------------------------------------------------------
# "session" (default, Docker Compose): the SPA is served from the same origin by nginx and
#   signs in with an HttpOnly session cookie plus CSRF.
# "token" (hosted: SPA on GitHub Pages, API on Render): a cookie from another site would be a
#   third-party cookie, which Safari, Brave and Firefox block. The API instead issues an
#   expiring sign-in token, hashed at rest and revoked at logout. See docs/deploy-render.md.
AUTH_MODE = env("TRACEHOUND_AUTH_MODE", default="session")
if AUTH_MODE not in ("session", "token"):
    raise RuntimeError("TRACEHOUND_AUTH_MODE must be 'session' or 'token'")
SIGNIN_TOKEN_TTL_SECONDS = env.int("SIGNIN_TOKEN_TTL_SECONDS", default=8 * 3600)  # one analyst shift
# Browser origins allowed to call the API cross-site (the GitHub Pages site).
CORS_ALLOWED_ORIGINS = env.list("CORS_ALLOWED_ORIGINS", default=[])
CORS_ALLOW_CREDENTIALS = False  # bearer tokens, never cookies, cross-site
CORS_EXPOSE_HEADERS = ["Content-Disposition"]
CORS_PREFLIGHT_MAX_AGE = 3600
# Single-container hosting (Render): Celery tasks run on background threads inside the API
# process, with no Redis and no separate workers. Off for the Docker Compose stack.
INPROCESS_TASKS = env.bool("TRACEHOUND_INPROCESS_TASKS", default=False)
# 0 (Compose): trust nginx's X-Real-IP. N > 0 (hosted, no nginx): the client address is the
# Nth X-Forwarded-For entry from the right, appended by the platform's own proxies.
TRUSTED_PROXY_COUNT = env.int("TRUSTED_PROXY_COUNT", default=0)

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "django.contrib.postgres",
    "rest_framework",
    *(["corsheaders"] if CORS_ALLOWED_ORIGINS else []),
    "django_filters",
    "drf_spectacular",
    "apps.core",
    "apps.accounts",
    "apps.audit",
    "apps.investigations",
    "apps.evidence",
    "apps.tokens",
    "apps.notifications",
    "apps.sensor",
    "apps.ops",
    "apps.analysis",
    "apps.telemetry",
    "apps.detections",
    "apps.intel",
    "apps.reports",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    *(["corsheaders.middleware.CorsMiddleware"] if CORS_ALLOWED_ORIGINS else []),
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

DATABASES = {"default": env.db("DATABASE_URL")}
DATABASES["default"]["CONN_MAX_AGE"] = 60
DATABASES["default"]["CONN_HEALTH_CHECKS"] = True
# Per-connection sort/hash memory. Large aggregations (detections, host graph) spill to disk
# at PostgreSQL's 4MB default; measured 2-3x faster at 64MB (docs/PERFORMANCE.md). Kept modest
# for web workers (many connections) and raised for the analysis worker via its environment.
_db_options = DATABASES["default"].setdefault("OPTIONS", {})
if "-pooler" in DATABASES["default"].get("HOST", ""):
    # Neon's pooled endpoint (PgBouncer, transaction mode) rejects the "options" startup
    # parameter and cannot keep server-side cursors open. Prefer the direct endpoint.
    DATABASES["default"]["DISABLE_SERVER_SIDE_CURSORS"] = True
else:
    _db_options["options"] = f"-c work_mem={env('DB_WORK_MEM', default='16MB')}"

REDIS_URL = env("REDIS_URL", default="") if INPROCESS_TASKS else env("REDIS_URL")
if INPROCESS_TASKS:
    # One process serves every request and runs every task, so a process-local cache is
    # shared by all of them (throttles, enrichment quota, health check).
    CACHES = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache", "LOCATION": "tracehound"}}
else:
    CACHES = {
        "default": {
            "BACKEND": "django.core.cache.backends.redis.RedisCache",
            "LOCATION": REDIS_URL,
            "KEY_PREFIX": "th",
        }
    }

AUTH_USER_MODEL = "accounts.User"
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = False
USE_TZ = True

STATIC_URL = "/django-static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STORAGES = {
    "default": {"BACKEND": "django.core.files.storage.FileSystemStorage"},
    "staticfiles": {"BACKEND": "whitenoise.storage.CompressedManifestStaticFilesStorage"},
}
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- Security -----------------------------------------------------------------
SECURE_COOKIES = env("DJANGO_SECURE_COOKIES")
SESSION_COOKIE_SECURE = SECURE_COOKIES
CSRF_COOKIE_SECURE = SECURE_COOKIES
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"
SESSION_COOKIE_AGE = 60 * 60 * 8  # one analyst shift
SESSION_EXPIRE_AT_BROWSER_CLOSE = True
CSRF_COOKIE_HTTPONLY = False  # SPA must read it to send X-CSRFToken
CSRF_COOKIE_SAMESITE = "Lax"
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_REFERRER_POLICY = "same-origin"
X_FRAME_OPTIONS = "DENY"
DATA_UPLOAD_MAX_MEMORY_SIZE = 2 * 1024 * 1024

# --- Evidence -----------------------------------------------------------------
# Written only by the backend; mounted read-only into the analysis sandbox.
EVIDENCE_ROOT = env("EVIDENCE_ROOT", default="/data/evidence")
EVIDENCE_MAX_BYTES = env.int("EVIDENCE_MAX_BYTES", default=2 * 1024**3)
ANALYSIS_AUTO_START = env.bool("ANALYSIS_AUTO_START", default=True)

# --- Analysis sandbox -----------------------------------------------------------
# Written only by the analysis worker (Zeek logs, extracted files); read-only elsewhere.
ARTIFACTS_ROOT = env("ARTIFACTS_ROOT", default="/data/artifacts")
ANALYSIS_TOOL_TIMEOUT = env.int("ANALYSIS_TOOL_TIMEOUT", default=3600)
ANALYSIS_MEMORY_LIMIT_BYTES = env.int("ANALYSIS_MEMORY_LIMIT_BYTES", default=3 * 1024**3)
ZEEK_BIN = env("ZEEK_BIN", default="")
TSHARK_BIN = env("TSHARK_BIN", default="")
CAPINFOS_BIN = env("CAPINFOS_BIN", default="")
SURICATA_BIN = env("SURICATA_BIN", default="")
# Extra Suricata rule files (*.rules), e.g. ET Open, mounted read-only into the analysis worker.
SURICATA_RULES_DIR = env("SURICATA_RULES_DIR", default="/data/rules")
# On-demand packet reads (TShark) are bounded so one request cannot exhaust the worker.
PACKET_VIEW_MAX_PACKETS = env.int("PACKET_VIEW_MAX_PACKETS", default=2000)
PACKET_VIEW_MAX_STREAM_BYTES = env.int("PACKET_VIEW_MAX_STREAM_BYTES", default=1024 * 1024)

# --- Detection and intelligence (Phase 4) --------------------------------------------------
# "Inside" for every rule and for Suricata's HOME_NET. Set to your own address plan.
DETECTION_HOME_NETS = env.list(
    "DETECTION_HOME_NETS", default=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]
)
# Threat-intel enrichment is OFF unless a key is set, and it only ever sends public
# addresses, and only when an analyst asks. The worker has no egress by default: route it
# through an allowlisting proxy (see docs/DEPLOYMENT.md).
ABUSEIPDB_API_KEY = env("ABUSEIPDB_API_KEY", default="")
ABUSEIPDB_DAILY_LIMIT = env.int("ABUSEIPDB_DAILY_LIMIT", default=900)
ENRICHMENT_PROXY = env("ENRICHMENT_PROXY", default="")
ENRICHMENT_TIMEOUT = env.int("ENRICHMENT_TIMEOUT", default=10)
ENRICHMENT_TTL_HOURS = env.int("ENRICHMENT_TTL_HOURS", default=24)

# --- Live-capture sensor (optional, compose profile "sensor") -----------------
SENSOR_INGEST_DIR = env("SENSOR_INGEST_DIR", default="/data/ingest")
SENSOR_INVESTIGATION = env("SENSOR_INVESTIGATION", default="")  # case number, e.g. INV-2026-00007
SENSOR_INTERFACE = env("SENSOR_INTERFACE", default="")
SENSOR_MIN_FILE_AGE = env.int("SENSOR_MIN_FILE_AGE", default=30)

# --- Operations -----------------------------------------------------------------
# Prometheus scrapers send "Authorization: Bearer $METRICS_TOKEN" to /api/metrics.
METRICS_TOKEN = env("METRICS_TOKEN", default="")
# Optional HMAC key for audit-chain anchors (see docs/DEPLOYMENT.md). Keep it off the DB host.
AUDIT_ANCHOR_KEY = env("AUDIT_ANCHOR_KEY", default="")

# --- API tokens ---------------------------------------------------------------
API_TOKEN_DEFAULT_DAYS = env.int("API_TOKEN_DEFAULT_DAYS", default=30)
API_TOKEN_MAX_DAYS = env.int("API_TOKEN_MAX_DAYS", default=365)

# --- REST framework -----------------------------------------------------------
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        # Session first keeps the existing contract: unauthenticated requests get 403.
        # Token mode drops the session cookie entirely: browsers sign in with a sign-in token.
        "apps.accounts.signin_tokens.SignInTokenAuthentication" if AUTH_MODE == "token"
        else "rest_framework.authentication.SessionAuthentication",
        "apps.tokens.authentication.BearerTokenAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_PAGINATION_CLASS": "apps.core.pagination.StandardPagination",
    "DEFAULT_FILTER_BACKENDS": [
        "django_filters.rest_framework.DjangoFilterBackend",
        "rest_framework.filters.SearchFilter",
        "rest_framework.filters.OrderingFilter",
    ],
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_THROTTLE_RATES": {
        "login": env("LOGIN_THROTTLE_RATE", default="10/min"),
        # Each of these starts work on a worker queue; keep one user from starving the rest.
        "packet_views": env("PACKET_VIEW_THROTTLE_RATE", default="30/min"),
        "detection_runs": env("DETECTION_RUN_THROTTLE_RATE", default="10/hour"),
        "enrichment": env("ENRICHMENT_THROTTLE_RATE", default="60/hour"),
    },
    "EXCEPTION_HANDLER": "apps.core.exceptions.exception_handler",
    # Throttles key anonymous callers by IP: use the same proxy trust as client_ip(), so a
    # client cannot reset its login throttle by sending its own X-Forwarded-For.
    "NUM_PROXIES": TRUSTED_PROXY_COUNT or None,
}

SPECTACULAR_SETTINGS = {
    "TITLE": "Tracehound API",
    "DESCRIPTION": "Network forensics, incident investigation and threat hunting.",
    "VERSION": "0.1.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SERVE_PERMISSIONS": ["rest_framework.permissions.IsAuthenticated"],
}

# --- Celery -------------------------------------------------------------------
CELERY_BROKER_URL = REDIS_URL or "memory://"
CELERY_RESULT_BACKEND = None  # job state lives in PostgreSQL, not the broker
CELERY_TASK_ACKS_LATE = True
CELERY_TASK_REJECT_ON_WORKER_LOST = True
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_DEFAULT_QUEUE = "default"
# Anything that opens a capture runs in the sandboxed analysis worker.
# Parsing (analysis.*) and heavy telemetry aggregations (detections.*) run in the sandbox
# worker; enrichment, retro-hunts and reports run on the default worker.
CELERY_TASK_ROUTES = {"analysis.*": {"queue": "analysis"}, "detections.*": {"queue": "analysis"}}
CELERY_TASK_TIME_LIMIT = 60 * 60
CELERY_TASK_SOFT_TIME_LIMIT = 55 * 60

# --- Logging ------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "plain": {"format": "%(asctime)s %(levelname)s %(name)s %(message)s"},
    },
    "handlers": {"console": {"class": "logging.StreamHandler", "formatter": "plain"}},
    "root": {"handlers": ["console"], "level": env("LOG_LEVEL", default="INFO")},
    "loggers": {"django.db.backends": {"level": "WARNING"}},
}
