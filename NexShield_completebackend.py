"""NexShield - Unified Single-File Backend.

Includes:
- All 7 core cybersecurity features & exact API response formats
- User Registration, Login, Signed Token Auth, and Activity Tracking
- Admin Supervision Dashboard (JSON APIs + /admin live supervision page)
- AWS Integration (Lambda via apig-wsgi, API Gateway, DynamoDB, private S3,
  CloudWatch structured JSON logging, optional Secrets Manager, and safe
  SQLite-to-DynamoDB CLI migration)
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal
from functools import wraps
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

try:
    from apig_wsgi import make_lambda_handler
except ImportError:
    make_lambda_handler = None
from flask import Flask, jsonify, make_response, render_template_string, request, send_file
from flask_cors import CORS
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash


# ==================================================
# 1. ENVIRONMENT & AWS CONFIGURATION
# ==================================================

BASE_DIR = Path(__file__).resolve().parent


def load_dotenv_file(env_path: str | Path | None = None) -> None:
    """Load key=value pairs from a local .env file without overriding os.environ."""
    target = Path(env_path) if env_path else BASE_DIR / ".env"
    if not target.is_file():
        return

    for raw_line in target.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def is_running_in_lambda() -> bool:
    """Return True when executing inside an AWS Lambda runtime."""
    return bool(os.getenv("AWS_LAMBDA_FUNCTION_NAME") or os.getenv("AWS_EXECUTION_ENV"))


@dataclass(frozen=True)
class AWSConfig:
    """Configuration for local SQLite and AWS services."""

    app_env: str
    aws_region: str
    storage_backend: str  # "sqlite" | "dynamodb"
    dynamodb_table_name: str
    dynamodb_endpoint_url: str | None
    enable_s3_reports: bool
    s3_reports_bucket: str
    s3_reports_prefix: str
    enable_cloudwatch_logs: bool
    cloudwatch_log_group: str
    cloudwatch_log_stream: str
    enable_secrets_manager: bool
    aws_secret_name: str
    sqlite_fallback_on_aws_error: bool


def load_aws_config() -> AWSConfig:
    """Read AWS configuration safely from environment variables (no hardcoded keys)."""
    load_dotenv_file()

    storage_backend = os.getenv("STORAGE_BACKEND", "sqlite").strip().lower()
    if storage_backend not in {"sqlite", "dynamodb"}:
        storage_backend = "sqlite"

    region = (
        os.getenv("AWS_REGION")
        or os.getenv("AWS_DEFAULT_REGION")
        or "ap-south-1"
    ).strip()

    endpoint = os.getenv("DYNAMODB_ENDPOINT_URL", "").strip() or None

    return AWSConfig(
        app_env=os.getenv("APP_ENV", "local").strip().lower(),
        aws_region=region,
        storage_backend=storage_backend,
        dynamodb_table_name=os.getenv("DYNAMODB_TABLE_NAME", "nexshield_analysis_history").strip(),
        dynamodb_endpoint_url=endpoint,
        enable_s3_reports=_env_bool("ENABLE_S3_REPORTS", False),
        s3_reports_bucket=os.getenv("S3_REPORTS_BUCKET", "").strip(),
        s3_reports_prefix=os.getenv("S3_REPORTS_PREFIX", "reports/").strip(),
        enable_cloudwatch_logs=_env_bool("ENABLE_CLOUDWATCH_LOGS", False),
        cloudwatch_log_group=os.getenv("CLOUDWATCH_LOG_GROUP", "/nexshield/backend").strip(),
        cloudwatch_log_stream=os.getenv("CLOUDWATCH_LOG_STREAM", "flask-app").strip(),
        enable_secrets_manager=_env_bool("ENABLE_SECRETS_MANAGER", False),
        aws_secret_name=os.getenv("AWS_SECRET_NAME", "").strip(),
        sqlite_fallback_on_aws_error=_env_bool("SQLITE_FALLBACK_ON_AWS_ERROR", True),
    )


aws_config = load_aws_config()


# ==================================================
# 2. AMAZON CLOUDWATCH STRUCTURED LOGGING
# ==================================================

SENSITIVE_KEY_PATTERN = re.compile(
    r"(password|passcode|otp|pin|secret|token|authorization|aadhaar|pan|account|phone|email|api_key)",
    re.IGNORECASE,
)


def sanitize_log_context(data: dict[str, Any]) -> dict[str, Any]:
    """Redact sensitive fields before writing structured logs."""
    cleaned: dict[str, Any] = {}
    for key, value in data.items():
        if SENSITIVE_KEY_PATTERN.search(str(key)):
            cleaned[key] = "[REDACTED]"
        elif isinstance(value, dict):
            cleaned[key] = sanitize_log_context(value)
        else:
            cleaned[key] = value
    return cleaned


class JsonFormatter(logging.Formatter):
    """Compact JSON formatter for CloudWatch Logs Insights."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra_ctx = getattr(record, "extra_ctx", None)
        if isinstance(extra_ctx, dict):
            payload["context"] = sanitize_log_context(extra_ctx)
        if record.exc_info:
            payload["exception_type"] = record.exc_info[0].__name__ if record.exc_info[0] else "Error"
        return json.dumps(payload, ensure_ascii=False)


class CloudWatchLogsHandler(logging.Handler):
    """Optional boto3 PutLogEvents handler for non-Lambda environments."""

    def __init__(self, log_group: str, log_stream: str, region: str) -> None:
        super().__init__()
        import boto3

        self._client = boto3.client("logs", region_name=region)
        self._log_group = log_group
        self._log_stream = log_stream
        self._initialized = False

    def _ensure_stream(self) -> None:
        if self._initialized:
            return
        try:
            self._client.create_log_group(logGroupName=self._log_group)
        except Exception:
            pass
        try:
            self._client.create_log_stream(
                logGroupName=self._log_group,
                logStreamName=self._log_stream,
            )
        except Exception:
            pass
        self._initialized = True

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._ensure_stream()
            msg = self.format(record)
            self._client.put_log_events(
                logGroupName=self._log_group,
                logStreamName=self._log_stream,
                logEvents=[
                    {
                        "timestamp": int(datetime.now(timezone.utc).timestamp() * 1000),
                        "message": msg,
                    }
                ],
            )
        except Exception:
            pass


def setup_logging(flask_app: Flask, config: AWSConfig) -> logging.Logger:
    """Configure CloudWatch-compatible structured JSON logging."""
    logger = flask_app.logger
    logger.setLevel(logging.INFO)

    has_json_stream = any(
        isinstance(h, logging.StreamHandler) and isinstance(h.formatter, JsonFormatter)
        for h in logger.handlers
    )
    if not has_json_stream:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(JsonFormatter())
        logger.addHandler(stream_handler)

    if config.enable_cloudwatch_logs and not is_running_in_lambda():
        has_cw = any(isinstance(h, CloudWatchLogsHandler) for h in logger.handlers)
        if not has_cw:
            try:
                cw_handler = CloudWatchLogsHandler(
                    log_group=config.cloudwatch_log_group,
                    log_stream=config.cloudwatch_log_stream,
                    region=config.aws_region,
                )
                cw_handler.setFormatter(JsonFormatter())
                logger.addHandler(cw_handler)
            except Exception as exc:
                logger.warning("CloudWatch handler unavailable (%s); using stdout.", type(exc).__name__)

    return logger


# ==================================================
# 3. OPTIONAL AWS SECRETS MANAGER INTEGRATION
# ==================================================

def load_runtime_secrets(
    config: AWSConfig,
    logger: logging.Logger | None = None,
    client: Any = None,
) -> dict[str, str]:
    """Fetch JSON key/value secrets from AWS Secrets Manager when explicitly enabled."""
    if not config.enable_secrets_manager or not config.aws_secret_name:
        return {}

    try:
        if client is None:
            import boto3

            client = boto3.client("secretsmanager", region_name=config.aws_region)

        response = client.get_secret_value(SecretId=config.aws_secret_name)
        secret_string = response.get("SecretString")
        if not secret_string:
            return {}

        parsed = json.loads(secret_string)
        if not isinstance(parsed, dict):
            return {}

        loaded: dict[str, str] = {}
        for key, value in parsed.items():
            if isinstance(key, str) and isinstance(value, str):
                os.environ.setdefault(key, value)
                loaded[key] = "[LOADED]"

        if logger:
            logger.info("Loaded %d secret key(s) from AWS Secrets Manager.", len(loaded))
        return loaded
    except Exception as exc:
        if logger:
            logger.warning(
                "AWS Secrets Manager unavailable (%s); continuing with env vars.",
                type(exc).__name__,
            )
        return {}


# ==================================================
# 4. FLASK APP INITIALIZATION
# ==================================================

app = Flask(__name__)

app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024
app.config["JSON_SORT_KEYS"] = False

DATABASE = os.getenv("DATABASE_PATH", "nexshield.db")
if is_running_in_lambda() and not os.path.isabs(DATABASE):
    DATABASE = os.path.join("/tmp", DATABASE)

setup_logging(app, aws_config)
load_runtime_secrets(aws_config, logger=app.logger)

# Signing key for user auth tokens (read from env/Secrets Manager; random ephemeral fallback locally)
APP_SECRET_KEY = os.getenv("APP_SECRET_KEY") or secrets.token_hex(32)
TOKEN_TTL_SECONDS = int(os.getenv("AUTH_TOKEN_TTL_SECONDS", "86400"))
TOKEN_SERIALIZER = URLSafeTimedSerializer(APP_SECRET_KEY, salt="nexshield-auth-v1")
AUTH_COOKIE_NAME = "cr_auth_token"

allowed_origins = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:3000,"
        "http://127.0.0.1:3000,"
        "http://localhost:5173,"
        "http://127.0.0.1:5173,"
        "http://localhost:5000,"
        "http://127.0.0.1:5000"
    ).split(",")
    if origin.strip()
]

CORS(
    app,
    supports_credentials=True,
    resources={
        r"/api/*": {
            "origins": allowed_origins
        }
    }
)


@app.after_request
def log_api_request(response):
    app.logger.info(
        "HTTP request completed",
        extra={
            "extra_ctx": {
                "method": request.method,
                "path": request.path,
                "status_code": response.status_code,
                "storage_backend": aws_config.storage_backend,
            }
        },
    )
    return response


# ==================================================
# 5. DATABASE LAYER (SQLITE + AMAZON DYNAMODB)
# ==================================================

def get_db_connection():
    connection = sqlite3.connect(DATABASE, timeout=10.0)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def initialize_database():
    connection = get_db_connection()
    try:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS analysis_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                summary TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                last_login_at TEXT
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS user_activity (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT NOT NULL,
                action_type TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                category TEXT,
                risk_score INTEGER,
                risk_level TEXT,
                details TEXT,
                ip_address TEXT,
                created_at TEXT NOT NULL
            )
        """)
        connection.commit()
    finally:
        connection.close()

    _bootstrap_env_admin_if_configured()


def save_history(category, score, level, summary):
    connection = get_db_connection()
    try:
        connection.execute(
            """
            INSERT INTO analysis_history
            (category, risk_score, risk_level, summary, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                category,
                score,
                level,
                summary,
                datetime.now(timezone.utc).isoformat(),
            ),
        )
        connection.commit()
    finally:
        connection.close()


def fetch_sqlite_history(limit=100):
    connection = None
    try:
        connection = get_db_connection()
        rows = connection.execute(
            """
            SELECT id, category, risk_score, risk_level, summary, created_at
            FROM analysis_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        if connection is not None:
            connection.close()


def _get_dynamodb_table(config: AWSConfig, resource: Any = None) -> Any:
    if resource is None:
        import boto3

        kwargs: dict[str, Any] = {"region_name": config.aws_region}
        if config.dynamodb_endpoint_url:
            kwargs["endpoint_url"] = config.dynamodb_endpoint_url
        resource = boto3.resource("dynamodb", **kwargs)
    return resource.Table(config.dynamodb_table_name)


def _normalize_dynamo_value(val: Any) -> Any:
    if isinstance(val, Decimal):
        return int(val) if val % 1 == 0 else float(val)
    return val


def _normalize_history_item(item: dict[str, Any]) -> dict[str, Any]:
    raw_score = item.get("risk_score", 0)
    score = int(_normalize_dynamo_value(raw_score) or 0)
    raw_id = _normalize_dynamo_value(item.get("id", item.get("created_at_id", "")))
    return {
        "id": raw_id,
        "category": str(item.get("category", "")),
        "risk_score": score,
        "risk_level": str(item.get("risk_level", "")),
        "summary": str(item.get("summary", "")),
        "created_at": str(item.get("created_at", "")),
    }


def save_history_dynamodb(
    config: AWSConfig,
    category: str,
    risk_score: int,
    risk_level: str,
    summary: str,
    *,
    created_at: str | None = None,
    record_id: int | str | None = None,
    resource: Any = None,
) -> dict[str, Any]:
    table = _get_dynamodb_table(config, resource=resource)
    timestamp = created_at or datetime.now(timezone.utc).isoformat()
    item_id = record_id if record_id is not None else uuid.uuid4().hex[:12]
    sort_key = f"{timestamp}#{item_id}"

    item = {
        "record_type": "HISTORY",
        "created_at_id": sort_key,
        "id": item_id,
        "category": category,
        "risk_score": int(risk_score),
        "risk_level": risk_level,
        "summary": summary,
        "created_at": timestamp,
    }
    table.put_item(
        Item=item,
        ConditionExpression="attribute_not_exists(created_at_id)",
    )
    return _normalize_history_item(item)


def get_history_dynamodb(
    config: AWSConfig,
    limit: int = 100,
    *,
    resource: Any = None,
) -> list[dict[str, Any]]:
    from boto3.dynamodb.conditions import Key

    table = _get_dynamodb_table(config, resource=resource)
    safe_limit = max(1, min(100, int(limit)))
    response = table.query(
        KeyConditionExpression=Key("record_type").eq("HISTORY"),
        ScanIndexForward=False,
        Limit=safe_limit,
    )
    return [_normalize_history_item(item) for item in response.get("Items", [])]


def save_analysis_history(
    config: AWSConfig,
    *,
    category: str,
    risk_score: int,
    risk_level: str,
    summary: str,
    sqlite_saver: Callable[[str, int, str, str], None] = save_history,
    logger: logging.Logger | None = None,
    dynamo_resource: Any = None,
) -> str:
    if config.storage_backend == "dynamodb":
        try:
            save_history_dynamodb(
                config,
                category=category,
                risk_score=risk_score,
                risk_level=risk_level,
                summary=summary,
                resource=dynamo_resource,
            )
            return "dynamodb"
        except Exception as exc:
            if logger:
                logger.warning("DynamoDB history write failed (%s).", type(exc).__name__)
            if not config.sqlite_fallback_on_aws_error:
                raise

    sqlite_saver(category, risk_score, risk_level, summary)
    return "sqlite"


def fetch_analysis_history(
    config: AWSConfig,
    *,
    sqlite_fetcher: Callable[[], list[dict[str, Any]]] = fetch_sqlite_history,
    limit: int = 100,
    logger: logging.Logger | None = None,
    dynamo_resource: Any = None,
) -> tuple[list[dict[str, Any]], str]:
    if config.storage_backend == "dynamodb":
        try:
            rows = get_history_dynamodb(config, limit=limit, resource=dynamo_resource)
            return rows, "dynamodb"
        except Exception as exc:
            if logger:
                logger.warning("DynamoDB history read failed (%s).", type(exc).__name__)
            if not config.sqlite_fallback_on_aws_error:
                raise

    return sqlite_fetcher(), "sqlite"


# ==================================================
# 6. OPTIONAL AMAZON S3 PRIVATE REPORT ARCHIVAL
# ==================================================

def upload_analysis_report(
    config: AWSConfig,
    report_payload: dict[str, Any],
    *,
    logger: logging.Logger | None = None,
    s3_client: Any = None,
) -> str | None:
    """Upload sanitized non-PII JSON analysis summaries to a private S3 bucket."""
    if not config.enable_s3_reports or not config.s3_reports_bucket:
        return None

    category_slug = str(report_payload.get("category", "analysis")).lower().replace(" ", "_")
    if "privacy" in category_slug:
        return None

    now = datetime.now(timezone.utc)
    prefix = config.s3_reports_prefix.strip("/")
    key_parts = [
        part
        for part in (
            prefix,
            now.strftime("%Y/%m/%d"),
            f"{category_slug}_{now.strftime('%H%M%S')}_{uuid.uuid4().hex[:8]}.json",
        )
        if part
    ]
    object_key = "/".join(key_parts)

    sanitized_report = {
        "category": report_payload.get("category"),
        "risk_score": report_payload.get("risk_score"),
        "risk_level": report_payload.get("risk_level"),
        "reasons": report_payload.get("reasons", []),
        "summary": report_payload.get("summary"),
        "recommendation": report_payload.get("recommendation"),
        "generated_at": now.isoformat(),
    }

    try:
        if s3_client is None:
            import boto3

            s3_client = boto3.client("s3", region_name=config.aws_region)

        s3_client.put_object(
            Bucket=config.s3_reports_bucket,
            Key=object_key,
            Body=json.dumps(sanitized_report, ensure_ascii=False, indent=2).encode("utf-8"),
            ContentType="application/json",
            ServerSideEncryption="AES256",
        )
        return object_key
    except Exception as exc:
        if logger:
            logger.warning("S3 report upload skipped (%s).", type(exc).__name__)
        return None


# ==================================================
# 7. USER AUTHENTICATION & ACTIVITY SUPERVISION
# ==================================================

def _sanitize_user_dict(user: dict[str, Any]) -> dict[str, Any]:
    """Strip password_hash before returning or displaying user info."""
    return {
        "id": user.get("id"),
        "username": user.get("username"),
        "email": user.get("email"),
        "role": user.get("role", "user"),
        "is_active": bool(user.get("is_active", 1)),
        "created_at": user.get("created_at"),
        "last_login_at": user.get("last_login_at"),
    }


def _find_user_sqlite(identifier: str) -> dict[str, Any] | None:
    ident = identifier.strip().lower()
    conn = get_db_connection()
    try:
        row = conn.execute(
            """
            SELECT * FROM users
            WHERE lower(username) = ? OR lower(email) = ?
            LIMIT 1
            """,
            (ident, ident),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _find_user_by_id_sqlite(user_id: int | str) -> dict[str, Any] | None:
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT * FROM users WHERE id = ? LIMIT 1", (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _count_admins_sqlite() -> int:
    conn = get_db_connection()
    try:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM users WHERE role = 'admin'").fetchone()
        return int(row["cnt"]) if row else 0
    finally:
        conn.close()


def _create_user_sqlite(username: str, email: str, password: str, role: str = "user") -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    pwd_hash = generate_password_hash(password)
    conn = get_db_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO users (username, email, password_hash, role, is_active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
            """,
            (username, email.lower(), pwd_hash, role, now),
        )
        conn.commit()
        user_id = cur.lastrowid
        row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        return dict(row)
    finally:
        conn.close()


def _update_user_last_login_sqlite(user_id: int | str) -> str:
    now = datetime.now(timezone.utc).isoformat()
    conn = get_db_connection()
    try:
        conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (now, user_id))
        conn.commit()
        return now
    finally:
        conn.close()


def _save_user_dynamodb(username: str, email: str, password: str, role: str = "user", resource: Any = None) -> dict[str, Any]:
    table = _get_dynamodb_table(aws_config, resource=resource)
    now = datetime.now(timezone.utc).isoformat()
    user_id = uuid.uuid4().hex[:12]
    item = {
        "record_type": "USER",
        "created_at_id": f"USER#{username.lower()}",
        "id": user_id,
        "username": username,
        "email": email.lower(),
        "password_hash": generate_password_hash(password),
        "role": role,
        "is_active": 1,
        "created_at": now,
        "last_login_at": None,
    }
    table.put_item(Item=item, ConditionExpression="attribute_not_exists(created_at_id)")
    return item


def _list_users_dynamodb(resource: Any = None) -> list[dict[str, Any]]:
    from boto3.dynamodb.conditions import Key

    table = _get_dynamodb_table(aws_config, resource=resource)
    resp = table.query(KeyConditionExpression=Key("record_type").eq("USER"))
    return [dict(item) for item in resp.get("Items", [])]


def _find_user(identifier: str) -> dict[str, Any] | None:
    if aws_config.storage_backend == "dynamodb":
        try:
            ident = identifier.strip().lower()
            for user in _list_users_dynamodb():
                if str(user.get("username", "")).lower() == ident or str(user.get("email", "")).lower() == ident:
                    return user
            return None
        except Exception as exc:
            app.logger.warning("DynamoDB user lookup failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                raise
    return _find_user_sqlite(identifier)


def _find_user_by_id(user_id: int | str) -> dict[str, Any] | None:
    if aws_config.storage_backend == "dynamodb":
        try:
            for user in _list_users_dynamodb():
                if str(_normalize_dynamo_value(user.get("id"))) == str(user_id):
                    return user
            return None
        except Exception as exc:
            app.logger.warning("DynamoDB user-by-id lookup failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                raise
    return _find_user_by_id_sqlite(user_id)


def _count_admins() -> int:
    if aws_config.storage_backend == "dynamodb":
        try:
            return sum(1 for u in _list_users_dynamodb() if u.get("role") == "admin")
        except Exception:
            if not aws_config.sqlite_fallback_on_aws_error:
                raise
    return _count_admins_sqlite()


def create_user_account(username: str, email: str, password: str, role: str = "user") -> dict[str, Any]:
    if aws_config.storage_backend == "dynamodb":
        try:
            for existing in _list_users_dynamodb():
                if str(existing.get("username", "")).lower() == username.lower():
                    raise ValueError("Username is already registered.")
                if str(existing.get("email", "")).lower() == email.lower():
                    raise ValueError("Email is already registered.")
            return _save_user_dynamodb(username, email, password, role=role)
        except ValueError:
            raise
        except Exception as exc:
            app.logger.warning("DynamoDB create_user failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                raise

    if _find_user_sqlite(username):
        raise ValueError("Username is already registered.")
    if _find_user_sqlite(email):
        raise ValueError("Email is already registered.")
    return _create_user_sqlite(username, email, password, role=role)


def update_user_last_login(user: dict[str, Any]) -> str:
    now = datetime.now(timezone.utc).isoformat()
    if aws_config.storage_backend == "dynamodb":
        try:
            table = _get_dynamodb_table(aws_config)
            table.update_item(
                Key={
                    "record_type": "USER",
                    "created_at_id": f"USER#{str(user['username']).lower()}",
                },
                UpdateExpression="SET last_login_at = :ts",
                ExpressionAttributeValues={":ts": now},
            )
            return now
        except Exception as exc:
            app.logger.warning("DynamoDB last_login update failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                raise
    return _update_user_last_login_sqlite(user["id"])


def _bootstrap_env_admin_if_configured() -> None:
    """Create initial admin from environment variables if set and no admin exists yet."""
    admin_user = os.getenv("ADMIN_USERNAME", "").strip()
    admin_email = os.getenv("ADMIN_EMAIL", "").strip()
    admin_pass = os.getenv("ADMIN_PASSWORD", "").strip()
    if not (admin_user and admin_email and admin_pass):
        return
    try:
        if _count_admins_sqlite() == 0 and not _find_user_sqlite(admin_user):
            _create_user_sqlite(admin_user, admin_email, admin_pass, role="admin")
    except Exception as exc:
        app.logger.warning("Admin env bootstrap skipped (%s).", type(exc).__name__)


def issue_auth_token(user: dict[str, Any]) -> str:
    return TOKEN_SERIALIZER.dumps(
        {
            "uid": _normalize_dynamo_value(user["id"]),
            "username": user["username"],
            "role": user.get("role", "user"),
        }
    )


def verify_auth_token(token: str) -> dict[str, Any] | None:
    if not token:
        return None
    try:
        data = TOKEN_SERIALIZER.loads(token, max_age=TOKEN_TTL_SECONDS)
        user = _find_user_by_id(data["uid"])
        if not user or not user.get("is_active", 1):
            return None
        return user
    except (BadSignature, SignatureExpired, KeyError, TypeError):
        return None


def extract_bearer_token() -> str:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.lower().startswith("bearer "):
        return auth_header[7:].strip()
    header_token = request.headers.get("X-Auth-Token", "").strip()
    if header_token:
        return header_token
    cookie_token = request.cookies.get(AUTH_COOKIE_NAME, "").strip()
    return cookie_token


def get_current_user() -> dict[str, Any] | None:
    token = extract_bearer_token()
    if not token:
        return None
    return verify_auth_token(token)


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or (request.remote_addr or "unknown")


def record_user_activity(
    *,
    action_type: str,
    endpoint: str,
    user: dict[str, Any] | None = None,
    category: str | None = None,
    risk_score: int | None = None,
    risk_level: str | None = None,
    details: str = "",
) -> None:
    """Persist user login/logout/analysis activity safely without storing sensitive input."""
    now = datetime.now(timezone.utc).isoformat()
    uid = _normalize_dynamo_value(user["id"]) if user else None
    uname = str(user["username"]) if user else "anonymous"
    ip_addr = get_client_ip()

    if aws_config.storage_backend == "dynamodb":
        try:
            table = _get_dynamodb_table(aws_config)
            act_id = uuid.uuid4().hex[:12]
            item: dict[str, Any] = {
                "record_type": "ACTIVITY",
                "created_at_id": f"{now}#{act_id}",
                "id": act_id,
                "user_id": uid if uid is not None else "anonymous",
                "username": uname,
                "action_type": action_type,
                "endpoint": endpoint,
                "category": category or "",
                "details": details[:300],
                "ip_address": ip_addr,
                "created_at": now,
            }
            if risk_score is not None:
                item["risk_score"] = int(risk_score)
            if risk_level:
                item["risk_level"] = risk_level
            table.put_item(Item=item)
            return
        except Exception as exc:
            app.logger.warning("DynamoDB activity write failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                return

    conn = None
    try:
        conn = get_db_connection()
        conn.execute(
            """
            INSERT INTO user_activity
            (user_id, username, action_type, endpoint, category, risk_score, risk_level, details, ip_address, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                uid,
                uname,
                action_type,
                endpoint,
                category,
                risk_score,
                risk_level,
                details[:300],
                ip_addr,
                now,
            ),
        )
        conn.commit()
    except Exception as exc:
        app.logger.warning("SQLite activity write skipped (%s).", type(exc).__name__)
    finally:
        if conn is not None:
            conn.close()


def fetch_activities(limit: int = 100, username: str | None = None) -> list[dict[str, Any]]:
    safe_limit = max(1, min(200, int(limit)))
    if aws_config.storage_backend == "dynamodb":
        try:
            from boto3.dynamodb.conditions import Key

            table = _get_dynamodb_table(aws_config)
            resp = table.query(
                KeyConditionExpression=Key("record_type").eq("ACTIVITY"),
                ScanIndexForward=False,
                Limit=safe_limit,
            )
            items = []
            for raw in resp.get("Items", []):
                if username and str(raw.get("username", "")).lower() != username.lower():
                    continue
                items.append(
                    {
                        "id": _normalize_dynamo_value(raw.get("id")),
                        "user_id": _normalize_dynamo_value(raw.get("user_id")),
                        "username": raw.get("username"),
                        "action_type": raw.get("action_type"),
                        "endpoint": raw.get("endpoint"),
                        "category": raw.get("category") or None,
                        "risk_score": _normalize_dynamo_value(raw.get("risk_score")),
                        "risk_level": raw.get("risk_level"),
                        "details": raw.get("details"),
                        "ip_address": raw.get("ip_address"),
                        "created_at": raw.get("created_at"),
                    }
                )
            return items
        except Exception as exc:
            app.logger.warning("DynamoDB activity read failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                raise

    conn = get_db_connection()
    try:
        if username:
            rows = conn.execute(
                """
                SELECT id, user_id, username, action_type, endpoint, category,
                       risk_score, risk_level, details, ip_address, created_at
                FROM user_activity
                WHERE lower(username) = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (username.lower(), safe_limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT id, user_id, username, action_type, endpoint, category,
                       risk_score, risk_level, details, ip_address, created_at
                FROM user_activity
                ORDER BY id DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def fetch_all_users_with_stats() -> list[dict[str, Any]]:
    activities = fetch_activities(limit=200)
    counts: dict[str, int] = {}
    for act in activities:
        uname = str(act.get("username", ""))
        counts[uname] = counts.get(uname, 0) + 1

    if aws_config.storage_backend == "dynamodb":
        try:
            raw_users = _list_users_dynamodb()
            users = []
            for u in raw_users:
                sanitized = _sanitize_user_dict(u)
                sanitized["activity_count"] = counts.get(str(sanitized["username"]), 0)
                users.append(sanitized)
            users.sort(key=lambda x: str(x.get("created_at") or ""), reverse=True)
            return users
        except Exception as exc:
            app.logger.warning("DynamoDB users read failed (%s).", type(exc).__name__)
            if not aws_config.sqlite_fallback_on_aws_error:
                raise

    conn = get_db_connection()
    try:
        rows = conn.execute(
            """
            SELECT u.id, u.username, u.email, u.role, u.is_active, u.created_at, u.last_login_at,
                   COUNT(a.id) AS activity_count
            FROM users u
            LEFT JOIN user_activity a ON a.user_id = u.id
            GROUP BY u.id
            ORDER BY u.id DESC
            """
        ).fetchall()
        result = []
        for r in rows:
            item = _sanitize_user_dict(dict(r))
            item["activity_count"] = int(r["activity_count"] or 0)
            result.append(item)
        return result
    finally:
        conn.close()


def admin_required(fn):
    """Require an authenticated admin user or matching ADMIN_API_KEY."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        configured_admin_key = os.getenv("ADMIN_API_KEY", "").strip()
        provided_admin_key = request.headers.get("X-Admin-Key", "").strip()
        if configured_admin_key and provided_admin_key and secrets.compare_digest(configured_admin_key, provided_admin_key):
            return fn(*args, **kwargs)

        user = get_current_user()
        if not user:
            return jsonify({"success": False, "error": "Authentication required."}), 401
        if user.get("role") != "admin":
            return jsonify({"success": False, "error": "Admin privileges required."}), 403
        return fn(*args, **kwargs)

    return wrapper


# ==================================================
# 8. COMMON FUNCTIONS & UNIFIED RISK ENGINE
# ==================================================

def get_json_dict():
    data = request.get_json(silent=True)
    if isinstance(data, dict):
        return data
    return {}


def get_text(data, *keys):
    for key in keys:
        value = data.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def validate_input(text):
    if not text:
        return False
    if len(text) > 10000:
        return False
    return True


def get_risk_level(score):
    if score >= 70:
        return "High"
    elif score >= 35:
        return "Medium"
    return "Low"


def get_recommendation(level):
    if level == "High":
        return (
            "Avoid clicking suspicious links, sharing "
            "personal information or making payments. "
            "Verify the source independently."
        )
    elif level == "Medium":
        return (
            "Be careful. Verify the source and check "
            "the information before taking action."
        )
    return (
        "No major warning signs were detected by this "
        "basic analysis. Still verify the source."
    )


def matches_phrase(text, phrase):
    pattern = (
        r"\b"
        + r"\s+".join(re.escape(part) for part in phrase.lower().split())
        + r"\b"
    )
    return bool(re.search(pattern, text, re.IGNORECASE))


def score_keywords(text, keyword_weights, reason_prefix):
    score = 0
    reasons = []
    for phrase, points in keyword_weights.items():
        if matches_phrase(text, phrase):
            score += points
            reasons.append(f"{reason_prefix}: {phrase}")
    return score, reasons


def build_analysis_response(
    category,
    score,
    reasons,
    summary,
    persist=True,
):
    score = max(0, min(100, int(score)))
    level = get_risk_level(score)

    result = {
        "success": True,
        "category": category,
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "summary": summary,
        "recommendation": get_recommendation(level),
    }

    if persist:
        save_analysis_history(
            aws_config,
            category=category,
            risk_score=score,
            risk_level=level,
            summary=summary,
            sqlite_saver=save_history,
            logger=app.logger,
        )

        if aws_config.enable_s3_reports:
            upload_analysis_report(
                aws_config,
                result,
                logger=app.logger,
            )

    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint=request.path,
            user=current_user,
            category=category,
            risk_score=score,
            risk_level=level,
            details=summary,
        )

    return jsonify(result)


# ==================================================
# 9. DETECTION MODULES (PRESERVED LOGIC)
# ==================================================

# --- Scam Message Detection ---
SCAM_KEYWORDS = {
    "urgent": 15,
    "immediately": 15,
    "verify your account": 25,
    "account blocked": 25,
    "claim your prize": 25,
    "you won": 20,
    "free gift": 15,
    "limited time": 10,
    "send otp": 30,
    "share otp": 30,
    "bank details": 20,
    "click here": 15,
    "password": 10,
    "lottery": 20,
    "investment guaranteed": 25,
    "double your money": 25,
    "processing fee": 20,
}


def analyze_scam_message(message):
    text = message.lower()
    score, reasons = score_keywords(text, SCAM_KEYWORDS, "Suspicious phrase detected")

    if re.search(r"https?://|www\.", text, re.IGNORECASE):
        score += 15
        reasons.append("Message contains a web link.")

    if re.search(r"\b\d{6}\b", text):
        reasons.append("A six-digit number was detected. Never share an OTP with anyone.")

    if not reasons:
        reasons.append("No major suspicious keywords were detected.")

    return min(score, 100), reasons


# --- Phishing URL Detection ---
DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$",
    re.IGNORECASE,
)

SUSPICIOUS_URL_WORDS = [
    "login",
    "verify",
    "secure",
    "account",
    "update",
    "banking",
    "password",
    "confirm",
]

SHORTENED_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
}


def validate_url(url):
    try:
        if not url or len(url) > 2048:
            return False, "Invalid URL length."
        if any(ord(char) < 32 for char in url):
            return False, "URL contains invalid control characters."
        if any(char.isspace() for char in url) or "\\" in url:
            return False, "URL contains invalid characters."

        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False, "Only HTTP and HTTPS URLs are accepted."
        if not parsed.hostname:
            return False, "URL does not contain a valid hostname."

        hostname = parsed.hostname.lower().rstrip(".")
        if not hostname or len(hostname) > 253:
            return False, "Invalid hostname."

        try:
            port = parsed.port
            if port is not None and not (1 <= port <= 65535):
                return False, "Invalid port number."
        except ValueError:
            return False, "Invalid port number."

        try:
            ipaddress.ip_address(hostname)
            valid_host = True
        except ValueError:
            valid_host = bool(DOMAIN_PATTERN.fullmatch(hostname))

        if not valid_host:
            return False, "Invalid domain name."

        return True, "URL format is valid."
    except (ValueError, TypeError):
        return False, "Unable to validate URL."


def analyze_phishing_url(url):
    valid, validation_message = validate_url(url)
    if not valid:
        return 85, [validation_message]

    parsed = urlsplit(url)
    hostname = parsed.hostname.lower().rstrip(".")
    normalized_host = hostname[4:] if hostname.startswith("www.") else hostname
    lower_url = url.lower()

    score = 0
    reasons = []

    if parsed.scheme.lower() == "http":
        score += 10
        reasons.append("URL does not use HTTPS.")

    if parsed.username is not None or parsed.password is not None:
        score += 25
        reasons.append("URL contains embedded credentials.")

    if re.search(r"\d{4,}", hostname):
        score += 15
        reasons.append("Domain contains a long number sequence.")

    for word in SUSPICIOUS_URL_WORDS:
        if re.search(rf"\b{re.escape(word)}\b", lower_url):
            score += 10
            reasons.append(f"Suspicious URL keyword detected: {word}")

    if normalized_host in SHORTENED_DOMAINS:
        score += 30
        reasons.append("URL uses a shortened link service.")

    if hostname.count("-") >= 2:
        score += 10
        reasons.append("Domain contains multiple hyphens.")

    if len(url) > 100:
        score += 10
        reasons.append("URL is unusually long.")

    if not reasons:
        reasons.append("No major suspicious URL patterns were detected.")

    return min(score, 100), reasons


# --- Fake Job Detection ---
JOB_SCAM_PHRASES = {
    "registration fee": 25,
    "processing fee": 25,
    "pay to get job": 30,
    "guaranteed job": 20,
    "no interview": 15,
    "earn money instantly": 20,
    "work from home and earn": 10,
    "limited vacancies": 10,
    "security deposit": 25,
    "training fee": 20,
    "pay first": 30,
    "selection guaranteed": 20,
}


def analyze_job_offer(job_text):
    text = job_text.lower()
    score, reasons = score_keywords(text, JOB_SCAM_PHRASES, "Suspicious job offer phrase")

    if re.search(r"\b\d{1,3}%\s*(?:guaranteed|return)\b", text):
        score += 20
        reasons.append("Unrealistic guaranteed earning or return claim.")

    if not reasons:
        reasons.append("No major suspicious job offer phrases were detected.")

    return min(score, 100), reasons


# --- Privacy Checker ---
PRIVACY_PATTERNS = {
    "Email Address": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "Indian Mobile Number": re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"),
    "12-Digit ID Number": re.compile(r"(?<!\d)(?:\d{4}[\s-]?){2}\d{4}(?!\d)"),
    "PAN-like Number": re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.IGNORECASE),
    "Bank Account Number": re.compile(
        r"(?:account|a/c|bank\s+account)\s*(?:number|no\.?)?\s*[:\-]?\s*(\d{9,18})",
        re.IGNORECASE,
    ),
}


def analyze_privacy(text):
    findings = []
    for label, pattern in PRIVACY_PATTERNS.items():
        if pattern.search(text):
            findings.append(
                {
                    "type": label,
                    "detected": True,
                    "warning": "Potentially sensitive information found.",
                }
            )
    return findings


# --- Email Threat Analysis ---
EMAIL_SCAM_PHRASES = {
    "verify your account": 20,
    "account suspended": 25,
    "click the link": 15,
    "reset your password": 15,
    "urgent action required": 20,
    "claim your reward": 20,
    "your account will be closed": 25,
    "share your otp": 30,
    "send your password": 30,
    "payment required": 15,
    "you have won": 20,
}


def analyze_email(email_text):
    text = email_text.lower()
    score, reasons = score_keywords(text, EMAIL_SCAM_PHRASES, "Suspicious email phrase")

    if re.search(r"https?://|www\.", text, re.IGNORECASE):
        score += 15
        reasons.append("Email contains a web link.")

    if not reasons:
        reasons.append("No major suspicious email patterns were detected.")

    return min(score, 100), reasons


# --- Cyber Safety Assistant ---
def get_cyber_answer(question):
    text = question.lower()

    if any(word in text for word in ["phishing", "fake link"]):
        return (
            "Phishing is an attempt to steal personal information through fake websites, "
            "emails or messages. Avoid suspicious links and verify website addresses."
        )
    if any(word in text for word in ["otp", "one time password"]):
        return (
            "Never share your OTP with anyone. Banks and legitimate services should not "
            "ask you to reveal your OTP over a call or message."
        )
    if any(word in text for word in ["password", "account security"]):
        return (
            "Use a unique and strong password for every account. Enable two-factor "
            "authentication wherever possible."
        )
    if any(word in text for word in ["scam", "fraud"]):
        return (
            "Do not make payments or share personal details without verification. "
            "Save relevant evidence and report suspected cyber fraud through official channels."
        )
    if any(word in text for word in ["privacy", "personal data"]):
        return (
            "Avoid sharing your phone number, address, passwords, bank details and "
            "identity information publicly."
        )
    if any(word in text for word in ["job", "employment"]):
        return (
            "Verify job offers through the company's official website. Be cautious if "
            "someone asks for money to guarantee a job."
        )

    return (
        "Stay alert online. Use strong passwords, enable two-factor authentication, "
        "avoid unknown links and verify messages before trusting them."
    )


# ==================================================
# 9B. EXTENDED DETECTORS (PHASE 2, PHASE 3, PHASE 4)
# ==================================================

EXTENDED_SHORTENERS = SHORTENED_DOMAINS | {
    "rb.gy",
    "ow.ly",
    "goo.gl",
    "tiny.cc",
    "rebrand.ly",
    "buff.ly",
    "t.ly",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "loan",
    "work", "buzz", "cam", "rest", "zip", "mov", "surf", "icu",
}

FREE_WEBMAIL_DOMAINS = {
    "gmail.com", "yahoo.com", "yahoo.in", "hotmail.com",
    "outlook.com", "rediffmail.com", "protonmail.com", "proton.me",
}

OFFICIAL_BRAND_CATALOG: dict[str, tuple[str, ...]] = {
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "kotak": ("kotak.com",),
    "pnb": ("pnbindia.in",),
    "bankofbaroda": ("bankofbaroda.in",),
    "rbi": ("rbi.org.in",),
    "npci": ("npci.org.in",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "paypal": ("paypal.com",),
    "google": ("google.com", "accounts.google.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
    "apple": ("apple.com", "icloud.com"),
    "uidai": ("uidai.gov.in",),
    "irctc": ("irctc.co.in",),
    "indiapost": ("indiapost.gov.in",),
}

TRUSTED_CANONICAL_DOMAINS: tuple[str, ...] = tuple(
    dict.fromkeys(dom for domains in OFFICIAL_BRAND_CATALOG.values() for dom in domains)
)

URL_EXTRACT_RE = re.compile(r"(?:https?://|www\.)[^\s<>\"'\)\]]+", re.IGNORECASE)
UPI_HANDLE_RE = re.compile(
    r"\b[A-Za-z0-9._-]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|ibl|axl|paytm|upi|apl|icici)\b",
    re.IGNORECASE,
)


def _run_rule_detector(
    text: str,
    rules: list[tuple[str, str, str, int]],
    *,
    category: str,
    summary: str,
    check_links: bool = True,
    check_otp_digits: bool = False,
    check_upi_handle: bool = False,
    recommendations: list[str] | None = None,
    extra_fields: dict[str, Any] | None = None,
):
    """Shared data-driven rule scorer preserving unified NexShield response structure."""
    score = 0
    reasons: list[str] = []
    seen_codes: set[str] = set()

    for code, pattern, message, weight in rules:
        if code not in seen_codes and re.search(pattern, text, re.IGNORECASE):
            seen_codes.add(code)
            score += weight
            reasons.append(message)

    if check_links:
        urls = URL_EXTRACT_RE.findall(text)
        if urls:
            score += 15
            reasons.append("Message contains an external web link; verify domain before opening.")
            for u in urls[:2]:
                normalized_u = u if u.lower().startswith(("http://", "https://")) else f"http://{u}"
                u_score, _ = analyze_phishing_url(normalized_u)
                if u_score >= 40:
                    score += 15
                    reasons.append(f"Embedded link shows phishing/shortener indicators ({u[:50]}).")
                    break

    if check_otp_digits and re.search(r"\b\d{4,6}\b", text) and re.search(r"\b(?:otp|pin|code)\b", text, re.IGNORECASE):
        score += 10
        reasons.append("Contains numeric OTP/PIN reference; never disclose OTPs.")

    if check_upi_handle and UPI_HANDLE_RE.search(text):
        score += 15
        reasons.append("Contains a UPI VPA handle; verify recipient before approving payment.")

    if not reasons:
        reasons.append("No major suspicious patterns were detected by baseline rules (not guaranteed safe).")

    score = min(100, score)
    level = get_risk_level(score)
    result: dict[str, Any] = {
        "success": True,
        "category": category,
        "risk_score": score,
        "risk_level": level,
        "reasons": reasons,
        "summary": summary,
        "recommendation": recommendations or get_recommendation(level),
    }
    if extra_fields:
        result.update(extra_fields)

    save_analysis_history(
        aws_config,
        category=category,
        risk_score=score,
        risk_level=level,
        summary=summary,
        sqlite_saver=save_history,
        logger=app.logger,
    )
    if aws_config.enable_s3_reports:
        upload_analysis_report(aws_config, result, logger=app.logger)

    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint=request.path,
            user=current_user,
            category=category,
            risk_score=score,
            risk_level=level,
            details=summary,
        )
    return jsonify(result)


def _normalize_url_or_domain(raw_input: str) -> str:
    cleaned = raw_input.strip()
    if not cleaned:
        return ""
    if "://" not in cleaned:
        return f"https://{cleaned}"
    return cleaned


def _levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        curr = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(domain: str) -> str:
    return (
        domain.lower()
        .replace("0", "o")
        .replace("1", "i")
        .replace("3", "e")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _find_lookalike_targets(hostname: str) -> list[dict[str, Any]]:
    host = hostname.lower().lstrip("www.")
    matches: list[dict[str, Any]] = []
    if host in TRUSTED_CANONICAL_DOMAINS:
        return matches

    host_norm = _normalize_homoglyphs(host)
    host_base = host.split(".")[0]
    host_norm_base = host_norm.split(".")[0]

    for target in TRUSTED_CANONICAL_DOMAINS:
        target_base = target.split(".")[0]
        if host.endswith(f".{target}"):
            continue
        if host_norm == target and host != target:
            matches.append({"target_domain": target, "match_type": "homoglyph_substitution", "distance": 0})
            continue
        dist_full = _levenshtein_distance(host, target)
        dist_base = _levenshtein_distance(host_norm_base, target_base)
        if 0 < dist_full <= 2:
            matches.append({"target_domain": target, "match_type": "typosquat_edit_distance", "distance": dist_full})
        elif len(target_base) >= 4 and (dist_base <= 1 or (target_base in host_norm and host != target)):
            matches.append({"target_domain": target, "match_type": "brand_substring_or_lookalike", "distance": dist_base})
    return matches[:5]


def _is_ssrf_risk_host(hostname: str) -> bool:
    lower = hostname.lower().strip("[]")
    if lower == "localhost" or lower.endswith((".localhost", ".local", ".internal", ".lan")):
        return True
    try:
        ip = ipaddress.ip_address(lower)
        return not ip.is_global
    except ValueError:
        return False


def _assess_domain_security(raw_url: str, *, mode: str = "website_trust") -> dict[str, Any]:
    normalized = _normalize_url_or_domain(raw_url)
    valid, validation_msg = validate_url(normalized)
    if not valid:
        return {
            "score": 85,
            "reasons": [validation_msg],
            "url_indicators": {"input": raw_url, "ssrf_protected": True, "checked_without_visiting": True},
            "lookalikes": [],
        }

    parsed = urlsplit(normalized)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    base_score, reasons = analyze_phishing_url(normalized)
    reasons = [r for r in reasons if "No major suspicious URL patterns" not in r]
    score = 0 if not reasons else base_score

    if _is_ssrf_risk_host(hostname):
        score = max(score, 90)
        reasons.append("Private, loopback, or internal host rejected by SSRF protection.")

    tld = hostname.split(".")[-1] if "." in hostname else ""
    if tld in SUSPICIOUS_TLDS:
        score += 20
        reasons.append(f"High-abuse top-level domain (.{tld}) detected.")

    lookalikes = _find_lookalike_targets(hostname)
    if lookalikes:
        score += 35
        targets = ", ".join(m["target_domain"] for m in lookalikes[:3])
        reasons.append(f"Domain closely resembles trusted domain(s): {targets}.")

    if mode == "banking":
        banking_brands = ("sbi", "hdfc", "icici", "axis", "kotak", "pnb", "bankofbaroda", "rbi", "npci", "paytm", "phonepe", "paypal")
        matched_bank = None
        for brand in banking_brands:
            official = OFFICIAL_BRAND_CATALOG[brand]
            if brand in _normalize_homoglyphs(hostname) and not any(
                hostname == off or hostname.endswith(f".{off}") for off in official
            ):
                matched_bank = brand.upper()
                break
        if matched_bank:
            score += 40
            reasons.append(f"Possible fake banking website impersonating {matched_bank}.")
        if re.search(r"\b(?:kyc|netbanking|login|verify|ebanking|update-pan)\b", normalized, re.IGNORECASE):
            score += 15
            reasons.append("Banking credential/KYC action keyword in URL.")

    if mode == "short_url":
        norm_host = hostname[4:] if hostname.startswith("www.") else hostname
        is_short = norm_host in EXTENDED_SHORTENERS
        if is_short:
            score = max(score, 55)
            reasons.append(f"Shortened URL service '{norm_host}' hides the true destination.")
        qs = parse_qs(parsed.query)
        redirect_keys = [k for k in qs if k.lower() in {"url", "redirect", "next", "target", "dest", "u", "goto"}]
        if redirect_keys:
            score += 25
            reasons.append(f"Embedded redirect parameter(s) detected: {', '.join(redirect_keys)}.")
            for k in redirect_keys:
                for val in qs[k][:2]:
                    if "http" in val.lower():
                        inner_score, _ = analyze_phishing_url(val)
                        if inner_score >= 35:
                            score += 20
                            reasons.append("Redirect target URL itself triggers phishing indicators.")
                            break

    if not reasons:
        reasons.append("No major suspicious domain/URL indicators detected (still verify independently).")

    return {
        "score": min(100, score),
        "reasons": list(dict.fromkeys(reasons)),
        "url_indicators": {
            "hostname": hostname,
            "scheme": parsed.scheme,
            "tld": tld,
            "ssrf_protected": True,
            "checked_without_visiting": True,
        },
        "lookalikes": lookalikes,
    }


def extract_text_with_optional_aws_ocr(image_b64: str) -> tuple[str, str]:
    """Optionally run AWS Textract OCR if ENABLE_AWS_TEXTRACT=true; otherwise inform gracefully."""
    if not _env_bool("ENABLE_AWS_TEXTRACT", False):
        return "", "OCR skipped (ENABLE_AWS_TEXTRACT=false; Textract is a 3-month AWS trial then paid)."
    try:
        raw_bytes = base64.b64decode(image_b64.split(",")[-1], validate=True)
        import boto3

        client = boto3.client("textract", region_name=aws_config.aws_region)
        resp = client.detect_document_text(Document={"Bytes": raw_bytes})
        lines = [b["Text"] for b in resp.get("Blocks", []) if b.get("BlockType") == "LINE" and b.get("Text")]
        return "\n".join(lines), "Text extracted via AWS Textract."
    except Exception as exc:
        app.logger.warning("AWS Textract OCR unavailable (%s).", type(exc).__name__)
        return "", "AWS Textract unavailable; analyzed provided text only."


# --- Declarative Pattern Libraries (English + Hinglish + INR) ---
DELIVERY_SCAM_RULES = [
    ("courier_brand", r"\b(?:india\s*post|fedex|dhl|bluedart|dtdc|delhivery|ekart|parcel|courier|package|delivery)\b", "Mentions parcel/courier delivery.", 15),
    ("address_lure", r"\b(?:incomplete\s+address|address\s+update|update\s+(?:your\s+)?address|re-?schedule\s+delivery|parcel\s+(?:held|stopped|seized)|customs\s+(?:duty|fee|clearance))\b", "Fake address-update or customs-hold delivery lure.", 35),
    ("redelivery_fee", r"\b(?:pay|fee|charge|rs\.?|inr|₹)\s*\d+\s*(?:for\s+(?:delivery|customs|redelivery))?\b|\b(?:customs|redelivery|warehouse)\s+fee\b", "Requests money/fee for parcel delivery or clearance.", 30),
    ("urgency", r"\b(?:urgent|today|within\s+\d+\s*(?:hours?|hrs?)|returned\s+to\s+sender|cancelled)\b", "Artificial delivery deadline urgency.", 15),
]

SMS_FRAUD_RULES = [
    ("kyc_sim", r"\b(?:kyc|pan\s*card|aadhaar|sim\s*(?:card)?|electricity|power|fastag)\b.{0,45}\b(?:update|blocked|suspended|deactivated|disconnected|expired)\b", "Fake KYC/SIM/utility disconnection threat in SMS.", 35),
    ("otp_pin", r"\b(?:share|send|enter|batao|bhejo)\b.{0,30}\b(?:otp|pin|mpin|cvv|password)\b", "Requests sensitive OTP or PIN.", 35),
    ("urgency", r"\b(?:urgent|immediately|aaj|tonight|within\s+24\s*hours?|last\s+warning)\b", "Urgent panic-inducing SMS wording.", 20),
    ("bank_spoof", r"\b(?:sbi|hdfc|icici|axis|rbi|trai|paytm|bank\s+account)\b", "References bank or telecom regulator.", 15),
]

WHATSAPP_FRAUD_RULES = [
    ("reward_cashback", r"\b(?:cashback|congratulations|prize|lottery|gift|won|reward|bonus)\b", "Unsolicited prize or cashback lure on WhatsApp.", 25),
    ("task_scam", r"\b(?:like\s+(?:youtube|instagram)\s+videos?|rate\s+(?:apps?|hotels?)|daily\s+task|telegram\s+hr|part[-\s]?time\s+earn)\b", "Known WhatsApp/Telegram prepaid task-scam pattern.", 35),
    ("remote_app", r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|screen\s*share)\b", "Asks to install remote screen-sharing app.", 35),
    ("payment_lure", r"\b(?:scan\s+qr|upi\s+pin|pay\s+(?:rs\.?|₹)\s*\d+|send\s+money|processing\s+fee)\b", "Suspicious payment or QR scan demand.", 25),
]

LOTTERY_SCAM_RULES = [
    ("prize_claim", r"\b(?:lottery|jackpot|lucky\s+draw|kbc|kaun\s+banega|bumper\s+prize|you\s+(?:have\s+)?won|jeet\s+gaye)\b", "Fake lottery or prize-winning claim.", 35),
    ("big_amount", r"(?:₹|rs\.?|inr|\$)\s*\d[\d,]*(?:\s*(?:lakh|crore|million|k))?\b", "Mentions large cash prize amount.", 20),
    ("claim_fee", r"\b(?:claim\s+fee|processing\s+fee|tax|gst|registration\s+fee|charge|pay\s+first|pehle\s+pay)\b", "Demands advance fee/tax to release lottery prize.", 35),
]

OTP_SCAM_RULES = [
    ("otp_request", r"\b(?:otp|one\s*time\s*password)\b.{0,40}\b(?:share|send|tell|provide|batao|bhejo|do|dena|milega|verify|claim|refund|reward)\b|\b(?:share|send|tell|batao|bhejo|maang)\b.{0,30}\b(?:otp|pin)\b", "Explicitly asks user to reveal or send an OTP.", 45),
    ("otp_lure", r"\b(?:reward|cashback|refund|kyc|prize|gift|account\s+unblock)\b", "Combines OTP request with reward, refund, or KYC lure.", 25),
    ("urgency", r"\b(?:urgent|fast|jaldi|abhi|immediately|expire)\b", "Pressures victim to share OTP quickly.", 15),
]

CUSTOMER_CARE_RULES = [
    ("support_claim", r"\b(?:customer\s*care|helpline|support\s+team|toll[-\s]?free|refund\s+desk|complaint\s+number)\b", "Claims to be customer support or helpline.", 20),
    ("remote_access", r"\b(?:anydesk|teamviewer|quicksupport|rustdesk|apk|download\s+app|screen\s*share)\b", "Instructs user to install remote-access software or APK.", 40),
    ("otp_or_upi", r"\b(?:otp|upi\s*pin|cvv|card\s+number|qr\s+code|1\s*rupee|₹\s*1)\b", "Requests OTP, PIN, QR scan, or 'verification' ₹1 transfer.", 35),
]

INVESTMENT_SCAM_RULES = [
    ("multiply_money", r"\b(?:double\s+your\s+money|guaranteed\s+(?:return|profit|income)|100%\s*profit|risk[-\s]?free\s+trading)\b|(?:₹|rs\.?)\s*\d[\d,]*\s*(?:ko|to|into)\s*(?:₹|rs\.?)?\s*\d[\d,]*\s*(?:banao|banaye|turn|convert)?", "Promises unrealistic guaranteed or multiplied investment returns.", 40),
    ("channel_lure", r"\b(?:telegram\s+(?:vip|signal|channel)|whatsapp\s+trading|crypto\s+mining|forex\s+signal|ponzi|mlm)\b", "Promotes unverified Telegram/WhatsApp trading or crypto scheme.", 25),
    ("withdrawal_fee", r"\b(?:deposit|minimum\s+investment|tax\s+to\s+withdraw|withdrawal\s+fee|unlock\s+profit)\b", "Requires deposit or fee to join or unlock profits.", 25),
]

LOAN_SCAM_RULES = [
    ("upfront_fee", r"\b(?:loan\s+se\s+pehle|before\s+(?:loan|disbursal)|processing\s+fee|file\s+charge|gst\s+fee|insurance\s+fee|noc\s+fee|verification\s+fee)\b", "Demands upfront fee before loan disbursement.", 40),
    ("fee_amount", r"(?:₹|rs\.?|inr)\s*\d[\d,]*\s*(?:fee|charge|deposit|pay)\b|\bpay\s*(?:₹|rs\.?|inr)?\s*\d[\d,]*\b", "Specifies an upfront fee amount for a loan.", 25),
    ("no_check", r"\b(?:no\s+cibil|without\s+documents|instant\s+approval\s+100%|guaranteed\s+loan|5\s+minute\s+loan)\b", "Promises guaranteed instant loan with zero credit checks.", 25),
]

REFUND_SCAM_RULES = [
    ("refund_lure", r"\b(?:refund|cashback|excess\s+payment|failed\s+transaction\s+return|money\s+back)\b", "Mentions a refund or failed transaction return.", 20),
    ("otp_pin_qr", r"\b(?:otp|upi\s*pin|mpin|scan\s+qr|collect\s+request|approve\s+request|enter\s+pin)\b", "Asks for OTP, UPI PIN, QR scan, or collect approval to receive a refund.", 45),
    ("urgency", r"\b(?:expire|within\s+\d+\s*(?:mins?|hours?)|urgent|abhi|immediately)\b", "Creates artificial urgency around refund expiry.", 15),
]

UPI_FRAUD_RULES = [
    ("pin_to_receive", r"\b(?:upi\s*pin|mpin|enter\s+pin)\b.{0,35}\b(?:receive|get|claim|refund|cashback|reward|milega)\b|\b(?:scan\s+qr|qr\s+code|collect\s+request)\b.{0,35}\b(?:receive|get|prize|reward|refund)\b", "Classic UPI trap: asks to enter UPI PIN or scan QR to receive money.", 45),
    ("advance_reward", r"\b(?:advance\s+payment|pay\s+first|pehle\s+pay|processing\s+charge|small\s+fee)\b.{0,40}\b(?:reward|prize|cashback|gift|upi)\b|\b(?:reward|cashback)\b.{0,35}\b(?:advance|pay|fee)\b", "Requests advance UPI payment in exchange for a reward.", 35),
    ("upi_terms", r"\b(?:gpay|phonepe|paytm|bhim|upi|collect\s+request|vpa)\b", "References UPI payment apps or collect requests.", 15),
]

INTERNSHIP_SCAM_RULES = [
    ("reg_fee", r"\b(?:registration\s+fee|training\s+fee|certificate\s+fee|security\s+deposit|processing\s+fee|joining\s+fee)\b|(?:₹|rs\.?)\s*\d+\s*(?:internship|registration|fee)\b", "Demands registration, training, or certificate fee for an internship.", 40),
    ("no_interview", r"\b(?:no\s+interview|without\s+interview|direct\s+selection|100%\s+guaranteed|stipend\s+(?:₹|rs\.?)\s*\d{4,}\s*(?:weekly|daily))\b", "Unrealistic direct selection or excessive stipend promise.", 25),
    ("informal_hr", r"\b(?:whatsapp\s+only|telegram\s+hr|send\s+aadhaar|pan\s*card|bank\s+details)\b", "Informal WhatsApp/Telegram contact or premature ID/bank document demand.", 25),
]

OFFER_LETTER_RULES = [
    ("payment_demand", r"\b(?:pay|deposit|fee|charges?|refundable\s+deposit|laptop\s+deposit|document\s+verification\s+fee|visa\s+fee|training\s+fee)\b", "Offer letter demands money or security deposit from candidate.", 45),
    ("unrealistic", r"\b(?:no\s+interview|direct\s+joining|100%\s+job|earn\s+(?:₹|rs\.?)\s*\d+\s*(?:daily|per\s+day))\b", "Unrealistic no-interview offer or daily income promise.", 25),
    ("free_mail", r"@(?:gmail|yahoo|hotmail|outlook|rediffmail)\.(?:com|in)\b", "Offer letter uses a free personal email address instead of company domain.", 20),
    ("sensitive_docs", r"\b(?:aadhaar|pan\s*card|bank\s+account|otp|passbook)\b", "Requests sensitive KYC/banking documents prematurely.", 15),
]

SCHOLARSHIP_SCAM_RULES = [
    ("claim_fee", r"\b(?:fee|charge|processing|registration|gst|deposit|pay\s+(?:₹|rs\.?)\s*\d+)\b.{0,40}\b(?:scholarship|grant|stipend|claim)\b|\b(?:scholarship|grant)\b.{0,40}\b(?:fee|charge|pay|deposit)\b", "Scholarship offer demands a claim, registration, or processing fee.", 45),
    ("otp_bank", r"\b(?:otp|upi\s*pin|bank\s+pin|cvv|share\s+bank)\b", "Requests OTP, PIN, or banking secrets for scholarship.", 35),
    ("urgency", r"\b(?:last\s+date\s+today|urgent|claim\s+now|selected\s+automatically)\b", "Artificial urgency or unsolicited 'selected automatically' claim.", 15),
]

ADMISSION_SCAM_RULES = [
    ("advance_seat", r"\b(?:guaranteed\s+admission|confirmed\s+seat|direct\s+admission|backdoor\s+seat|management\s+quota)\b.{0,45}\b(?:advance|payment|fee|cash|pay|booking|token)\b|\b(?:advance\s+payment|token\s+amount|booking\s+fee)\b.{0,40}\b(?:admission|seat|college|mbbs|btech)\b", "Promises guaranteed college admission in exchange for advance payment.", 45),
    ("bypass_exam", r"\b(?:without\s+(?:entrance|exam|neet|jee|merit)|100%\s+admission\s+guarantee)\b", "Claims admission without official merit/entrance process.", 30),
    ("urgency", r"\b(?:last\s+seat|pay\s+today|limited\s+quota)\b", "Pressures student/parent to pay immediately.", 15),
]

COURSE_SCAM_RULES = [
    ("placement_guarantee", r"\b(?:100%\s+(?:job|placement)\s+guarantee|guaranteed\s+(?:job|placement|package)|money\s+back\s+if\s+no\s+job)\b", "Makes unrealistic 100% job/placement guarantee for an online course.", 35),
    ("easy_salary", r"\b(?:earn\s+(?:₹|rs\.?)\s*\d[\d,]*(?:\s*lakh)?\s*(?:per\s+month|immediately)|zero\s+skills\s+needed)\b", "Exaggerated post-course salary promise.", 25),
    ("seat_urgency", r"\b(?:enroll\s+in\s+\d+\s*(?:mins?|hours?)|offer\s+ends\s+tonight|pay\s+(?:₹|rs\.?)\s*\d+\s*now\s+to\s+lock)\b", "High-pressure countdown or seat-lock payment urgency.", 20),
]

TRAINING_INSTITUTE_RULES = [
    ("fake_placement", r"\b(?:100%\s+placement|guaranteed\s+mnc\s+job|fake\s+experience\s+letter|proxy\s+interview|backdoor\s+job)\b", "Offers fake experience letters, proxy interviews, or guaranteed MNC placement.", 45),
    ("deposit_fee", r"\b(?:security\s+deposit|refundable\s+fee|registration\s+fee|training\s+bond)\b", "Demands security deposit or registration fee for placement training.", 30),
    ("free_mail", r"@(?:gmail|yahoo|hotmail|outlook)\.(?:com|in)\b", "Training institute uses a free webmail address.", 15),
]

PLACEMENT_SCAM_RULES = [
    ("job_guarantee_fee", r"\b(?:job\s+guarantee|placement\s+guarantee|confirmed\s+job|offer\s+letter)\b.{0,40}\b(?:₹|rs\.?|fee|pay|deposit|charge)\b|(?:₹|rs\.?)\s*\d[\d,]*\s*(?:for|ke\s+liye)\s*(?:job|placement)\b", "Demands money/fee for guaranteed job placement.", 45),
    ("bypass_hiring", r"\b(?:without\s+interview|direct\s+mnc\s+joining|hr\s+setting|backdoor\s+entry)\b", "Claims backdoor or no-interview corporate placement.", 30),
    ("sensitive_docs", r"\b(?:aadhaar|pan|bank\s+details|otp)\b", "Asks for sensitive documents or OTP.", 15),
]

FREELANCING_SCAM_RULES = [
    ("deposit_task", r"\b(?:data\s+entry|typing\s+job|form\s+filling|captcha\s+work|copy\s+paste|freelance)\b.{0,45}\b(?:deposit|registration\s+fee|security\s+money|kit\s+charge|pay\s+first|software\s+fee)\b", "Freelance/data-entry offer demands upfront security deposit or fee.", 45),
    ("prepaid_task", r"\b(?:prepaid\s+task|recharge\s+wallet|telegram\s+task|like\s+and\s+earn|earn\s+(?:₹|rs\.?)\s*\d{4,}\s*daily)\b", "Prepaid task scam or unrealistic daily freelance earning claim.", 35),
    ("penalty_threat", r"\b(?:legal\s+notice|accuracy\s+penalty|court\s+case\s+if\s+incomplete)\b", "Threatens legal penalty to extort money from freelancers.", 25),
]


def _build_scam_recovery_guidance(incident_text: str, amount: str = "") -> dict[str, Any]:
    lower = incident_text.lower()
    detected_types: list[str] = []
    steps: list[str] = []

    if any(k in lower for k in ("upi", "paytm", "gpay", "phonepe", "bank", "transfer", "paid", "debited", "card", "₹", "rs")):
        detected_types.append("Financial / UPI / Bank Fraud")
        steps.extend([
            "Call India's National Cyber Crime Helpline 1930 immediately (or report at https://cybercrime.gov.in) within the golden hour to freeze the fraudster's account.",
            "Contact your bank/UPI app support immediately to block your card/UPI ID and log a fraud dispute with the UTR / Transaction Reference Number.",
        ])
    if any(k in lower for k in ("otp", "password", "pin", "cvv", "login", "phishing", "link")):
        detected_types.append("Credential / OTP Compromise")
        steps.extend([
            "Change passwords on your email, banking, and social accounts immediately from a clean device and enable app-based 2FA/MFA.",
            "Revoke all active login sessions and check email forwarding rules for unauthorized changes.",
        ])
    if any(k in lower for k in ("anydesk", "teamviewer", "quicksupport", "apk", "remote", "app")):
        detected_types.append("Remote Access / Malicious App")
        steps.extend([
            "Disconnect the device from Wi-Fi/mobile data immediately and uninstall AnyDesk, TeamViewer, QuickSupport, or unknown APK apps.",
            "Run a reputable mobile/antivirus security scan before logging back into banking apps.",
        ])
    if any(k in lower for k in ("job", "internship", "telegram", "task", "investment", "loan")):
        detected_types.append("Job / Task / Financial Scam")
        steps.append("Stop all further payments immediately—scammers ask for repeated 'tax/unlock/verification' fees and never refund.")

    if not detected_types:
        detected_types.append("General Cyber Incident")
        steps.append("Stop communicating with the suspected scammer, do not send money or OTPs, and verify through official channels.")

    steps.append("Preserve evidence: take screenshots of chats, phone numbers, URLs, UPI IDs, bank SMS alerts, and transaction IDs for police/cybercell filing.")

    return {
        "success": True,
        "category": "Smart Scam Recovery Assistant",
        "incident_types_detected": detected_types,
        "amount_mentioned": amount or None,
        "immediate_priority": "Act within the first 1-2 hours for highest chance of fund hold/recovery.",
        "recovery_steps": list(dict.fromkeys(steps)),
        "official_helplines": {
            "india_cyber_helpline": "1930",
            "india_portal": "https://cybercrime.gov.in",
            "chakshu_suspected_fraud_report": "https://sancharsaathi.gov.in/sfc/",
        },
    }


def _verify_recruiter(email: str, company: str, phone: str, text: str) -> dict[str, Any]:
    score = 0
    checks: list[dict[str, str]] = []
    reasons: list[str] = []

    if email:
        domain = email.rsplit("@", 1)[-1].lower() if "@" in email else ""
        if domain in FREE_WEBMAIL_DOMAINS:
            score += 40
            reasons.append(f"Recruiter uses free webmail (@{domain}) instead of an official corporate domain.")
            checks.append({"check": "Corporate Email Domain", "status": "Warning", "detail": f"@{domain} is a public webmail provider."})
        elif domain:
            checks.append({"check": "Corporate Email Domain", "status": "Verification Needed", "detail": f"Verify @{domain} matches {company or 'the official company'} careers page."})
            if company:
                comp_slug = re.sub(r"[^a-z0-9]", "", company.lower())
                dom_slug = re.sub(r"[^a-z0-9]", "", domain.split(".")[0])
                if comp_slug and dom_slug and comp_slug not in dom_slug and dom_slug not in comp_slug:
                    score += 30
                    reasons.append(f"Email domain '@{domain}' does not clearly match company name '{company}'.")
    else:
        score += 20
        reasons.append("No official recruiter email address provided.")
        checks.append({"check": "Official Email", "status": "Missing", "detail": "Request an email from the company's official domain."})

    combined = f"{email} {company} {phone} {text}".lower()
    if re.search(r"\b(?:fee|deposit|pay|₹|rs\.?)\b", combined):
        score += 40
        reasons.append("Mentions payment or fee—legitimate recruiters do not charge candidates.")
    if re.search(r"\b(?:telegram|whatsapp\s+only)\b", combined):
        score += 20
        reasons.append("Relies on Telegram/WhatsApp-only communication.")

    if not reasons:
        reasons.append("No obvious recruiter red flags in provided text; confirm identity on official company LinkedIn/website.")

    score = min(100, score)
    level = get_risk_level(score)
    return {
        "success": True,
        "category": "Recruiter Verification",
        "risk_score": score,
        "risk_level": level,
        "verification_status": "High Risk — Likely Fake Recruiter" if score >= 61 else ("Verification Needed" if score >= 20 else "Basic Checks Passed — Verify Independently"),
        "reasons": reasons,
        "verification_checks": checks,
        "summary": "Recruiter verification report generated.",
        "recommendation": "Confirm the recruiter's role on the company's official LinkedIn page and verify the job ID on the official careers portal.",
    }


def _verify_certificate(cert_id: str, issuer: str, url: str, text: str) -> dict[str, Any]:
    score = 0
    reasons: list[str] = []
    checklist: list[str] = [
        "Verify the Certificate ID directly on the issuing organization's official domain (never via a link in a forwarded PDF/message).",
        "Confirm the issuing website uses HTTPS and matches the organization's authentic domain.",
    ]

    if not cert_id:
        score += 25
        reasons.append("No Certificate ID / serial number provided for verification.")
    elif len(cert_id) < 5:
        score += 20
        reasons.append("Certificate ID appears unusually short or non-standard.")

    if url:
        domain_eval = _assess_domain_security(url, mode="website_trust")
        if domain_eval["score"] >= 35:
            score += min(50, domain_eval["score"])
            reasons.extend(domain_eval["reasons"])

    combined = f"{issuer} {text}".lower()
    if re.search(r"\b(?:pay|fee|₹|rs\.?)\s*\d+\s*(?:for\s+certificate|to\s+unlock)\b", combined):
        score += 35
        reasons.append("Demands payment to issue or verify a certificate.")
    if re.search(r"\b(?:100%\s+job\s+guarantee|government\s+approved\s+guaranteed)\b", combined):
        score += 20
        reasons.append("Contains exaggerated placement or accreditation claims.")

    if not reasons:
        reasons.append("Format check complete; external issuer registry confirmation is still required.")

    score = min(100, score)
    level = get_risk_level(score)
    return {
        "success": True,
        "category": "Certificate Verification Assistant",
        "risk_score": score,
        "risk_level": level,
        "verification_status": "Suspicious Certificate Details" if score >= 60 else "Verification Required on Official Issuer Portal",
        "reasons": list(dict.fromkeys(reasons)),
        "verification_checklist": checklist,
        "summary": "Certificate verification guidance generated.",
        "recommendation": "Do not trust certificates solely on QR codes or logos; verify the certificate ID on the official issuer portal.",
    }


# ==================================================
# 10. AUTHENTICATION & ACTIVITY API ROUTES
# ==================================================

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


@app.route("/api/auth/register", methods=["POST"])
def auth_register():
    data = get_json_dict()
    username = get_text(data, "username")
    email = get_text(data, "email")
    password = data.get("password") if isinstance(data.get("password"), str) else ""

    if not USERNAME_RE.fullmatch(username):
        return jsonify({"success": False, "error": "Username must be 3-32 characters (letters, digits, _, ., -)."}), 400
    if not EMAIL_RE.fullmatch(email):
        return jsonify({"success": False, "error": "Please provide a valid email address."}), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify({"success": False, "error": "Password must be between 8 and 128 characters."}), 400

    try:
        user = create_user_account(username, email, password, role="user")
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 409

    token = issue_auth_token(user)
    record_user_activity(
        action_type="REGISTER",
        endpoint="/api/auth/register",
        user=user,
        details="New user registered.",
    )
    resp = make_response(
        jsonify(
            {
                "success": True,
                "message": "Registration successful.",
                "token": token,
                "user": _sanitize_user_dict(user),
            }
        ),
        201,
    )
    resp.set_cookie(AUTH_COOKIE_NAME, token, httponly=True, samesite="Lax", max_age=TOKEN_TTL_SECONDS)
    return resp


@app.route("/api/auth/bootstrap-admin", methods=["POST"])
def auth_bootstrap_admin():
    """Create an admin account only if no admin exists yet OR valid ADMIN_BOOTSTRAP_KEY is provided."""
    data = get_json_dict()
    username = get_text(data, "username")
    email = get_text(data, "email")
    password = data.get("password") if isinstance(data.get("password"), str) else ""
    bootstrap_key = get_text(data, "bootstrap_key")

    admin_count = _count_admins()
    expected_key = os.getenv("ADMIN_BOOTSTRAP_KEY", "").strip()
    if admin_count > 0:
        if not (expected_key and bootstrap_key and secrets.compare_digest(expected_key, bootstrap_key)):
            return jsonify({"success": False, "error": "Admin account already exists."}), 403

    if not USERNAME_RE.fullmatch(username):
        return jsonify({"success": False, "error": "Invalid username format."}), 400
    if not EMAIL_RE.fullmatch(email):
        return jsonify({"success": False, "error": "Invalid email format."}), 400
    if len(password) < 8:
        return jsonify({"success": False, "error": "Password must be at least 8 characters."}), 400

    try:
        admin_user = create_user_account(username, email, password, role="admin")
    except ValueError as exc:
        return jsonify({"success": False, "error": str(exc)}), 409

    token = issue_auth_token(admin_user)
    record_user_activity(
        action_type="ADMIN_BOOTSTRAP",
        endpoint="/api/auth/bootstrap-admin",
        user=admin_user,
        details="Admin supervision account initialized.",
    )
    resp = make_response(
        jsonify(
            {
                "success": True,
                "message": "Admin account created.",
                "token": token,
                "user": _sanitize_user_dict(admin_user),
            }
        ),
        201,
    )
    resp.set_cookie(AUTH_COOKIE_NAME, token, httponly=True, samesite="Lax", max_age=TOKEN_TTL_SECONDS)
    return resp


@app.route("/api/auth/login", methods=["POST"])
def auth_login():
    data = get_json_dict()
    identifier = get_text(data, "username", "email", "identifier")
    password = data.get("password") if isinstance(data.get("password"), str) else ""

    if not identifier or not password:
        return jsonify({"success": False, "error": "Username/email and password are required."}), 400

    user = _find_user(identifier)
    if not user or not check_password_hash(str(user.get("password_hash", "")), password):
        record_user_activity(
            action_type="LOGIN_FAILED",
            endpoint="/api/auth/login",
            user=None,
            details=f"Failed login attempt for '{identifier[:32]}'.",
        )
        return jsonify({"success": False, "error": "Invalid credentials."}), 401

    if not user.get("is_active", 1):
        return jsonify({"success": False, "error": "Account is deactivated."}), 403

    last_login_at = update_user_last_login(user)
    user["last_login_at"] = last_login_at
    token = issue_auth_token(user)

    record_user_activity(
        action_type="LOGIN",
        endpoint="/api/auth/login",
        user=user,
        details=f"User signed in (role={user.get('role', 'user')}).",
    )

    resp = make_response(
        jsonify(
            {
                "success": True,
                "message": "Login successful.",
                "token": token,
                "user": _sanitize_user_dict(user),
            }
        ),
        200,
    )
    resp.set_cookie(AUTH_COOKIE_NAME, token, httponly=True, samesite="Lax", max_age=TOKEN_TTL_SECONDS)
    return resp


@app.route("/api/auth/logout", methods=["POST"])
def auth_logout():
    user = get_current_user()
    if user:
        record_user_activity(
            action_type="LOGOUT",
            endpoint="/api/auth/logout",
            user=user,
            details="User signed out.",
        )
    resp = make_response(jsonify({"success": True, "message": "Logged out successfully."}), 200)
    resp.delete_cookie(AUTH_COOKIE_NAME)
    return resp


@app.route("/api/auth/admin-status", methods=["GET"])
def auth_admin_status():
    return jsonify({"success": True, "admin_exists": _count_admins() > 0})


@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    user = get_current_user()
    if not user:
        return jsonify({"success": False, "error": "Not authenticated."}), 401
    recent = fetch_activities(limit=20, username=user["username"])
    return jsonify(
        {
            "success": True,
            "user": _sanitize_user_dict(user),
            "recent_activity": recent,
        }
    )


@app.route("/api/my-activity", methods=["GET"])
def my_activity():
    user = get_current_user()
    if not user:
        return jsonify({"success": False, "error": "Authentication required."}), 401
    activities = fetch_activities(limit=50, username=user["username"])
    return jsonify(
        {
            "success": True,
            "username": user["username"],
            "total_records": len(activities),
            "activities": activities,
        }
    )


# ==================================================
# 11. ADMIN SUPERVISION DASHBOARD (API + LIVE PAGE)
# ==================================================

def _build_admin_dashboard_payload() -> dict[str, Any]:
    users = fetch_all_users_with_stats()
    activities = fetch_activities(limit=150)
    history, active_backend = fetch_analysis_history(
        aws_config,
        sqlite_fetcher=fetch_sqlite_history,
        limit=100,
        logger=app.logger,
    )
    recent_logins = [a for a in activities if a.get("action_type") in {"LOGIN", "LOGIN_FAILED"}][:30]
    high_risk_alerts = [h for h in history if h.get("risk_level") == "High"]

    return {
        "success": True,
        "summary": {
            "total_users": len(users),
            "total_logins": sum(1 for a in activities if a.get("action_type") == "LOGIN"),
            "total_activities": len(activities),
            "total_analyses": len(history),
            "high_risk_alerts": len(high_risk_alerts),
            "storage_backend": active_backend,
        },
        "recent_logins": recent_logins,
        "recent_activities": activities[:50],
        "users": users,
    }


@app.route("/api/admin/dashboard", methods=["GET"])
@admin_required
def admin_dashboard_api():
    return jsonify(_build_admin_dashboard_payload())


@app.route("/api/admin/users", methods=["GET"])
@admin_required
def admin_users_api():
    users = fetch_all_users_with_stats()
    return jsonify({"success": True, "total_users": len(users), "users": users})


@app.route("/api/admin/activities", methods=["GET"])
@admin_required
def admin_activities_api():
    username = request.args.get("username")
    raw_limit = request.args.get("limit", "100")
    try:
        limit = int(raw_limit)
    except ValueError:
        return jsonify({"success": False, "error": "Invalid limit parameter."}), 400
    activities = fetch_activities(limit=limit, username=username)
    return jsonify({"success": True, "total_records": len(activities), "activities": activities})


ADMIN_DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>NexShield — Admin Supervision Dashboard</title>
  <style>
    :root {
      --bg: #0b1120; --card: #111827; --border: #1f2937;
      --text: #e5e7eb; --muted: #9ca3af; --accent: #38bdf8;
      --high: #ef4444; --med: #f59e0b; --low: #10b981;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
    .container { max-width: 1200px; margin: 0 auto; }
    header { display: flex; justify-content: space-between; align-items: center; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 1.5rem; color: var(--accent); }
    .subtitle { color: var(--muted); font-size: 0.9rem; margin-top: 4px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }
    .metric-label { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: .04em; }
    .metric-val { font-size: 1.75rem; font-weight: 700; margin-top: 6px; }
    table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
    th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; }
    .badge { padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 600; display: inline-block; }
    .badge-High, .badge-LOGIN_FAILED { background: rgba(239,68,68,.18); color: #fca5a5; }
    .badge-Medium { background: rgba(245,158,11,.18); color: #fcd34d; }
    .badge-Low, .badge-LOGIN { background: rgba(16,185,129,.18); color: #6ee7b7; }
    .badge-ANALYSIS, .badge-REGISTER, .badge-LOGOUT { background: rgba(56,189,248,.18); color: #7dd3fc; }
    .row { display: grid; grid-template-columns: 1fr; gap: 20px; margin-bottom: 20px; }
    input, button { padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: #0f172a; color: var(--text); }
    button { background: var(--accent); color: #0b1120; font-weight: 600; cursor: pointer; border: none; }
    button.secondary { background: #1f2937; color: var(--text); }
    .auth-box { max-width: 440px; margin: 60px auto; }
    .stack { display: flex; flex-direction: column; gap: 10px; }
    .error { color: #fca5a5; font-size: 0.88rem; min-height: 1.2em; }
    .toolbar { display: flex; gap: 10px; align-items: center; }
  </style>
</head>
<body>
  <div class="container">
    {% if not is_admin %}
      <div class="card auth-box">
        <h1>NexShield Supervision</h1>
        <p class="subtitle">Sign in with an Admin account to monitor user logins and activity.</p>
        <form id="loginForm" class="stack">
          <input id="username" placeholder="Admin username or email" required />
          <input id="password" type="password" placeholder="Password" required />
          <button type="submit">Sign In to Admin Dashboard</button>
          <div id="authError" class="error"></div>
        </form>
        {% if admin_count == 0 %}
          <hr style="border-color: var(--border); margin: 18px 0;" />
          <p class="subtitle">No admin exists yet. Initialize the first admin account:</p>
          <form id="bootstrapForm" class="stack">
            <input id="bUser" placeholder="New admin username" required />
            <input id="bEmail" type="email" placeholder="Admin email" required />
            <input id="bPass" type="password" placeholder="Password (min 8 chars)" required />
            <button type="submit" class="secondary">Create Initial Admin</button>
          </form>
        {% endif %}
      </div>
      <script>
        document.getElementById('loginForm').addEventListener('submit', async (e) => {
          e.preventDefault();
          const res = await fetch('/api/auth/login', {
            method: 'POST',
            headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({
              username: document.getElementById('username').value,
              password: document.getElementById('password').value
            })
          });
          const data = await res.json();
          if (res.ok && data.user && data.user.role === 'admin') {
            location.reload();
          } else if (res.ok) {
            document.getElementById('authError').textContent = 'Signed in user does not have admin privileges.';
          } else {
            document.getElementById('authError').textContent = data.error || 'Login failed.';
          }
        });
        const bf = document.getElementById('bootstrapForm');
        if (bf) {
          bf.addEventListener('submit', async (e) => {
            e.preventDefault();
            const res = await fetch('/api/auth/bootstrap-admin', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({
                username: document.getElementById('bUser').value,
                email: document.getElementById('bEmail').value,
                password: document.getElementById('bPass').value
              })
            });
            const data = await res.json();
            if (res.ok) location.reload();
            else document.getElementById('authError').textContent = data.error || 'Setup failed.';
          });
        }
      </script>
    {% else %}
      <header>
        <div>
          <h1>NexShield — Admin Supervision Dashboard</h1>
          <div class="subtitle">Signed in as <strong>{{ admin_username }}</strong> &middot; Auto-refresh every 5s &middot; Last updated: <span id="lastUpdated">just now</span></div>
        </div>
        <div class="toolbar">
          <button class="secondary" onclick="refreshDashboard()">Refresh Now</button>
          <button class="secondary" onclick="logoutAdmin()">Sign Out</button>
        </div>
      </header>

      <div class="grid">
        <div class="card"><div class="metric-label">Registered Users</div><div class="metric-val" id="mUsers">-</div></div>
        <div class="card"><div class="metric-label">Total Logins</div><div class="metric-val" id="mLogins">-</div></div>
        <div class="card"><div class="metric-label">Logged Activities</div><div class="metric-val" id="mActs">-</div></div>
        <div class="card"><div class="metric-label">Threat Analyses</div><div class="metric-val" id="mScans">-</div></div>
        <div class="card"><div class="metric-label">High-Risk Alerts</div><div class="metric-val" id="mHigh" style="color:var(--high)">-</div></div>
        <div class="card"><div class="metric-label">Storage Backend</div><div class="metric-val" id="mBackend" style="font-size:1.1rem">-</div></div>
      </div>

      <div class="row">
        <div class="card">
          <h3 style="margin-top:0">Live Login & Activity Supervision Feed</h3>
          <table>
            <thead>
              <tr><th>Time (UTC)</th><th>User</th><th>Action</th><th>Endpoint / Category</th><th>Risk</th><th>IP</th><th>Details</th></tr>
            </thead>
            <tbody id="activityRows"></tbody>
          </table>
        </div>

        <div class="card">
          <h3 style="margin-top:0">Registered Users</h3>
          <table>
            <thead>
              <tr><th>Username</th><th>Email</th><th>Role</th><th>Last Login</th><th>Activities</th></tr>
            </thead>
            <tbody id="userRows"></tbody>
          </table>
        </div>
      </div>

      <script>
        function esc(v) {
          return String(v ?? '').replace(/[&<>"']/g, s => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[s]));
        }
        async function refreshDashboard() {
          const res = await fetch('/api/admin/dashboard');
          if (!res.ok) return;
          const data = await res.json();
          const s = data.summary || {};
          document.getElementById('mUsers').textContent = s.total_users ?? 0;
          document.getElementById('mLogins').textContent = s.total_logins ?? 0;
          document.getElementById('mActs').textContent = s.total_activities ?? 0;
          document.getElementById('mScans').textContent = s.total_analyses ?? 0;
          document.getElementById('mHigh').textContent = s.high_risk_alerts ?? 0;
          document.getElementById('mBackend').textContent = (s.storage_backend || 'sqlite').toUpperCase();
          document.getElementById('lastUpdated').textContent = new Date().toLocaleTimeString();

          document.getElementById('activityRows').innerHTML = (data.recent_activities || []).map(a => `
            <tr>
              <td>${esc((a.created_at || '').slice(0, 19).replace('T', ' '))}</td>
              <td><strong>${esc(a.username)}</strong></td>
              <td><span class="badge badge-${esc(a.action_type)}">${esc(a.action_type)}</span></td>
              <td>${esc(a.category || a.endpoint)}</td>
              <td>${a.risk_level ? `<span class="badge badge-${esc(a.risk_level)}">${esc(a.risk_level)} (${esc(a.risk_score)})</span>` : '-'}</td>
              <td>${esc(a.ip_address)}</td>
              <td>${esc(a.details)}</td>
            </tr>
          `).join('');

          document.getElementById('userRows').innerHTML = (data.users || []).map(u => `
            <tr>
              <td><strong>${esc(u.username)}</strong></td>
              <td>${esc(u.email)}</td>
              <td>${esc(u.role)}</td>
              <td>${esc(u.last_login_at ? u.last_login_at.slice(0, 19).replace('T', ' ') : 'Never')}</td>
              <td>${esc(u.activity_count)}</td>
            </tr>
          `).join('');
        }
        async function logoutAdmin() {
          await fetch('/api/auth/logout', { method: 'POST' });
          location.reload();
        }
        refreshDashboard();
        setInterval(refreshDashboard, 5000);
      </script>
    {% endif %}
  </div>
</body>
</html>
"""


@app.route("/admin", methods=["GET"])
def admin_supervision_page():
    user = get_current_user()
    is_admin = bool(user and user.get("role") == "admin")
    if is_admin and user:
        record_user_activity(
            action_type="ADMIN_VIEW",
            endpoint="/admin",
            user=user,
            details="Opened Admin Supervision Dashboard.",
        )
    return render_template_string(
        ADMIN_DASHBOARD_HTML,
        is_admin=is_admin,
        admin_username=user["username"] if is_admin and user else "",
        admin_count=_count_admins(),
    )


# ==================================================
# 12. CORE NEXSHIELD API ENDPOINTS (PRESERVED)
# ==================================================

@app.route("/api/scam-detection", methods=["POST"])
def scam_detection():
    data = get_json_dict()
    message = get_text(data, "message", "text")

    if not validate_input(message):
        return jsonify({
            "success": False,
            "error": "Please provide valid message text (maximum 10000 characters)."
        }), 400

    score, reasons = analyze_scam_message(message)
    return build_analysis_response(
        "Scam Message Detection",
        score,
        reasons,
        "Scam message analysis completed.",
    )


@app.route("/api/phishing-detection", methods=["POST"])
def phishing_detection():
    data = get_json_dict()
    url = get_text(data, "url", "link")

    if not url:
        return jsonify({"success": False, "error": "Please provide a URL."}), 400

    score, reasons = analyze_phishing_url(url)
    return build_analysis_response(
        "Phishing URL Detection",
        score,
        reasons,
        "Phishing URL analysis completed.",
    )


@app.route("/api/job-scam-detection", methods=["POST"])
def job_scam_detection():
    data = get_json_dict()
    job_text = get_text(data, "job_offer", "message", "text")

    if not validate_input(job_text):
        return jsonify({"success": False, "error": "Please provide valid job offer details."}), 400

    score, reasons = analyze_job_offer(job_text)
    return build_analysis_response(
        "Fake Job Detection",
        score,
        reasons,
        "Job offer analysis completed.",
    )


@app.route("/api/privacy-check", methods=["POST"])
def privacy_check():
    data = get_json_dict()
    text = get_text(data, "text", "message")

    if not validate_input(text):
        return jsonify({"success": False, "error": "Please provide valid text to check."}), 400

    findings = analyze_privacy(text)

    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint="/api/privacy-check",
            user=current_user,
            category="Privacy Checker",
            details=f"Privacy check completed ({len(findings)} finding type(s); content not stored).",
        )

    return jsonify(
        {
            "success": True,
            "category": "Privacy Checker",
            "sensitive_data_found": len(findings) > 0,
            "total_findings": len(findings),
            "findings": findings,
            "recommendation": (
                "Remove or hide sensitive information before sharing."
                if findings
                else "No supported sensitive information patterns were detected."
            ),
        }
    )


@app.route("/api/email-analysis", methods=["POST"])
def email_analysis():
    data = get_json_dict()
    email_text = get_text(data, "email", "message", "text")

    if not validate_input(email_text):
        return jsonify({"success": False, "error": "Please provide valid email content."}), 400

    score, reasons = analyze_email(email_text)
    return build_analysis_response(
        "Email Threat Analysis",
        score,
        reasons,
        "Email threat analysis completed.",
    )


@app.route("/api/cyber-assistant", methods=["POST"])
def cyber_assistant():
    data = get_json_dict()
    question = get_text(data, "question", "message", "text")

    if not validate_input(question):
        return jsonify({"success": False, "error": "Please enter a valid question."}), 400

    answer = get_cyber_answer(question)

    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint="/api/cyber-assistant",
            user=current_user,
            category="Cyber Safety Assistant",
            details="Asked Cyber Safety Assistant.",
        )

    return jsonify(
        {
            "success": True,
            "category": "Cyber Safety Assistant",
            "question": question,
            "answer": answer,
        }
    )


# ==================================================
# 12B. EXTENDED PHASE 2, 3 & 4 API ENDPOINTS
# ==================================================

TEXT_DETECTOR_SPECS: list[dict[str, Any]] = [
    {"route": "/api/delivery-scam", "name": "delivery_scam_api", "category": "Delivery Scam Detector", "rules": DELIVERY_SCAM_RULES, "fields": ("message", "text", "sms"), "summary": "Delivery parcel scam analysis completed.", "check_links": True},
    {"route": "/api/sms-fraud", "name": "sms_fraud_api", "category": "SMS Fraud Detector", "rules": SMS_FRAUD_RULES, "fields": ("message", "text", "sms"), "summary": "SMS fraud analysis completed.", "check_links": True, "check_otp_digits": True},
    {"route": "/api/whatsapp-fraud", "name": "whatsapp_fraud_api", "category": "WhatsApp Fraud Detector", "rules": WHATSAPP_FRAUD_RULES, "fields": ("message", "text", "chat"), "summary": "WhatsApp fraud analysis completed.", "check_links": True, "check_upi_handle": True},
    {"route": "/api/lottery-scam", "name": "lottery_scam_api", "category": "Lottery Scam Detector", "rules": LOTTERY_SCAM_RULES, "fields": ("message", "text"), "summary": "Lottery scam analysis completed.", "check_links": True},
    {"route": "/api/otp-scam", "name": "otp_scam_api", "category": "OTP Scam Detector", "rules": OTP_SCAM_RULES, "fields": ("message", "text"), "summary": "OTP scam analysis completed.", "check_links": True, "check_otp_digits": True},
    {"route": "/api/customer-care-scam", "name": "customer_care_scam_api", "category": "Fake Customer Care Detector", "rules": CUSTOMER_CARE_RULES, "fields": ("message", "text"), "summary": "Fake customer care analysis completed.", "check_links": True, "check_otp_digits": True},
    {"route": "/api/investment-scam", "name": "investment_scam_api", "category": "Investment Scam Detector", "rules": INVESTMENT_SCAM_RULES, "fields": ("message", "text", "investment_details"), "summary": "Investment scam analysis completed.", "check_links": True, "check_upi_handle": True},
    {"route": "/api/loan-scam", "name": "loan_scam_api", "category": "Loan Scam Detector", "rules": LOAN_SCAM_RULES, "fields": ("message", "text", "loan_offer"), "summary": "Loan scam analysis completed.", "check_links": True, "check_upi_handle": True},
    {"route": "/api/refund-scam", "name": "refund_scam_api", "category": "Refund Scam Detector", "rules": REFUND_SCAM_RULES, "fields": ("message", "text", "refund_request"), "summary": "Refund scam analysis completed.", "check_links": True, "check_otp_digits": True, "check_upi_handle": True},
    {"route": "/api/upi-fraud", "name": "upi_fraud_api", "category": "UPI Fraud Detection", "rules": UPI_FRAUD_RULES, "fields": ("message", "text", "payment_details", "upi_id"), "summary": "UPI fraud analysis completed.", "check_links": True, "check_otp_digits": True, "check_upi_handle": True},
    {"route": "/api/internship-scam", "name": "internship_scam_api", "category": "Internship Scam Detector", "rules": INTERNSHIP_SCAM_RULES, "fields": ("message", "text", "description", "internship_offer"), "summary": "Internship scam analysis completed.", "check_links": True},
    {"route": "/api/scholarship-scam", "name": "scholarship_scam_api", "category": "Scholarship Scam Detector", "rules": SCHOLARSHIP_SCAM_RULES, "fields": ("message", "text", "scholarship_details"), "summary": "Scholarship scam analysis completed.", "check_links": True, "check_otp_digits": True},
    {"route": "/api/admission-scam", "name": "admission_scam_api", "category": "Admission Scam Detector", "rules": ADMISSION_SCAM_RULES, "fields": ("message", "text", "admission_offer"), "summary": "Admission scam analysis completed.", "check_links": True},
    {"route": "/api/course-scam", "name": "course_scam_api", "category": "Online Course Scam Detector", "rules": COURSE_SCAM_RULES, "fields": ("message", "text", "course_offer"), "summary": "Online course scam analysis completed.", "check_links": True},
    {"route": "/api/training-institute-scam", "name": "training_institute_scam_api", "category": "Fake Training Institute Detector", "rules": TRAINING_INSTITUTE_RULES, "fields": ("message", "text", "institute_details"), "summary": "Training institute scam analysis completed.", "check_links": True},
    {"route": "/api/placement-scam", "name": "placement_scam_api", "category": "Placement Scam Detector", "rules": PLACEMENT_SCAM_RULES, "fields": ("message", "text", "placement_details"), "summary": "Placement scam analysis completed.", "check_links": True},
    {"route": "/api/freelancing-scam", "name": "freelancing_scam_api", "category": "Freelancing Scam Detector", "rules": FREELANCING_SCAM_RULES, "fields": ("message", "text", "job_message"), "summary": "Freelancing scam analysis completed.", "check_links": True},
]


def _make_text_detector_view(spec: dict[str, Any]):
    def _view():
        data = get_json_dict()
        content = get_text(data, *spec["fields"])
        if not validate_input(content):
            return jsonify({"success": False, "error": f"Please provide valid text for {spec['category']}."}), 400
        return _run_rule_detector(
            content,
            spec["rules"],
            category=spec["category"],
            summary=spec["summary"],
            check_links=spec.get("check_links", True),
            check_otp_digits=spec.get("check_otp_digits", False),
            check_upi_handle=spec.get("check_upi_handle", False),
        )
    _view.__name__ = spec["name"]
    return _view


for _spec in TEXT_DETECTOR_SPECS:
    app.add_url_rule(_spec["route"], endpoint=_spec["name"], view_func=_make_text_detector_view(_spec), methods=["POST"])


@app.route("/api/email-scam", methods=["POST"])
def email_scam_detector_api():
    data = get_json_dict()
    subject = get_text(data, "subject")
    body = get_text(data, "email", "body", "message", "text")
    combined = f"{subject} {body}".strip()
    if not validate_input(combined):
        return jsonify({"success": False, "error": "Please provide valid email content."}), 400
    score, reasons = analyze_email(combined)
    return build_analysis_response("Email Scam Detector", score, reasons, "Email scam analysis completed.")


@app.route("/api/offer-letter-scam", methods=["POST"])
def offer_letter_scam_api():
    data = get_json_dict()
    letter_text = get_text(data, "offer_letter", "text", "message")
    image_b64 = get_text(data, "image_base64")
    ocr_note = "Analyzed provided text."
    if image_b64:
        extracted, ocr_note = extract_text_with_optional_aws_ocr(image_b64)
        letter_text = f"{letter_text}\n{extracted}".strip()
    if not validate_input(letter_text):
        return jsonify({"success": False, "error": "Please provide offer letter text (or enable AWS Textract with image_base64)."}), 400
    return _run_rule_detector(
        letter_text,
        OFFER_LETTER_RULES,
        category="Fake Offer Letter Detector",
        summary="Offer letter analysis completed.",
        check_links=True,
        extra_fields={"ocr_status": ocr_note},
    )


@app.route("/api/recruiter-verification", methods=["POST"])
def recruiter_verification_api():
    data = get_json_dict()
    email = get_text(data, "email", "recruiter_email")
    company = get_text(data, "company", "company_name")
    phone = get_text(data, "phone")
    text = get_text(data, "message", "text", "details")
    if not any((email, company, phone, text)):
        return jsonify({"success": False, "error": "Provide recruiter email, company, phone, or details."}), 400
    result = _verify_recruiter(email, company, phone, text)
    save_analysis_history(
        aws_config,
        category=result["category"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        summary=result["summary"],
        sqlite_saver=save_history,
        logger=app.logger,
    )
    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint="/api/recruiter-verification",
            user=current_user,
            category=result["category"],
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            details=result["summary"],
        )
    return jsonify(result)


@app.route("/api/certificate-verification", methods=["POST"])
def certificate_verification_api():
    data = get_json_dict()
    cert_id = get_text(data, "certificate_id", "id")
    issuer = get_text(data, "issuer", "organization")
    url = get_text(data, "url", "verification_url")
    text = get_text(data, "text", "message", "details")
    if not any((cert_id, issuer, url, text)):
        return jsonify({"success": False, "error": "Provide certificate_id, issuer, url, or details."}), 400
    result = _verify_certificate(cert_id, issuer, url, text)
    save_analysis_history(
        aws_config,
        category=result["category"],
        risk_score=result["risk_score"],
        risk_level=result["risk_level"],
        summary=result["summary"],
        sqlite_saver=save_history,
        logger=app.logger,
    )
    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint="/api/certificate-verification",
            user=current_user,
            category=result["category"],
            risk_score=result["risk_score"],
            risk_level=result["risk_level"],
            details=result["summary"],
        )
    return jsonify(result)


@app.route("/api/scam-recovery", methods=["POST"])
def scam_recovery_api():
    data = get_json_dict()
    incident = get_text(data, "incident", "message", "text", "details")
    amount = get_text(data, "amount")
    if not validate_input(incident):
        return jsonify({"success": False, "error": "Please describe the fraud incident to get recovery steps."}), 400
    result = _build_scam_recovery_guidance(incident, amount=amount)
    current_user = get_current_user()
    if current_user:
        record_user_activity(
            action_type="ANALYSIS",
            endpoint="/api/scam-recovery",
            user=current_user,
            category=result["category"],
            details="Generated Smart Scam Recovery steps.",
        )
    return jsonify(result)


DOMAIN_DETECTOR_SPECS: list[dict[str, str]] = [
    {"route": "/api/company-website", "name": "company_website_api", "category": "Company Website Checker", "mode": "website_trust", "summary": "Company website security check completed."},
    {"route": "/api/website-trust", "name": "website_trust_api", "category": "Website Trust Analyzer", "mode": "website_trust", "summary": "Website trust analysis completed."},
    {"route": "/api/short-url-scan", "name": "short_url_scan_api", "category": "Short URL Scanner", "mode": "short_url", "summary": "Short URL redirect and safety analysis completed."},
    {"route": "/api/fake-banking-website", "name": "fake_banking_website_api", "category": "Fake Banking Website Detector", "mode": "banking", "summary": "Fake banking website detection completed."},
    {"route": "/api/domain-lookalike", "name": "domain_lookalike_api", "category": "Domain Lookalike Detector", "mode": "website_trust", "summary": "Domain lookalike similarity check completed."},
]


def _make_domain_detector_view(spec: dict[str, str]):
    def _view():
        data = get_json_dict()
        raw_target = get_text(data, "url", "website", "domain", "short_url", "link")
        if not raw_target:
            return jsonify({"success": False, "error": f"Please provide a URL or domain for {spec['category']}."}), 400
        assessed = _assess_domain_security(raw_target, mode=spec["mode"])
        score = assessed["score"]
        level = get_risk_level(score)
        result = {
            "success": True,
            "category": spec["category"],
            "risk_score": score,
            "risk_level": level,
            "reasons": assessed["reasons"],
            "summary": spec["summary"],
            "recommendation": get_recommendation(level),
            "url_indicators": assessed["url_indicators"],
            "lookalike_matches": assessed["lookalikes"],
        }
        save_analysis_history(
            aws_config,
            category=spec["category"],
            risk_score=score,
            risk_level=level,
            summary=spec["summary"],
            sqlite_saver=save_history,
            logger=app.logger,
        )
        if aws_config.enable_s3_reports:
            upload_analysis_report(aws_config, result, logger=app.logger)
        current_user = get_current_user()
        if current_user:
            record_user_activity(
                action_type="ANALYSIS",
                endpoint=request.path,
                user=current_user,
                category=spec["category"],
                risk_score=score,
                risk_level=level,
                details=spec["summary"],
            )
        return jsonify(result)
    _view.__name__ = spec["name"]
    return _view


for _dspec in DOMAIN_DETECTOR_SPECS:
    app.add_url_rule(_dspec["route"], endpoint=_dspec["name"], view_func=_make_domain_detector_view(_dspec), methods=["POST"])


@app.route("/api/history", methods=["GET"])
def get_history():
    try:
        history, _backend = fetch_analysis_history(
            aws_config,
            sqlite_fetcher=fetch_sqlite_history,
            limit=100,
            logger=app.logger,
        )
        return jsonify({"success": True, "total_records": len(history), "history": history})
    except Exception:
        app.logger.exception("Analysis history retrieval failed.")
        return jsonify({"success": False, "error": "Unable to retrieve analysis history."}), 500


@app.route("/api/health", methods=["GET"])
def health_check():
    return jsonify(
        {
            "success": True,
            "message": "NexShield backend is running.",
            "status": "Online",
        }
    )


FRONTEND_FILE = BASE_DIR / "NexShield_completefrontend.html"


@app.route("/api", methods=["GET"])
def api_info():
    return jsonify(
        {
            "project": "NexShield",
            "tagline": "Detect. Explain. Protect.",
            "message": "Welcome to NexShield Backend.",
            "available_features": [
                "Scam Message Detection",
                "Phishing URL Detection",
                "Fake Job Detection",
                "Privacy Checker",
                "Email Threat Analysis",
                "Cyber Safety Assistant",
                "Analysis History",
            ],
            "phase_detectors": {
                "phase_2_online_scam": [
                    "/api/delivery-scam",
                    "/api/sms-fraud",
                    "/api/whatsapp-fraud",
                    "/api/email-scam",
                    "/api/lottery-scam",
                    "/api/otp-scam",
                    "/api/customer-care-scam",
                    "/api/investment-scam",
                    "/api/loan-scam",
                    "/api/refund-scam",
                    "/api/upi-fraud",
                    "/api/scam-recovery",
                ],
                "phase_3_job_and_student": [
                    "/api/internship-scam",
                    "/api/recruiter-verification",
                    "/api/company-website",
                    "/api/offer-letter-scam",
                    "/api/scholarship-scam",
                    "/api/admission-scam",
                    "/api/course-scam",
                    "/api/certificate-verification",
                    "/api/training-institute-scam",
                    "/api/placement-scam",
                    "/api/freelancing-scam",
                ],
                "phase_4_website_and_browser": [
                    "/api/website-trust",
                    "/api/short-url-scan",
                    "/api/fake-banking-website",
                    "/api/domain-lookalike",
                ],
            },
            "auth_and_supervision": [
                "POST /api/auth/register",
                "POST /api/auth/login",
                "POST /api/auth/logout",
                "GET /api/auth/me",
                "GET /api/my-activity",
                "GET /api/admin/dashboard",
                "GET /admin",
            ],
        }
    )


@app.route("/assets/nexshield-logo.png", methods=["GET"])
def serve_nexshield_logo():
    for candidate in (
        BASE_DIR / "assets" / "nexshield-logo.png",
        BASE_DIR.parent / "NexShield Frontend" / "assets" / "nexshield-logo.png",
        BASE_DIR.parent / "NexShield Frontend" / "assests" / "nexshield-logo.png",
    ):
        if candidate.is_file():
            return send_file(str(candidate), mimetype="image/png")
    return jsonify({"success": False, "error": "Logo image not found."}), 404


@app.route("/", methods=["GET"])
@app.route("/app", methods=["GET"])
def home():
    if FRONTEND_FILE.is_file():
        return send_file(str(FRONTEND_FILE), mimetype="text/html")
    return api_info()


# ==================================================
# 13. ERROR HANDLING
# ==================================================

@app.errorhandler(404)
def page_not_found(error):
    return jsonify({"success": False, "error": "API endpoint not found."}), 404


@app.errorhandler(405)
def method_not_allowed(error):
    return jsonify({"success": False, "error": "HTTP method not allowed for this endpoint."}), 405


@app.errorhandler(413)
def payload_too_large(error):
    return jsonify({"success": False, "error": "Request payload exceeds the 1 MB limit."}), 413


@app.errorhandler(HTTPException)
def handle_http_exception(error):
    return jsonify({"success": False, "error": error.description}), error.code


@app.errorhandler(Exception)
def internal_server_error(error):
    app.logger.exception("Unexpected application error.")
    return jsonify({"success": False, "error": "Internal server error."}), 500


# ==================================================
# 14. SAFE SQLITE-TO-DYNAMODB MIGRATION HELPER
# ==================================================

def create_verified_backup(sqlite_path: Path) -> Path:
    if not sqlite_path.is_file():
        raise FileNotFoundError(f"SQLite database not found: {sqlite_path}")
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_path = sqlite_path.with_name(f"{sqlite_path.stem}_pre_migration_{timestamp}.db.bak")
    shutil.copy2(sqlite_path, backup_path)
    if not backup_path.is_file() or backup_path.stat().st_size != sqlite_path.stat().st_size:
        raise RuntimeError("Backup verification failed: size mismatch.")
    return backup_path


def migrate_sqlite_to_dynamodb(sqlite_path: Path, execute: bool = False) -> dict[str, int]:
    """Safely migrate SQLite analysis_history rows to DynamoDB without modifying SQLite."""
    conn = sqlite3.connect(str(sqlite_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = [
            dict(r)
            for r in conn.execute(
                "SELECT id, category, risk_score, risk_level, summary, created_at FROM analysis_history ORDER BY id ASC"
            ).fetchall()
        ]
    finally:
        conn.close()

    stats = {"total_sqlite_rows": len(rows), "migrated": 0, "skipped_existing": 0}
    if not execute:
        print(f"[DRY-RUN] Found {len(rows)} row(s) in {sqlite_path}.")
        print(f"[DRY-RUN] Target DynamoDB table: {aws_config.dynamodb_table_name} ({aws_config.aws_region}).")
        return stats

    backup_path = create_verified_backup(sqlite_path)
    print(f"[BACKUP] Verified SQLite backup created at: {backup_path}")

    import boto3
    from botocore.exceptions import ClientError

    kwargs: dict[str, Any] = {"region_name": aws_config.aws_region}
    if aws_config.dynamodb_endpoint_url:
        kwargs["endpoint_url"] = aws_config.dynamodb_endpoint_url
    dynamo_resource = boto3.resource("dynamodb", **kwargs)

    for row in rows:
        try:
            save_history_dynamodb(
                aws_config,
                category=row["category"],
                risk_score=int(row["risk_score"]),
                risk_level=row["risk_level"],
                summary=row["summary"],
                created_at=row["created_at"],
                record_id=int(row["id"]),
                resource=dynamo_resource,
            )
            stats["migrated"] += 1
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code", "") == "ConditionalCheckFailedException":
                stats["skipped_existing"] += 1
            else:
                raise
    return stats


# ==================================================
# 15. AWS LAMBDA HANDLER & APPLICATION STARTUP
# ==================================================

if aws_config.storage_backend == "sqlite" or aws_config.sqlite_fallback_on_aws_error:
    initialize_database()

_apig_handler = make_lambda_handler(app) if make_lambda_handler else None


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    """AWS Lambda entrypoint for Amazon API Gateway HTTP/REST events."""
    if _apig_handler is None:
        raise RuntimeError("apig-wsgi is required for AWS Lambda execution. Install via: pip install apig-wsgi")
    return _apig_handler(event, context)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="NexShield Unified Backend")
    parser.add_argument("--migrate-dynamodb", action="store_true", help="Run SQLite-to-DynamoDB migration (dry-run by default).")
    parser.add_argument("--sqlite-path", default=DATABASE, help="Path to source SQLite database.")
    parser.add_argument("--execute", action="store_true", help="Execute DynamoDB migration after backup.")
    args, _unknown = parser.parse_known_args()

    if args.migrate_dynamodb:
        migrate_sqlite_to_dynamodb(Path(args.sqlite_path), execute=args.execute)
        sys.exit(0)

    debug_mode = os.getenv("FLASK_DEBUG", "false").lower() == "true"
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    app.run(host=host, port=port, debug=debug_mode)
