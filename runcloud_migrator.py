#!/usr/bin/env python3
"""
RunCloud WordPress migration orchestrator.

Core behavior:
- Inventory WordPress web applications on a source RunCloud server.
- Clone selected applications and linked databases to another RunCloud server.
- Never change DNS during cloning.
- Install or refresh RunCloud Hub on the destination.
- Optionally install per-site Nginx security rules over SSH.
- Create a new RunCloud backup instance and trigger an on-demand snapshot.
- Validate the destination before cutover.
- Update Cloudflare A/AAAA records only with an explicit cutover command.
- Save enough DNS state for rollback.

Python dependencies: none (Python 3.10+ recommended).
External commands: ssh, optionally sudo and wp-cli on the destination server.

This script intentionally does NOT migrate historical backups, cron jobs,
firewall rules, SSH keys, Supervisor jobs, or arbitrary custom Nginx configs.
"""

from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import difflib
import http.client
import json
import os
import re
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


VERSION = "1.1.0"
RUNCLOUD_BASE_URL = "https://manage.runcloud.io/api/v3"
CLOUDFLARE_BASE_URL = "https://api.cloudflare.com/client/v4"
USER_AGENT = f"runcloud-migrator/{VERSION}"


class MigrationError(RuntimeError):
    """Base error for predictable migration failures."""


class APIError(MigrationError):
    def __init__(self, message: str, *, status: int | None = None, body: Any = None):
        super().__init__(message)
        self.status = status
        self.body = body


class SSHError(MigrationError):
    def __init__(self, message: str, *, returncode: int | None = None, stdout: str = "", stderr: str = ""):
        super().__init__(message)
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


SSH_ACCESS_ERROR_MARKERS = (
    "permission denied",
    "could not resolve hostname",
    "connection timed out",
    "connection refused",
    "connection reset",
    "no route to host",
    "network is unreachable",
    "host key verification failed",
    "name or service not known",
    "a password is required",
    "not in the sudoers file",
)


def is_ssh_access_error(error: SSHError) -> bool:
    """Identify SSH/authentication/privilege failures versus remote checks."""
    if error.returncode == 255:
        return True
    details = f"{error.stdout}\n{error.stderr}".lower()
    return any(marker in details for marker in SSH_ACCESS_ERROR_MARKERS)


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)


ACTIVE_RUN_LOG: "RunLog | None" = None


def log(message: str, *, level: str = "INFO") -> None:
    timestamp = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] {level:<5} {message}", flush=True)
    if ACTIVE_RUN_LOG is not None:
        ACTIVE_RUN_LOG.event(level, message)


def deep_merge(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(result.get(key), Mapping):
            result[key] = deep_merge(dict(result[key]), value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_json(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError as exc:
        raise MigrationError(f"File not found: {path}") from exc
    except json.JSONDecodeError as exc:
        raise MigrationError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise MigrationError(f"Expected a JSON object in {path}")
    return data


def atomic_write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent), text=True)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass


class RunLog:
    def __init__(self, path: Path, *, command: str, config_path: Path):
        self.path = path
        self.data: dict[str, Any] = {
            "started_at": utc_now(),
            "finished_at": None,
            "command": command,
            "config": str(config_path),
            "status": "RUNNING",
            "api_calls": {
                "total": 0,
                "by_method": {},
                "by_status": {},
                "by_endpoint": {},
            },
            "api_requests": [],
            "events": [],
            "errors": [],
            "summary": {},
        }
        self.write()

    def write(self) -> None:
        # Redact at the final persistence boundary as a defense-in-depth
        # measure. This prevents future log fields from leaking credentials
        # even if a new code path forgets to sanitize its response first.
        atomic_write_json(self.path, redact_sensitive(self.data))

    def event(self, level: str, message: str) -> None:
        entry = {"at": utc_now(), "level": level, "message": message}
        self.data["events"].append(entry)
        if level in {"ERROR", "WARN"}:
            self.data["errors"].append(entry)
        self.write()

    def set_sites(self, sites: Sequence[Mapping[str, Any]]) -> None:
        self.data["selected_sites"] = [
            site.get("source", {}).get("primary_domain")
            or site.get("source", {}).get("key")
            or "unknown"
            for site in sites
        ]
        self.write()

    def api_call(
        self,
        method: str,
        url: str,
        *,
        status: int | None = None,
        duration_ms: int | None = None,
        attempt: int = 1,
        outcome: str = "response",
        error: str | None = None,
    ) -> None:
        calls = self.data["api_calls"]
        calls["total"] += 1
        method_key = method.upper()
        calls["by_method"][method_key] = calls["by_method"].get(method_key, 0) + 1
        status_key = str(status) if status is not None else "network_error"
        calls["by_status"][status_key] = calls["by_status"].get(status_key, 0) + 1
        parsed = urllib.parse.urlsplit(url)
        service = parsed.hostname or "unknown"
        if service == "manage.runcloud.io":
            service = "runcloud"
        elif service == "api.cloudflare.com":
            service = "cloudflare"
        endpoint = parsed.path or "/"
        endpoint_key = f"{service} {method_key} {endpoint}"
        calls["by_endpoint"][endpoint_key] = calls["by_endpoint"].get(endpoint_key, 0) + 1
        request: dict[str, Any] = {
            "sequence": calls["total"],
            "at": utc_now(),
            "service": service,
            "method": method_key,
            "endpoint": endpoint,
            "attempt": attempt,
            "status": status,
            "duration_ms": duration_ms,
            "outcome": outcome,
        }
        if parsed.query:
            query = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            safe_query = {
                key: values if len(values) > 1 else values[0]
                for key, values in query.items()
                if re.sub(r"[^a-z0-9]", "", key.lower()) not in {
                    "token", "apikey", "apisecret", "authorization", "password", "secret"
                }
            }
            if safe_query:
                request["query"] = safe_query
        if error:
            request["error"] = error
        self.data["api_requests"].append(request)
        self.write()

    def finish(self, status: str, *, summary: Mapping[str, Any] | None = None, error: str | None = None) -> None:
        self.data["status"] = status
        self.data["finished_at"] = utc_now()
        if summary:
            self.data["summary"] = redact_sensitive(dict(summary))
        if error:
            self.data["errors"].append({"at": utc_now(), "level": "ERROR", "message": error})
        self.write()


def normalize_bool(value: Any, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}
    return bool(value)


def clean_domain(value: str) -> str:
    domain = value.strip().lower().rstrip(".")
    if domain.startswith("http://") or domain.startswith("https://"):
        parsed = urllib.parse.urlparse(domain)
        domain = parsed.hostname or domain
    if "/" in domain:
        domain = domain.split("/", 1)[0]
    try:
        return domain.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise MigrationError(f"Invalid domain: {value}") from exc


def safe_name(value: str, *, max_length: int = 64) -> str:
    result = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip()).strip("-._")
    if not result:
        raise MigrationError(f"Cannot derive a safe name from {value!r}")
    return result[:max_length]


def safe_db_name(value: str, *, max_length: int = 64) -> str:
    result = re.sub(r"[^A-Za-z0-9_]+", "_", value.strip()).strip("_")
    if not result:
        raise MigrationError(f"Cannot derive a safe database name from {value!r}")
    return result[:max_length]


def safe_backup_name(value: str, *, max_length: int = 128) -> str:
    result = re.sub(r"[^A-Za-z0-9 -]+", "-", value.strip())
    result = re.sub(r"[ -]+", " ", result).strip(" -")
    if not result:
        raise MigrationError(f"Cannot derive a safe backup name from {value!r}")
    return result[:max_length].rstrip(" -")


def php_major_version(value: Any) -> int | None:
    match = re.search(r"php[-_]?([0-9]+)(?:\.([0-9]+))?", str(value or "").lower())
    if not match:
        return None
    digits = match.group(1)
    if match.group(2):
        return int(digits)
    if len(digits) >= 2:
        return int(digits[0])
    return int(digits)


def extract_data(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return [item for item in payload if isinstance(item, dict)]
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            return [data]
        result = payload.get("result")
        if isinstance(result, list):
            return [item for item in result if isinstance(item, dict)]
    return []


def extract_single(payload: Any) -> dict[str, Any]:
    if isinstance(payload, dict):
        data = payload.get("data")
        if isinstance(data, dict):
            return data
        if all(key not in payload for key in ("data", "meta", "message")):
            return payload
    return {}


def pagination_total_pages(payload: Any) -> int:
    if not isinstance(payload, dict):
        return 1
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        return 1
    pagination = meta.get("pagination")
    if not isinstance(pagination, dict):
        return 1
    try:
        return max(1, int(pagination.get("total_pages", 1)))
    except (TypeError, ValueError):
        return 1


DEFAULT_CONFIG: dict[str, Any] = {
    "runcloud_api_base": RUNCLOUD_BASE_URL,
    "runcloud_token_env": "RUNCLOUD_API_TOKEN",
    "cloudflare_api_base": CLOUDFLARE_BASE_URL,
    "source_server_id": None,
    "destination_server_id": None,
    "destination_system_user": "runcloud",
    "state_file": "./runcloud-migration-state.json",
    "logs_dir": "./logs",
    "clone": {
        "app_name_suffix": "",
        "database_name_suffix": "",
        "database_username": "",
        "allow_existing_destination": False,
        "advanced_ssl": True,
        "auto_ssl": False,
        "destination_php_version": "php81rc",
        "php_change_wait_seconds": 30,
        "post_clone_wait_seconds": 60,
        "poll_interval_seconds": 15,
        "timeout_seconds": 7200,
        "add_alias_domains": True,
    },
    "runcloud_hub": {
        "enabled": True,
        "update_existing": False,
        "minimum_php_major": 8,
        "cache_type": "native",
        "redis_object_cache": False,
        "cache_folder_size": 50,
        "cache_valid_minute": 480,
        "wait_seconds_after_request": 20,
    },
    "wordpress_config": {
        "enabled": True,
        "disable_wp_cron": True,
    },
    "nginx": {
        "enabled": True,
        "block_xmlrpc": True,
        "block_direct_php": True,
        "include_path_template": "/etc/nginx-rc/extra.d/{app}.location.main-before.zz-migration-wordpress-security.conf",
        "config_name": "zz-migration-wordpress-security",
    },
    "backup": {
        "enabled": True,
        "name_prefix": "Migrated",
        "storage": "external",
        "integration_label": "Backblaze B2",
        "integration_id": None,
        "format": "tar",
        "frequency": "1 day",
        "retention": "1 week",
        "exclude_development_files": True,
        "exclude_wordpress_cache_files": True,
        "success_notification": True,
        "fail_notification": True,
        "exclude_file": [],
        "exclude_table": [],
        "run_immediately": True,
    },
    "ssl": {
        "deploy_after_cutover": True,
        "wait_seconds_before_deploy": 15,
        "advanced_ssl": True,
        "auto_ssl": False,
        "enable_hsts": True,
        "provider": "letsencrypt",
        "authorization_method": "http-01",
        "environment": "live",
    },
    "cloudflare": {
        "enabled": True,
        "api_token_env": "CLOUDFLARE_API_TOKEN",
        "account_id": None,
        "update_only_records_pointing_to_source": True,
        "source_ipv6": None,
        "destination_ipv6": None,
        "allow_partial_cutover": False,
        "rollback_on_failure": True,
        "include_www": True,
        "purge_cache_after_cutover": False,
    },
    "ssh": {
        "enabled": True,
        "host": None,
        "port": 22,
        "user": "root",
        "identity_file": None,
        "sudo": False,
        "connect_timeout_seconds": 15,
        "strict_host_key_checking": "accept-new",
    },
    "validation": {
        "enabled": True,
        "http_timeout_seconds": 20,
        "wp_cli": True,
        "test_nginx_rules": True,
        "nginx_required": False,
        "allow_home_statuses": [200, 201, 202, 204, 301, 302, 303, 307, 308, 401, 403],
        "allow_wp_login_statuses": [200, 301, 302, 303, 307, 308, 401, 403],
    },
}


SENSITIVE_STATE_KEYS = {
    "api_key",
    "apikey",
    "api_secret",
    "apisecret",
    "api_token",
    "authorization",
    "access_token",
    "bearer_token",
    "client_secret",
    "password",
    "private_key",
    "secret",
    "token",
    "refresh_token",
    "rcapi_key",
    "rcapi_secret",
}


NORMALIZED_SENSITIVE_STATE_KEYS = {
    re.sub(r"[^a-z0-9]", "", key.lower()) for key in SENSITIVE_STATE_KEYS
}


def is_sensitive_state_key(key: Any) -> bool:
    normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
    return (
        normalized in NORMALIZED_SENSITIVE_STATE_KEYS
        or normalized.endswith("apikey")
        or normalized.endswith("apisecret")
        or normalized.endswith("accesstoken")
        or normalized.endswith("refreshtoken")
        or normalized.endswith("bearertoken")
        or normalized.endswith("clientsecret")
        or normalized.endswith("privatekey")
        or normalized.endswith("password")
    )


def load_dotenv(path: Path) -> None:
    """Load simple KEY=VALUE entries without overriding process environment."""
    if not path.exists():
        return
    if os.name != "nt":
        mode = path.stat().st_mode & 0o777
        if mode & 0o077:
            raise MigrationError(f"Dotenv file {path} is too permissive ({mode:03o}); run chmod 600 {path}")
    try:
        lines = path.read_text(encoding="utf-8-sig").splitlines()
    except OSError as exc:
        raise MigrationError(f"Could not read dotenv file {path}: {exc}") from exc
    for line_number, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].lstrip()
        if "=" not in stripped:
            raise MigrationError(f"Invalid dotenv entry at {path}:{line_number}")
        key, value = stripped.split("=", 1)
        key = key.strip()
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
            raise MigrationError(f"Invalid dotenv variable name {key!r} at {path}:{line_number}")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        os.environ.setdefault(key, value)


def redact_sensitive(value: Any) -> Any:
    """Return a JSON-safe copy with credential-like fields removed from state.

    Some RunCloud plugin responses contain a JSON object encoded as a string
    (for example, ``cacheSettings``). Decode those strings long enough to
    redact nested credentials, then encode them again. This keeps credentials
    from bypassing state redaction merely because they arrived double-encoded.
    """
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in value.items():
            if is_sensitive_state_key(key):
                result[str(key)] = "[REDACTED]"
            else:
                result[str(key)] = redact_sensitive(item)
        return result
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, tuple):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, str):
        stripped = value.lstrip()
        if stripped.startswith(("{", "[")):
            try:
                decoded = json.loads(value)
            except (TypeError, json.JSONDecodeError):
                return value
            redacted = redact_sensitive(decoded)
            if redacted != decoded:
                return json.dumps(redacted, ensure_ascii=False, separators=(",", ":"))
    return value


class HTTPJSONClient:
    def __init__(self, base_url: str, headers: Mapping[str, str], *, timeout: int = 60):
        self.base_url = base_url.rstrip("/")
        self.headers = dict(headers)
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        *,
        params: Mapping[str, Any] | None = None,
        body: Any = None,
        allowed_statuses: Iterable[int] = (200, 201, 202, 204),
    ) -> Any:
        allowed_status_set = set(allowed_statuses)
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            cleaned = {key: value for key, value in params.items() if value is not None}
            query = urllib.parse.urlencode(cleaned, doseq=True)
            if query:
                url = f"{url}?{query}"
        data = None
        headers = dict(self.headers)
        headers.setdefault("Accept", "application/json")
        headers.setdefault("User-Agent", USER_AGENT)
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers.setdefault("Content-Type", "application/json")
        request = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        retry_attempt = 0
        while True:
            attempt_started = time.monotonic()
            try:
                with urllib.request.urlopen(request, timeout=self.timeout) as response:
                    raw = response.read()
                    status = response.status
                    text = raw.decode("utf-8", errors="replace") if raw else ""
                if ACTIVE_RUN_LOG is not None:
                    ACTIVE_RUN_LOG.api_call(
                        method,
                        url,
                        status=status,
                        duration_ms=int((time.monotonic() - attempt_started) * 1000),
                        attempt=retry_attempt + 1,
                        outcome="success" if status in allowed_status_set else "unexpected_status",
                    )
                break
            except urllib.error.HTTPError as exc:
                if ACTIVE_RUN_LOG is not None:
                    ACTIVE_RUN_LOG.api_call(
                        method,
                        url,
                        status=exc.code,
                        duration_ms=int((time.monotonic() - attempt_started) * 1000),
                        attempt=retry_attempt + 1,
                        outcome="retrying" if exc.code == 429 and retry_attempt < 3 else "failed",
                        error=f"HTTP {exc.code}",
                    )
                if exc.code == 429 and retry_attempt < 3:
                    retry_after = exc.headers.get("Retry-After")
                    try:
                        delay = max(1, min(60, int(retry_after))) if retry_after else 5 * (2 ** retry_attempt)
                    except ValueError:
                        delay = 5 * (2 ** retry_attempt)
                    exc.close()
                    log(f"HTTP 429 from {url}; retrying in {delay}s", level="WARN")
                    retry_attempt += 1
                    time.sleep(delay)
                    continue
                raw = exc.read()
                text = raw.decode("utf-8", errors="replace") if raw else ""
                parsed: Any = text
                try:
                    parsed = json.loads(text) if text else None
                except json.JSONDecodeError:
                    pass
                raise APIError(
                    f"{method.upper()} {url} failed with HTTP {exc.code}: {parsed}",
                    status=exc.code,
                    body=parsed,
                ) from exc
            except urllib.error.URLError as exc:
                if ACTIVE_RUN_LOG is not None:
                    ACTIVE_RUN_LOG.api_call(
                        method,
                        url,
                        duration_ms=int((time.monotonic() - attempt_started) * 1000),
                        attempt=retry_attempt + 1,
                        outcome="failed",
                        error=f"Network error: {exc.reason}",
                    )
                raise APIError(f"{method.upper()} {url} failed: {exc.reason}") from exc
        if status not in allowed_status_set:
            raise APIError(f"{method.upper()} {url} returned unexpected HTTP {status}", status=status, body=text)
        if not text:
            return {}
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return text


class RunCloudClient:
    def __init__(self, token: str, base_url: str = RUNCLOUD_BASE_URL):
        self.http = HTTPJSONClient(base_url, {"Authorization": f"Bearer {token}"}, timeout=120)

    def paginated(self, path: str, *, params: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        page = 1
        all_items: list[dict[str, Any]] = []
        while True:
            query = dict(params or {})
            query.setdefault("perPage", 40)
            query["page"] = page
            payload = self.http.request("GET", path, params=query)
            all_items.extend(extract_data(payload))
            total_pages = pagination_total_pages(payload)
            if page >= total_pages:
                break
            page += 1
        return all_items

    def list_servers(self) -> list[dict[str, Any]]:
        return self.paginated("/servers")

    def get_server(self, server_id: int) -> dict[str, Any]:
        payload = self.http.request("GET", f"/servers/{server_id}")
        return extract_single(payload) or (extract_data(payload)[0] if extract_data(payload) else {})

    def list_webapps(self, server_id: int) -> list[dict[str, Any]]:
        return self.paginated(f"/servers/{server_id}/webapps")

    def get_webapp(self, server_id: int, webapp_id: int) -> dict[str, Any]:
        payload = self.http.request("GET", f"/servers/{server_id}/webapps/{webapp_id}")
        return extract_single(payload) or (extract_data(payload)[0] if extract_data(payload) else {})

    def get_settings(self, server_id: int, webapp_id: int) -> dict[str, Any]:
        payload = self.http.request("GET", f"/servers/{server_id}/webapps/{webapp_id}/settings")
        return extract_single(payload) or payload if isinstance(payload, dict) else {}

    def update_wordpress_config(self, server_id: int, webapp_id: int, body: Mapping[str, Any]) -> Any:
        return self.http.request(
            "PATCH",
            f"/servers/{server_id}/webapps/{webapp_id}/wordpress/config",
            body=dict(body),
        )

    def change_php_version(self, server_id: int, webapp_id: int, php_version: str) -> Any:
        return self.http.request(
            "PATCH",
            f"/servers/{server_id}/webapps/{webapp_id}/settings/php",
            body={"phpVersion": php_version},
        )

    def list_domains(self, server_id: int, webapp_id: int) -> list[dict[str, Any]]:
        return self.paginated(f"/servers/{server_id}/webapps/{webapp_id}/domains")

    def add_domain(self, server_id: int, webapp_id: int, domain: Mapping[str, Any]) -> Any:
        body = {
            "name": clean_domain(str(domain["name"])),
            "www": normalize_bool(domain.get("www")),
            "redirection": domain.get("redirection", "none") or "none",
            "type": domain.get("type", "alias") or "alias",
        }
        return self.http.request("POST", f"/servers/{server_id}/webapps/{webapp_id}/domains", body=body)

    def list_users(self, server_id: int) -> list[dict[str, Any]]:
        return self.paginated(f"/servers/{server_id}/users")

    def list_databases(self, server_id: int) -> list[dict[str, Any]]:
        return self.paginated(f"/servers/{server_id}/databases")

    def list_integrations(self) -> list[dict[str, Any]]:
        payload = self.http.request("GET", "/settings/externalapi")
        return extract_data(payload)

    def clone_webapp(self, source_server_id: int, source_webapp_id: int, body: Mapping[str, Any]) -> Any:
        return self.http.request(
            "POST",
            f"/servers/{source_server_id}/webapps/{source_webapp_id}/clone",
            body=dict(body),
        )

    def get_runcloud_hub(self, server_id: int, webapp_id: int) -> Any:
        return self.http.request("GET", f"/servers/{server_id}/webapps/{webapp_id}/runcache")

    def install_runcloud_hub(self, server_id: int, webapp_id: int, body: Mapping[str, Any]) -> Any:
        return self.http.request("POST", f"/servers/{server_id}/webapps/{webapp_id}/runcache", body=dict(body))

    def update_runcloud_hub(self, server_id: int, webapp_id: int, body: Mapping[str, Any]) -> Any:
        return self.http.request("PATCH", f"/servers/{server_id}/webapps/{webapp_id}/runcache", body=dict(body))

    def create_backup(self, body: Mapping[str, Any]) -> dict[str, Any]:
        payload = self.http.request("POST", "/backups", body=dict(body))
        if isinstance(payload, dict) and isinstance(payload.get("backup"), dict):
            backup = dict(payload["backup"])
            backup["api_response"] = payload
            return backup
        return extract_single(payload) or (extract_data(payload)[0] if extract_data(payload) else payload)

    def update_backup(self, backup_id: int, body: Mapping[str, Any]) -> Any:
        return self.http.request("PATCH", f"/backups/{backup_id}", body=dict(body))

    def run_backup(self, backup_id: int) -> Any:
        return self.http.request("POST", f"/backups/{backup_id}/snapshots")

    def update_ssl_method(self, server_id: int, webapp_id: int, *, advanced_ssl: bool, auto_ssl: bool) -> Any:
        return self.http.request(
            "POST",
            f"/servers/{server_id}/webapps/{webapp_id}/ssl/advanced",
            body={"advancedSSL": advanced_ssl, "autoSSL": auto_ssl},
        )

    def deploy_domain_ssl(
        self,
        server_id: int,
        webapp_id: int,
        domain_id: int,
        *,
        advanced_ssl: bool,
        auto_ssl: bool,
        provider: str = "letsencrypt",
        authorization_method: str = "http-01",
        environment: str = "live",
        enable_hsts: bool = True,
    ) -> Any:
        return self.http.request(
            "POST",
            f"/servers/{server_id}/webapps/{webapp_id}/domains/{domain_id}/ssl",
            body={
                "advancedSSL": advanced_ssl,
                "autoSSL": auto_ssl,
                "provider": provider,
                "enableHttp": False,
                "enableHsts": bool(enable_hsts),
                "authorizationMethod": authorization_method,
                "environment": environment,
            },
        )


class CloudflareClient:
    def __init__(self, token: str, base_url: str = CLOUDFLARE_BASE_URL):
        self.http = HTTPJSONClient(base_url, {"Authorization": f"Bearer {token}"}, timeout=60)

    def request(self, method: str, path: str, *, params: Mapping[str, Any] | None = None, body: Any = None) -> Any:
        payload = self.http.request(method, path, params=params, body=body)
        if isinstance(payload, dict) and payload.get("success") is False:
            raise APIError(f"Cloudflare API error: {payload.get('errors')}", body=payload)
        return payload

    def list_zones(self, name: str, account_id: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"name": clean_domain(name), "per_page": 50}
        if account_id:
            params["account.id"] = account_id
        payload = self.request("GET", "/zones", params=params)
        return extract_data(payload)

    def find_zone(self, domain: str, account_id: str | None = None) -> dict[str, Any] | None:
        labels = clean_domain(domain).split(".")
        if len(labels) < 2:
            return None
        for index in range(0, len(labels) - 1):
            candidate = ".".join(labels[index:])
            zones = self.list_zones(candidate, account_id)
            for zone in zones:
                if clean_domain(str(zone.get("name", ""))) == candidate:
                    return zone
        return None

    def list_records(self, zone_id: str, *, name: str | None = None) -> list[dict[str, Any]]:
        params: dict[str, Any] = {"per_page": 5000}
        if name:
            params["name"] = clean_domain(name)
        payload = self.request("GET", f"/zones/{zone_id}/dns_records", params=params)
        return extract_data(payload)

    def patch_record(self, zone_id: str, record_id: str, body: Mapping[str, Any]) -> dict[str, Any]:
        payload = self.request("PATCH", f"/zones/{zone_id}/dns_records/{record_id}", body=dict(body))
        if isinstance(payload, dict) and isinstance(payload.get("result"), dict):
            return payload["result"]
        return extract_single(payload)

    def purge_cache(self, zone_id: str) -> Any:
        return self.request("POST", f"/zones/{zone_id}/purge_cache", body={"purge_everything": True})


class SSHRunner:
    def __init__(self, config: Mapping[str, Any], default_host: str):
        self.config = dict(config)
        self.host = str(self.config.get("host") or default_host)
        self.port = int(self.config.get("port", 22))
        self.user = str(self.config.get("user", "root"))
        self.identity_file = self.config.get("identity_file")
        self.use_sudo = normalize_bool(self.config.get("sudo"), False)
        self.connect_timeout = int(self.config.get("connect_timeout_seconds", 15))
        self.strict_host_key_checking = str(self.config.get("strict_host_key_checking", "accept-new"))

    def _base_args(self) -> list[str]:
        args = [
            "ssh",
            "-p",
            str(self.port),
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={self.connect_timeout}",
            "-o",
            f"StrictHostKeyChecking={self.strict_host_key_checking}",
        ]
        if self.identity_file:
            args.extend(["-i", str(self.identity_file)])
        args.append(f"{self.user}@{self.host}")
        return args

    def run(
        self,
        command: str,
        *,
        input_text: str | None = None,
        timeout: int = 300,
        check: bool = True,
        root: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        remote_command = command
        if root and self.use_sudo:
            remote_command = f"sudo -n {command}"
        result = subprocess.run(
            self._base_args() + [remote_command],
            input=input_text,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            raise SSHError(
                f"SSH command failed with exit code {result.returncode}: {remote_command}",
                returncode=result.returncode,
                stdout=result.stdout,
                stderr=result.stderr,
            )
        return result

    def run_script(self, script: str, *, timeout: int = 300, check: bool = True, root: bool = False) -> subprocess.CompletedProcess[str]:
        command = "bash -s"
        if root and self.use_sudo:
            command = "sudo -n bash -s"
        return self.run(command, input_text=script, timeout=timeout, check=check, root=False)


class StateStore:
    def __init__(self, path: Path):
        self.path = path
        if path.exists():
            self.data = redact_sensitive(load_json(path))
        else:
            self.data = {"version": 1, "created_at": utc_now(), "updated_at": utc_now(), "sites": {}}
        if not isinstance(self.data.get("sites"), dict):
            self.data["sites"] = {}

    def save(self) -> None:
        self.data["updated_at"] = utc_now()
        atomic_write_json(self.path, redact_sensitive(self.data))

    def site(self, key: str) -> dict[str, Any]:
        sites = self.data.setdefault("sites", {})
        site = sites.setdefault(key, {})
        return site


class Migrator:
    def __init__(self, config: Mapping[str, Any], *, config_path: Path):
        self.config = dict(config)
        self.config_path = config_path
        token_env = str(self.config.get("runcloud_token_env", "RUNCLOUD_API_TOKEN"))
        token = os.environ.get(token_env)
        if not token:
            raise MigrationError(f"Environment variable {token_env} is not set")
        self.rc = RunCloudClient(token, str(self.config.get("runcloud_api_base", RUNCLOUD_BASE_URL)))
        self.source_server_id = self._required_int("source_server_id")
        self.destination_server_id = self._required_int("destination_server_id")
        state_path = Path(str(self.config.get("state_file", "./runcloud-migration-state.json")))
        if not state_path.is_absolute():
            state_path = (config_path.parent / state_path).resolve()
        self.state = StateStore(state_path)
        self.source_server: dict[str, Any] = {}
        self.destination_server: dict[str, Any] = {}
        self.destination_user: dict[str, Any] = {}
        self._backup_integration_cache: dict[str, Any] | None = None
        self.cloudflare: CloudflareClient | None = None
        cf_cfg = dict(self.config.get("cloudflare", {}))
        if normalize_bool(cf_cfg.get("enabled"), True):
            cf_env = str(cf_cfg.get("api_token_env", "CLOUDFLARE_API_TOKEN"))
            cf_token = os.environ.get(cf_env)
            if cf_token:
                self.cloudflare = CloudflareClient(cf_token, str(self.config.get("cloudflare_api_base", CLOUDFLARE_BASE_URL)))

    def _required_int(self, key: str) -> int:
        value = self.config.get(key)
        try:
            result = int(value)
        except (TypeError, ValueError) as exc:
            raise MigrationError(f"Configuration key {key!r} must be an integer") from exc
        if result <= 0:
            raise MigrationError(f"Configuration key {key!r} must be positive")
        return result

    def prepare(self) -> None:
        if self.source_server_id == self.destination_server_id:
            raise MigrationError("Source and destination server IDs must be different")
        self.source_server = self.rc.get_server(self.source_server_id)
        self.destination_server = self.rc.get_server(self.destination_server_id)
        if not self.source_server:
            raise MigrationError(f"Source server {self.source_server_id} was not found")
        if not self.destination_server:
            raise MigrationError(f"Destination server {self.destination_server_id} was not found")
        for label, server in (("Source", self.source_server), ("Destination", self.destination_server)):
            if "online" in server and not normalize_bool(server.get("online"), True):
                raise MigrationError(f"{label} server {server.get('id')} is not online")
            if "connected" in server and not normalize_bool(server.get("connected"), True):
                raise MigrationError(f"{label} server {server.get('id')} is not connected to RunCloud")
        source_ip = self.source_server.get("ipAddress") or self.source_server.get("ip_address") or self.source_server.get("ipv4")
        destination_ip = self.destination_server.get("ipAddress") or self.destination_server.get("ip_address") or self.destination_server.get("ipv4")
        if source_ip and destination_ip and str(source_ip) == str(destination_ip):
            raise MigrationError("Source and destination servers report the same public IP address")
        destination_stack = str(self.destination_server.get("stack", "")).lower()
        needs_nginx = normalize_bool(self.config.get("nginx", {}).get("enabled"), True)
        needs_hub = normalize_bool(self.config.get("runcloud_hub", {}).get("enabled"), True)
        if (needs_nginx or needs_hub) and ("litespeed" in destination_stack or "ols" in destination_stack):
            raise MigrationError(
                f"Destination stack {destination_stack!r} is not compatible with this script's Nginx/RunCloud Hub steps"
            )
        destination_users = self.rc.list_users(self.destination_server_id)
        desired_user = str(self.config.get("destination_system_user", "runcloud"))
        self.destination_user = self._find_user(destination_users, desired_user)
        self.state.data["source_server"] = self._server_summary(self.source_server)
        self.state.data["destination_server"] = self._server_summary(self.destination_server)
        self.state.data["destination_system_user"] = {
            "id": self.destination_user.get("id"),
            "username": self.destination_user.get("username") or self.destination_user.get("name"),
        }
        self.state.save()

    @staticmethod
    def _server_summary(server: Mapping[str, Any]) -> dict[str, Any]:
        return {
            "id": server.get("id"),
            "name": server.get("name"),
            "ip_address": server.get("ipAddress") or server.get("ip_address") or server.get("ipv4"),
            "stack": server.get("stack"),
            "online": server.get("online"),
            "connected": server.get("connected"),
        }

    @staticmethod
    def _find_user(users: Sequence[Mapping[str, Any]], desired: str) -> dict[str, Any]:
        desired_lower = desired.lower()
        for user in users:
            username = str(user.get("username") or user.get("name") or "")
            if username.lower() == desired_lower:
                return dict(user)
        if desired.isdigit():
            for user in users:
                if str(user.get("id")) == desired:
                    return dict(user)
        available = ", ".join(str(user.get("username") or user.get("name") or user.get("id")) for user in users)
        raise MigrationError(f"Destination system user {desired!r} was not found. Available: {available}")

    @staticmethod
    def _is_wordpress(webapp: Mapping[str, Any]) -> bool:
        app_type = str(webapp.get("type", "")).strip().lower()
        if app_type == "wordpress":
            return True
        combined = " ".join(str(webapp.get(key, "")) for key in ("installer", "application")).lower()
        return "wordpress" in combined

    def inventory(self) -> list[dict[str, Any]]:
        self.prepare()
        log(f"Reading web applications from source server {self.source_server_id}")
        apps = self.rc.list_webapps(self.source_server_id)
        database_catalog = self.rc.list_databases(self.source_server_id)
        inventory: list[dict[str, Any]] = []
        seen_keys: set[str] = set()
        for index, app in enumerate(apps, start=1):
            app_id = int(app["id"])
            log(f"Inspecting {index}/{len(apps)}: {app.get('name')} (ID {app_id})")
            detail = self.rc.get_webapp(self.source_server_id, app_id)
            combined_app = deep_merge(dict(app), detail)
            settings = self.rc.get_settings(self.source_server_id, app_id)
            domains = self.rc.list_domains(self.source_server_id, app_id)
            databases, database_discovery = self._resolve_source_databases(
                combined_app,
                self._linked_databases(settings),
                database_catalog,
            )
            primary = self._primary_domain(domains)
            site_key = self._site_key(combined_app, primary)
            seen_keys.add(site_key)
            summary = {
                "key": site_key,
                "source_present": True,
                "webapp": self._webapp_summary(combined_app),
                "domains": domains,
                "primary_domain": primary,
                "databases": databases,
                "database_discovery": database_discovery,
                "wordpress_candidate": self._is_wordpress(combined_app),
                "dns_mode": self._dns_mode(domains),
            }
            site_state = self.state.site(site_key)
            site_state.setdefault("created_at", utc_now())
            site_state["updated_at"] = utc_now()
            site_state["status"] = site_state.get("status") or "DISCOVERED"
            site_state["source"] = summary
            inventory.append(summary)
        for old_key, old_site in self.state.data.get("sites", {}).items():
            if old_key not in seen_keys and isinstance(old_site.get("source"), dict):
                old_site["source"]["source_present"] = False
                old_site["updated_at"] = utc_now()
        self.state.save()
        return inventory

    @staticmethod
    def _linked_databases(settings: Mapping[str, Any]) -> list[dict[str, Any]]:
        candidates: list[Any] = []
        for key in ("databases", "database", "linkedDatabases", "linked_databases"):
            value = settings.get(key)
            if isinstance(value, list):
                candidates.extend(value)
            elif isinstance(value, dict):
                candidates.append(value)
        result: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in candidates:
            if not isinstance(item, dict):
                continue
            db_id = item.get("id") or item.get("databaseId") or item.get("database_id")
            key = str(db_id or item.get("name"))
            if key in seen:
                continue
            seen.add(key)
            result.append(dict(item))
        return result

    @staticmethod
    def _database_name_key(value: Any) -> str:
        return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())

    @classmethod
    def _resolve_source_databases(
        cls,
        webapp: Mapping[str, Any],
        linked_databases: Sequence[Mapping[str, Any]],
        database_catalog: Sequence[Mapping[str, Any]],
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if linked_databases:
            return [dict(item) for item in linked_databases], {"method": "linked", "confidence": "high"}

        app_name = str(webapp.get("name") or "").strip()
        if not app_name:
            return [], {"method": "unavailable", "reason": "webapp has no name"}

        exact = [
            dict(db) for db in database_catalog
            if str(db.get("name") or "").strip().lower() == app_name.lower()
        ]
        if len(exact) == 1:
            return exact, {
                "method": "exact_name_match",
                "confidence": "high",
                "webapp_name": app_name,
                "database": {"id": exact[0].get("id"), "name": exact[0].get("name")},
            }
        if len(exact) > 1:
            return [], {
                "method": "ambiguous_exact_name_match",
                "confidence": "none",
                "webapp_name": app_name,
                "candidates": [
                    {"id": db.get("id"), "name": db.get("name")} for db in exact
                ],
            }

        app_key = cls._database_name_key(app_name)
        normalized = [
            dict(db) for db in database_catalog
            if app_key and cls._database_name_key(db.get("name")) == app_key
        ]
        if len(normalized) == 1:
            return normalized, {
                "method": "normalized_name_match",
                "confidence": "high",
                "webapp_name": app_name,
                "database": {"id": normalized[0].get("id"), "name": normalized[0].get("name")},
            }

        ranked = []
        for db in database_catalog:
            db_name = str(db.get("name") or "").strip()
            if not db_name:
                continue
            score = difflib.SequenceMatcher(None, app_key, cls._database_name_key(db_name)).ratio()
            if score >= 0.60:
                ranked.append({"id": db.get("id"), "name": db_name, "similarity": round(score, 3)})
        ranked.sort(key=lambda item: (-item["similarity"], str(item["name"]).lower()))
        return [], {
            "method": "no_safe_match",
            "confidence": "none",
            "webapp_name": app_name,
            "candidates": ranked[:10],
        }

    @staticmethod
    def _primary_domain(domains: Sequence[Mapping[str, Any]]) -> str | None:
        for domain in domains:
            if str(domain.get("type", "")).lower() == "primary":
                return clean_domain(str(domain.get("name", "")))
        for domain in domains:
            if domain.get("name"):
                return clean_domain(str(domain["name"]))
        return None

    @staticmethod
    def _site_key(webapp: Mapping[str, Any], primary_domain: str | None) -> str:
        return clean_domain(primary_domain) if primary_domain else safe_name(str(webapp.get("name") or webapp.get("id")))

    @staticmethod
    def _webapp_summary(app: Mapping[str, Any]) -> dict[str, Any]:
        server_user = app.get("serverUser") if isinstance(app.get("serverUser"), dict) else {}
        return {
            "id": app.get("id"),
            "name": app.get("name"),
            "type": app.get("type"),
            "stack": app.get("stack"),
            "php_version": app.get("phpVersion") or app.get("php_version"),
            "root_path": app.get("rootPath") or app.get("root_path"),
            "public_path": app.get("publicPath") or app.get("public_path"),
            "server_user_id": app.get("server_user_id") or app.get("serverUserId") or server_user.get("id"),
        }

    @staticmethod
    def _dns_mode(domains: Sequence[Mapping[str, Any]]) -> str:
        integrations = {str(item.get("dns_integration", "none")).lower() for item in domains}
        if "cloudflare" in integrations:
            return "runcloud_cloudflare"
        return "manual_or_external"

    def preflight_sites(self, sites: Sequence[dict[str, Any]]) -> None:
        """Run all read-only checks required before starting a clone."""
        self.prepare()
        destination_apps = self.rc.list_webapps(self.destination_server_id)
        destination_dbs = self.rc.list_databases(self.destination_server_id)
        clone_cfg = dict(self.config.get("clone", {}))
        allow_existing = normalize_bool(clone_cfg.get("allow_existing_destination"), False)
        cf_cfg = dict(self.config.get("cloudflare", {}))
        source_ip = self._source_ip()
        destination_ip = self._destination_ip()
        source_ipv6 = str(cf_cfg.get("source_ipv6")) if cf_cfg.get("source_ipv6") else None
        destination_ipv6 = str(cf_cfg.get("destination_ipv6")) if cf_cfg.get("destination_ipv6") else None
        update_only_source = normalize_bool(cf_cfg.get("update_only_records_pointing_to_source"), True)

        for site in sites:
            source = site.get("source", {})
            primary = source.get("primary_domain") or source.get("key") or "unknown-site"
            checks: dict[str, Any] = {}
            errors: list[str] = []
            source_app = source.get("webapp", {})
            databases = source.get("databases", [])
            destination_name = ""
            destination_db_name = ""

            if not source.get("source_present", True):
                errors.append("source application is no longer present")
            if not source.get("wordpress_candidate"):
                errors.append("source application is not identified as WordPress")
            if not source_app.get("id"):
                errors.append("source application ID is missing")
            if not databases:
                errors.append("no linked source database was found")

            if source_app.get("id") and databases:
                source_db = databases[0]
                source_db_name = str(
                    source_db.get("name")
                    or source_db.get("databaseName")
                    or f"db_{source_db.get('id') or source_db.get('databaseId')}"
                )
                destination_name = safe_name(
                    str(source_app.get("name") or primary) + str(clone_cfg.get("app_name_suffix", ""))
                )
                destination_db_name = safe_db_name(
                    source_db_name + str(clone_cfg.get("database_name_suffix", ""))
                )
                existing_app = self._find_app_by_name(destination_apps, destination_name)
                existing_db = any(
                    str(db.get("name", "")).lower() == destination_db_name.lower()
                    for db in destination_dbs
                )
                recorded_destination = self._is_recorded_destination(site, existing_app)
                php_version = (
                    (existing_app or {}).get("phpVersion")
                    or (existing_app or {}).get("php_version")
                    or source_app.get("php_version")
                )
                planned_php_version = str(clone_cfg.get("destination_php_version") or php_version or "")
                checks["destination_names"] = {
                    "webapp": destination_name,
                    "database": destination_db_name,
                    "webapp_exists": bool(existing_app),
                    "database_exists": existing_db,
                    "resuming_recorded_destination": recorded_destination,
                }
                if normalize_bool(self.config.get("runcloud_hub", {}).get("enabled"), True):
                    minimum_php = int(self.config.get("runcloud_hub", {}).get("minimum_php_major", 8))
                    detected_php_major = php_major_version(planned_php_version)
                    checks["runcloud_cache_compatibility"] = {
                        "php_version": php_version,
                        "planned_php_version": planned_php_version,
                        "php_major": detected_php_major,
                        "minimum_php_major": minimum_php,
                    }
                    if detected_php_major is not None and detected_php_major < minimum_php:
                        errors.append(
                            f"RunCache requires PHP {minimum_php}.0+ but the destination PHP target is {planned_php_version}"
                        )
                if existing_app and not allow_existing and not recorded_destination:
                    errors.append(f"destination web application {destination_name!r} already exists")
                if existing_db and not existing_app:
                    errors.append(f"destination database {destination_db_name!r} already exists")

            names = self._dns_names(site)
            checks["cloudflare"] = {"enabled": normalize_bool(cf_cfg.get("enabled"), True), "records": []}
            if not self.cloudflare:
                errors.append("Cloudflare API token is not configured or the client is disabled")
            elif not names:
                errors.append("no DNS names were found for the application")
            else:
                for name in names:
                    record_check: dict[str, Any] = {"name": name}
                    try:
                        zone = self.cloudflare.find_zone(
                            name,
                            str(cf_cfg.get("account_id")) if cf_cfg.get("account_id") else None,
                        )
                        if not zone:
                            raise MigrationError("Cloudflare zone was not found or is not accessible")
                        records = self.cloudflare.list_records(str(zone["id"]), name=name)
                        record_check["zone"] = zone.get("name")
                        record_check["record_count"] = len(records)
                        address_records = [
                            record for record in records if str(record.get("type")) in {"A", "AAAA"}
                        ]
                        cname_records = [
                            record for record in records if str(record.get("type")) == "CNAME"
                        ]
                        if not address_records and not cname_records:
                            raise MigrationError("no A, AAAA, or CNAME record was found")
                        for record in address_records:
                            record_type = str(record.get("type"))
                            content = str(record.get("content", ""))
                            if record_type == "A":
                                expected = {source_ip, destination_ip}
                                if update_only_source and content not in expected:
                                    raise MigrationError(
                                        f"A record points to {content}, not source {source_ip} or destination {destination_ip}"
                                    )
                            elif not destination_ipv6:
                                raise MigrationError(
                                    "AAAA record exists but cloudflare.destination_ipv6 is not configured"
                                )
                            elif update_only_source and not source_ipv6:
                                raise MigrationError(
                                    "AAAA record exists but cloudflare.source_ipv6 is not configured"
                                )
                            elif update_only_source and source_ipv6 and content not in {source_ipv6, destination_ipv6}:
                                raise MigrationError(
                                    f"AAAA record points to {content}, not source {source_ipv6} or destination {destination_ipv6}"
                                )
                        for record in cname_records:
                            target = clean_domain(str(record.get("content", "")))
                            if target not in names and target != clean_domain(str(zone.get("name", ""))):
                                raise MigrationError(f"CNAME points outside the migrated names: {target}")
                        record_check["records"] = redact_sensitive(records)
                    except (APIError, MigrationError) as exc:
                        record_check["error"] = str(exc)
                        errors.append(f"Cloudflare {name}: {exc}")
                    checks["cloudflare"]["records"].append(record_check)

            site["preflight"] = {
                "passed": not errors,
                "at": utc_now(),
                "checks": checks,
                "errors": errors,
            }
            site["status"] = "PREFLIGHT_FAILED" if errors else site.get("status", "DISCOVERED")
            self.state.save()

        failures = [
            str(site.get("source", {}).get("primary_domain") or site.get("source", {}).get("key"))
            for site in sites
            if not site.get("preflight", {}).get("passed")
        ]
        if failures:
            raise MigrationError(
                "Preflight failed for: " + ", ".join(failures) + ". Details were saved in the state/report."
            )

    def refresh_selected_sites(self, sites: Sequence[dict[str, Any]]) -> None:
        """Refresh source details for selected apps without scanning every source app."""
        self.prepare()
        database_catalog = self.rc.list_databases(self.source_server_id)
        for site in sites:
            source = site.get("source", {})
            source_app = source.get("webapp", {})
            if not source_app.get("id"):
                raise MigrationError("Selected site has no recorded source application ID")
            app_id = int(source_app["id"])
            detail = self.rc.get_webapp(self.source_server_id, app_id)
            if not detail:
                raise MigrationError(f"Source web application {app_id} was not found during refresh")
            combined_app = deep_merge(dict(source_app), detail)
            settings = self.rc.get_settings(self.source_server_id, app_id)
            domains = self.rc.list_domains(self.source_server_id, app_id)
            primary = self._primary_domain(domains)
            if not primary:
                raise MigrationError(f"Source web application {app_id} has no primary domain")
            source["source_present"] = True
            source["webapp"] = self._webapp_summary(combined_app)
            source["domains"] = domains
            source["primary_domain"] = primary
            databases, database_discovery = self._resolve_source_databases(
                combined_app,
                self._linked_databases(settings),
                database_catalog,
            )
            source["databases"] = databases
            source["database_discovery"] = database_discovery
            source["wordpress_candidate"] = self._is_wordpress(combined_app)
            source["dns_mode"] = self._dns_mode(domains)
            source["refreshed_at"] = utc_now()
        self.state.save()

    def select_sites(self, selectors: Sequence[str] | None, *, all_sites: bool = False) -> list[dict[str, Any]]:
        sites = list(self.state.data.get("sites", {}).items())
        if not sites:
            self.inventory()
            sites = list(self.state.data.get("sites", {}).items())
        if all_sites:
            return [site for _, site in sites if site.get("source", {}).get("wordpress_candidate") and site.get("source", {}).get("source_present", True)]
        if not selectors:
            raise MigrationError("No sites selected. Use --sites domain1,domain2 or --all")
        wanted = {clean_domain(item) if "." in item else item.strip().lower() for item in selectors}
        selected: list[dict[str, Any]] = []
        unmatched = set(wanted)
        for key, site in sites:
            source = site.get("source", {})
            webapp = source.get("webapp", {}) if isinstance(source, dict) else {}
            aliases = {key.lower(), str(webapp.get("name", "")).lower(), str(webapp.get("id", "")).lower()}
            for domain in source.get("domains", []) if isinstance(source, dict) else []:
                if domain.get("name"):
                    aliases.add(clean_domain(str(domain["name"])))
            matches = aliases & wanted
            if matches:
                if not source.get("source_present", True):
                    raise MigrationError(f"Selected site {key!r} is no longer present on the source server; run inventory and review state")
                selected.append(site)
                unmatched -= matches
        if unmatched:
            raise MigrationError(f"Sites not found in inventory: {', '.join(sorted(unmatched))}")
        return selected

    def migrate_sites(self, sites: Sequence[dict[str, Any]], *, continue_on_error: bool = True) -> None:
        self.prepare()
        destination_apps = self.rc.list_webapps(self.destination_server_id)
        destination_dbs = self.rc.list_databases(self.destination_server_id)
        for position, site in enumerate(sites, start=1):
            source = site.get("source", {})
            primary = source.get("primary_domain") or source.get("key")
            log(f"=== Migrating {position}/{len(sites)}: {primary} ===")
            try:
                self._migrate_one(site, destination_apps, destination_dbs)
            except Exception as exc:  # intentional batch boundary
                site["status"] = "FAILED"
                site.setdefault("errors", []).append({"at": utc_now(), "message": str(exc)})
                self.state.save()
                log(f"Migration failed for {primary}: {exc}", level="ERROR")
            if not continue_on_error:
                raise

    def backup_sites(self, sites: Sequence[dict[str, Any]], *, continue_on_error: bool = True) -> None:
        """Create or reconcile scheduled destination backups for already-cloned sites."""
        self.prepare()
        for position, site in enumerate(sites, start=1):
            primary = site.get("source", {}).get("primary_domain") or site.get("source", {}).get("key")
            log(f"=== Backup {position}/{len(sites)}: {primary} ===")
            try:
                destination_app = site.get("destination", {}).get("webapp", {})
                app_id = destination_app.get("id")
                if not app_id:
                    raise MigrationError(f"No destination application is recorded for {primary}")
                settings = self.rc.get_settings(self.destination_server_id, int(app_id))
                databases = self._linked_databases(settings)
                if not databases:
                    databases = list(site.get("destination", {}).get("databases", []))
                if not databases:
                    raise MigrationError(f"No destination database is linked to {primary}")
                self._configure_backup(site, databases[0])
                site["backup_process"] = {"status": "COMPLETED", "at": utc_now()}
                self.state.save()
            except Exception as exc:
                site["backup_process"] = {"status": "FAILED", "at": utc_now(), "error": str(exc)}
                self.state.save()
                log(f"Backup failed for {primary}: {exc}", level="ERROR")
                if not continue_on_error:
                    raise

    def _migrate_one(
        self,
        site: dict[str, Any],
        destination_apps: list[dict[str, Any]],
        destination_dbs: list[dict[str, Any]],
    ) -> None:
        source = site["source"]
        source_app = source["webapp"]
        source_app_id = int(source_app["id"])
        primary = source.get("primary_domain")
        if not primary:
            raise MigrationError("Source application has no primary domain")
        databases = source.get("databases", [])
        if not databases:
            raise MigrationError("No linked database was found in the RunCloud application settings")
        if len(databases) > 1:
            log(f"Multiple linked databases found for {primary}; using the first one", level="WARN")
        source_db = databases[0]
        source_db_id = int(source_db.get("id") or source_db.get("databaseId") or source_db.get("database_id"))
        source_db_name = str(source_db.get("name") or source_db.get("databaseName") or f"db_{source_db_id}")
        clone_cfg = dict(self.config.get("clone", {}))
        destination_name = safe_name(str(source_app.get("name") or primary) + str(clone_cfg.get("app_name_suffix", "")))
        destination_db_name = safe_db_name(source_db_name + str(clone_cfg.get("database_name_suffix", "")))
        destination_db_username = safe_db_name(
            str(clone_cfg.get("database_username") or destination_db_name),
            max_length=32,
        )
        clone_submitted = False
        destination_app = self._find_app_by_name(destination_apps, destination_name)
        recorded_destination = self._is_recorded_destination(site, destination_app)
        if destination_app and not normalize_bool(clone_cfg.get("allow_existing_destination"), False) and not recorded_destination:
            raise MigrationError(
                f"Destination web application {destination_name!r} already exists; "
                "set clone.allow_existing_destination=true only for an intentional resume"
            )
        if not destination_app:
            if any(str(db.get("name", "")).lower() == destination_db_name.lower() for db in destination_dbs):
                raise MigrationError(f"Destination database {destination_db_name!r} already exists")
            body = {
                "destinationName": destination_name,
                "domainName": primary,
                "dnsProvider": "none",
                "www": self._primary_www(source.get("domains", [])),
                "advancedSSL": normalize_bool(clone_cfg.get("advanced_ssl"), True),
                "autoSSL": normalize_bool(clone_cfg.get("auto_ssl"), False),
                "serverDestinationId": self.destination_server_id,
                "databaseClone": True,
                "sourceDatabaseId": source_db_id,
                "databaseDestinationName": destination_db_name,
                "newDatabaseUsername": destination_db_username,
                "user": int(self.destination_user["id"]),
            }
            site["status"] = "CLONING"
            site["clone_request"] = body
            self.state.save()
            log(f"Submitting RunCloud clone request for {primary}")
            response = self.rc.clone_webapp(self.source_server_id, source_app_id, body)
            site["clone_response"] = response
            clone_submitted = True
            destination_app = self._wait_for_destination_app(destination_name)
            destination_apps.append(destination_app)
        else:
            log(f"Destination app {destination_name!r} already exists; verifying it before resuming", level="WARN")
            self._verify_existing_destination(destination_app, primary, destination_db_name, site)
        destination_app_id = int(destination_app["id"])
        detail = self.rc.get_webapp(self.destination_server_id, destination_app_id)
        destination_app = deep_merge(destination_app, detail)
        target_php_version = str(clone_cfg.get("destination_php_version") or "").strip()
        current_php_version = str(
            destination_app.get("phpVersion") or destination_app.get("php_version") or ""
        ).strip()
        if target_php_version and current_php_version.lower() != target_php_version.lower():
            log(
                f"Changing destination PHP for {primary} from "
                f"{current_php_version or 'unknown'} to {target_php_version}"
            )
            php_response = self.rc.change_php_version(
                self.destination_server_id,
                destination_app_id,
                target_php_version,
            )
            site["php_change"] = {
                "status": "REQUESTED",
                "from": current_php_version,
                "to": target_php_version,
                "response": redact_sensitive(php_response),
            }
            self.state.save()
            poll_seconds = max(5, int(clone_cfg.get("php_change_wait_seconds", 30)))
            deadline = time.monotonic() + max(60, poll_seconds * 4)
            while True:
                time.sleep(poll_seconds)
                detail = self.rc.get_webapp(self.destination_server_id, destination_app_id)
                destination_app = deep_merge(destination_app, detail)
                current_php_version = str(
                    destination_app.get("phpVersion") or destination_app.get("php_version") or ""
                ).strip()
                if current_php_version.lower() == target_php_version.lower():
                    site["php_change"]["status"] = "CONFIGURED"
                    break
                if time.monotonic() >= deadline:
                    site["php_change"]["status"] = "TIMEOUT"
                    self.state.save()
                    raise MigrationError(
                        f"Destination PHP version did not change to {target_php_version}; "
                        f"RunCloud still reports {current_php_version or 'unknown'}"
                    )
            self.state.save()
        destination_settings = self.rc.get_settings(self.destination_server_id, destination_app_id)
        destination_databases = self._linked_databases(destination_settings)
        if not destination_databases:
            raise MigrationError("Clone appeared, but no destination linked database was found")
        destination_db = destination_databases[0]
        site["destination"] = {
            "webapp": self._webapp_summary(destination_app),
            "primary_domain": primary,
            "databases": destination_databases,
            "server_id": self.destination_server_id,
        }
        site["status"] = "CLONED"
        self.state.save()
        if clone_submitted:
            settle_seconds = max(0, int(clone_cfg.get("post_clone_wait_seconds", 60)))
            if settle_seconds:
                log(f"Waiting {settle_seconds}s for the cloned application to settle before configuration")
                time.sleep(settle_seconds)
            site["clone_settled_at"] = utc_now()
            self.state.save()
        if normalize_bool(clone_cfg.get("add_alias_domains"), True):
            self._add_alias_domains(site)
        self._configure_wordpress_config(site)
        self._configure_hub(site)
        self._configure_nginx(site)
        self._configure_backup(site, destination_db)
        self._validate_one(site)
        if site.get("validation", {}).get("passed"):
            site["status"] = "READY_FOR_CUTOVER"
        else:
            site["status"] = "VALIDATION_FAILED"
        self.state.save()

    @staticmethod
    def _find_app_by_name(apps: Sequence[Mapping[str, Any]], name: str) -> dict[str, Any] | None:
        for app in apps:
            if str(app.get("name", "")).lower() == name.lower():
                return dict(app)
        return None

    @staticmethod
    def _is_recorded_destination(site: Mapping[str, Any], app: Mapping[str, Any] | None) -> bool:
        recorded_id = site.get("destination", {}).get("webapp", {}).get("id") if isinstance(site.get("destination"), Mapping) else None
        try:
            return bool(recorded_id and app and app.get("id") and int(recorded_id) == int(app["id"]))
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _primary_www(domains: Sequence[Mapping[str, Any]]) -> bool:
        for domain in domains:
            if str(domain.get("type", "")).lower() == "primary":
                return normalize_bool(domain.get("www"), False)
        return False

    def _verify_existing_destination(
        self,
        destination_app: Mapping[str, Any],
        expected_primary: str,
        expected_database_name: str,
        site: Mapping[str, Any],
    ) -> None:
        app_id = int(destination_app["id"])
        recorded_id = site.get("destination", {}).get("webapp", {}).get("id")
        if recorded_id and int(recorded_id) != app_id:
            raise MigrationError(
                f"Destination app collision: state records ID {recorded_id}, but app name now resolves to ID {app_id}"
            )
        domains = self.rc.list_domains(self.destination_server_id, app_id)
        actual_primary = self._primary_domain(domains)
        if actual_primary and clean_domain(actual_primary) != clean_domain(expected_primary):
            raise MigrationError(
                f"Destination app name collision: expected domain {expected_primary}, found {actual_primary}"
            )
        settings = self.rc.get_settings(self.destination_server_id, app_id)
        databases = self._linked_databases(settings)
        if databases:
            names = {str(db.get("name", "")).lower() for db in databases}
            if expected_database_name.lower() not in names:
                raise MigrationError(
                    f"Destination app name collision: expected database {expected_database_name}, found {sorted(names)}"
                )

    def _wait_for_destination_app(self, destination_name: str) -> dict[str, Any]:
        clone_cfg = dict(self.config.get("clone", {}))
        timeout = int(clone_cfg.get("timeout_seconds", 7200))
        interval = max(5, int(clone_cfg.get("poll_interval_seconds", 15)))
        deadline = time.monotonic() + timeout
        last_apps: list[dict[str, Any]] = []
        while time.monotonic() < deadline:
            last_apps = self.rc.list_webapps(self.destination_server_id)
            app = self._find_app_by_name(last_apps, destination_name)
            if app:
                log(f"Destination app {destination_name!r} appeared with ID {app.get('id')}")
                try:
                    settings = self.rc.get_settings(self.destination_server_id, int(app["id"]))
                    if self._linked_databases(settings):
                        return app
                except APIError:
                    pass
                log(f"Destination database is not visible yet: {destination_name}")
                time.sleep(interval)
                continue
            log(f"Waiting for RunCloud clone to finish: {destination_name}")
            time.sleep(interval)
        names = ", ".join(str(app.get("name")) for app in last_apps)
        raise MigrationError(f"Timed out waiting for destination app {destination_name!r}. Current apps: {names}")

    def _add_alias_domains(self, site: dict[str, Any]) -> None:
        destination_app_id = int(site["destination"]["webapp"]["id"])
        existing = self.rc.list_domains(self.destination_server_id, destination_app_id)
        existing_names = {clean_domain(str(item.get("name"))) for item in existing if item.get("name")}
        for domain in site["source"].get("domains", []):
            if str(domain.get("type", "")).lower() == "primary":
                continue
            name = clean_domain(str(domain.get("name", "")))
            if not name or name in existing_names:
                continue
            log(f"Adding alias domain {name}")
            self.rc.add_domain(self.destination_server_id, destination_app_id, domain)
            existing_names.add(name)
        site["destination"]["domains"] = self.rc.list_domains(self.destination_server_id, destination_app_id)
        self.state.save()

    def _configure_wordpress_config(self, site: dict[str, Any]) -> None:
        cfg = dict(self.config.get("wordpress_config", {}))
        if not normalize_bool(cfg.get("enabled"), True):
            site["wordpress_config"] = {"status": "SKIPPED"}
            return
        app_id = int(site["destination"]["webapp"]["id"])
        body = {"disableWpCron": normalize_bool(cfg.get("disable_wp_cron"), True)}
        primary = site["source"]["primary_domain"]
        log(f"Updating WordPress config for {primary}: disableWpCron={body['disableWpCron']}")
        response = self.rc.update_wordpress_config(self.destination_server_id, app_id, body)
        site["wordpress_config"] = {
            "status": "REQUESTED",
            "request": body,
            "response": redact_sensitive(response),
        }
        self.state.save()

    def _configure_hub(self, site: dict[str, Any]) -> None:
        cfg = dict(self.config.get("runcloud_hub", {}))
        if not normalize_bool(cfg.get("enabled"), True):
            site["runcloud_hub"] = {"status": "SKIPPED"}
            return
        app_id = int(site["destination"]["webapp"]["id"])
        php_version = site["destination"]["webapp"].get("php_version")
        minimum_php = int(cfg.get("minimum_php_major", 8))
        detected_php_major = php_major_version(php_version)
        if detected_php_major is not None and detected_php_major < minimum_php:
            raise MigrationError(
                f"RunCache requires PHP {minimum_php}.0+ but destination uses {php_version}; "
                "upgrade PHP before enabling RunCache"
            )
        install_body = {
            "cacheType": cfg.get("cache_type", "native"),
            "redisObjectCache": normalize_bool(cfg.get("redis_object_cache"), False),
            "cacheFolderSize": int(cfg.get("cache_folder_size", 50)),
            "cacheValidMinute": int(cfg.get("cache_valid_minute", 480)),
        }
        update_body = {
            "nginxCacheType": cfg.get("cache_type", "native"),
            "redisObjectCache": normalize_bool(cfg.get("redis_object_cache"), False),
            "cacheFolderSize": int(cfg.get("cache_folder_size", 50)),
            "cacheValidMinute": int(cfg.get("cache_valid_minute", 480)),
        }
        current = None
        try:
            current = self.rc.get_runcloud_hub(self.destination_server_id, app_id)
        except APIError as exc:
            if exc.status not in (400, 404, 422):
                raise
        update_existing = normalize_bool(cfg.get("update_existing"), False)
        if current and update_existing:
            try:
                log(f"RunCloud Hub exists for {site['source']['primary_domain']}; updating settings")
                response = self.rc.update_runcloud_hub(self.destination_server_id, app_id, update_body)
                action = "updated"
            except APIError as exc:
                if exc.status not in (400, 404, 422):
                    raise
                log(f"Hub update was unavailable; requesting installation for {site['source']['primary_domain']}")
                response = self.rc.install_runcloud_hub(self.destination_server_id, app_id, install_body)
                action = "installed"
        elif current:
            log(f"RunCache already exists for {site['source']['primary_domain']}; keeping its current settings")
            response = current
            action = "already_present"
        else:
            log(f"Installing RunCloud Hub for {site['source']['primary_domain']}")
            response = self.rc.install_runcloud_hub(self.destination_server_id, app_id, install_body)
            action = "installed"
        site["runcloud_hub"] = {
            "status": "REQUESTED",
            "action": action,
            "previous": redact_sensitive(current),
            "response": redact_sensitive(response),
        }
        self.state.save()
        wait_seconds = max(0, int(cfg.get("wait_seconds_after_request", 20)))
        if wait_seconds and action != "already_present":
            time.sleep(wait_seconds)
        try:
            verified = self.rc.get_runcloud_hub(self.destination_server_id, app_id)
            site["runcloud_hub"]["status"] = "CONFIGURED"
            site["runcloud_hub"]["verified"] = redact_sensitive(verified)
        except APIError as exc:
            site["runcloud_hub"]["status"] = "REQUESTED_NOT_YET_VERIFIED"
            site["runcloud_hub"]["verification_error"] = str(exc)
        self.state.save()

    def _destination_ip(self) -> str:
        value = self.destination_server.get("ipAddress") or self.destination_server.get("ip_address") or self.destination_server.get("ipv4")
        if not value:
            raise MigrationError("Destination server IP address was not present in the RunCloud response")
        return str(value)

    def _source_ip(self) -> str:
        value = self.source_server.get("ipAddress") or self.source_server.get("ip_address") or self.source_server.get("ipv4")
        if not value:
            raise MigrationError("Source server IP address was not present in the RunCloud response")
        return str(value)

    def _ssh_runner(self) -> SSHRunner:
        ssh_cfg = dict(self.config.get("ssh", {}))
        if not normalize_bool(ssh_cfg.get("enabled"), True):
            raise MigrationError("SSH functionality is disabled in configuration")
        return SSHRunner(ssh_cfg, self._destination_ip())

    def _configure_nginx(self, site: dict[str, Any]) -> None:
        cfg = dict(self.config.get("nginx", {}))
        if not normalize_bool(cfg.get("enabled"), True):
            site["nginx"] = {"status": "SKIPPED"}
            return
        if not normalize_bool(self.config.get("ssh", {}).get("enabled"), True):
            site["nginx"] = {
                "status": "SKIPPED",
                "reason": "SSH disabled; Nginx configuration was not attempted",
            }
            self.state.save()
            log(
                f"Skipping Nginx configuration for {site['source']['primary_domain']}; SSH is disabled",
                level="WARN",
            )
            return
        app_name = safe_name(str(site["destination"]["webapp"]["name"]))
        block_xmlrpc = normalize_bool(cfg.get("block_xmlrpc"), True)
        block_direct = normalize_bool(cfg.get("block_direct_php"), True)
        snippets: list[str] = []
        if block_xmlrpc:
            snippets.append(
                "location = /xmlrpc.php {\n"
                "    deny all;\n"
                "    access_log off;\n"
                "    log_not_found off;\n"
                "}\n"
            )
        if block_direct:
            snippets.append(
                "location ~* ^/(?:wp-content/uploads|wp-includes)/.*\\.php(?:/|$) {\n"
                "    deny all;\n"
                "    access_log off;\n"
                "    log_not_found off;\n"
                "}\n"
            )
        if not snippets:
            site["nginx"] = {"status": "SKIPPED", "reason": "No rules enabled"}
            return
        content = "\n".join(snippets)
        include_template = cfg.get("include_path_template")
        template_b64 = base64.b64encode(str(include_template or "").encode()).decode()
        content_b64 = base64.b64encode(content.encode()).decode()
        config_name = safe_name(str(cfg.get("config_name", "zz-migration-wordpress-security")))
        app_b64 = base64.b64encode(app_name.encode()).decode()
        name_b64 = base64.b64encode(config_name.encode()).decode()
        script = rf"""#!/usr/bin/env bash
set -euo pipefail
APP=$(printf '%s' '{app_b64}' | base64 -d)
CONFIG_NAME=$(printf '%s' '{name_b64}' | base64 -d)
EXPLICIT_TEMPLATE=$(printf '%s' '{template_b64}' | base64 -d)
CONTENT_B64='{content_b64}'

if [[ ! "$APP" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Unsafe app name: $APP" >&2
  exit 21
fi

resolve_target() {{
  if [[ -n "$EXPLICIT_TEMPLATE" ]]; then
    local target="${{EXPLICIT_TEMPLATE//\{{app\}}/$APP}}"
    printf '%s\n' "$target"
    return 0
  fi

  local files=()
  [[ -f "/etc/nginx-rc/conf.d/${{APP}}.conf" ]] && files+=("/etc/nginx-rc/conf.d/${{APP}}.conf")
  [[ -d "/etc/nginx-rc/conf.d/${{APP}}.d" ]] && files+=("/etc/nginx-rc/conf.d/${{APP}}.d")
  if [[ ${{#files[@]}} -eq 0 ]]; then
    return 1
  fi

  local include_path
  while IFS= read -r include_path; do
    include_path="${{include_path#include }}"
    include_path="${{include_path%;}}"
    include_path="${{include_path//\"/}}"
    include_path="${{include_path//\'/}}"
    if [[ "$include_path" == /etc/nginx-rc/extra.d/* && "$include_path" == *"$APP"* && "$include_path" == *"*"* ]]; then
      printf '%s\n' "${{include_path/\*/$CONFIG_NAME}}"
      return 0
    fi
  done < <(grep -RhoE 'include[[:space:]]+/etc/nginx-rc/extra\\.d/[^;]+;' "${{files[@]}}" 2>/dev/null | sort -u)
  return 1
}}

TARGET=$(resolve_target || true)
if [[ -z "$TARGET" ]]; then
  echo "Could not find an app-specific /etc/nginx-rc/extra.d include for $APP." >&2
  echo "Set nginx.include_path_template after inspecting /etc/nginx-rc/conf.d/${{APP}}.d/main.conf." >&2
  exit 20
fi
if [[ "$TARGET" != /etc/nginx-rc/extra.d/* || "$TARGET" != *.conf ]]; then
  echo "Refusing unsafe Nginx target: $TARGET" >&2
  exit 22
fi

mkdir -p "$(dirname "$TARGET")"
BACKUP=""
if [[ -f "$TARGET" ]]; then
  BACKUP="${{TARGET}}.migration-backup.$(date +%s)"
  cp -a "$TARGET" "$BACKUP"
fi
printf '%s' "$CONTENT_B64" | base64 -d > "${{TARGET}}.tmp"
chmod 0644 "${{TARGET}}.tmp"
mv "${{TARGET}}.tmp" "$TARGET"

if ! nginx-rc -t; then
  echo "Nginx test failed; rolling back $TARGET" >&2
  rm -f "$TARGET"
  if [[ -n "$BACKUP" && -f "$BACKUP" ]]; then
    mv "$BACKUP" "$TARGET"
  fi
  nginx-rc -t || true
  exit 23
fi
systemctl reload nginx-rc
printf 'TARGET=%s\n' "$TARGET"
printf 'BACKUP=%s\n' "$BACKUP"
"""
        try:
            runner = self._ssh_runner()
            result = runner.run_script(script, timeout=180, check=True, root=True)
        except (SSHError, MigrationError) as exc:
            site["nginx"] = {
                "status": "SKIPPED",
                "reason": "SSH login, permissions, or nginx-rc access unavailable",
                "error": str(exc),
            }
            if isinstance(exc, SSHError):
                site["nginx"].update({"stdout": exc.stdout, "stderr": exc.stderr})
            self.state.save()
            log(
                f"Skipping Nginx configuration for {site['source']['primary_domain']}: {exc}",
                level="WARN",
            )
            return
        output: dict[str, str] = {}
        for line in result.stdout.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                if key in {"TARGET", "BACKUP"}:
                    output[key.lower()] = value
        site["nginx"] = {
            "status": "CONFIGURED",
            "block_xmlrpc": block_xmlrpc,
            "block_direct_php": block_direct,
            **output,
        }
        self.state.save()

    def _backup_integration(self) -> dict[str, Any]:
        if self._backup_integration_cache is not None:
            return self._backup_integration_cache
        cfg = dict(self.config.get("backup", {}))
        configured_id = cfg.get("integration_id")
        integrations = self.rc.list_integrations()
        if configured_id:
            try:
                integration_id = int(configured_id)
            except (TypeError, ValueError) as exc:
                raise MigrationError("backup.integration_id must be an integer") from exc
            matches = [item for item in integrations if str(item.get("id")) == str(integration_id)]
            if not matches:
                raise MigrationError(f"Configured backup integration ID {integration_id} was not found")
        else:
            wanted = str(cfg.get("integration_label", "Backblaze B2")).strip().lower()
            matches = []
            for item in integrations:
                labels = {
                    str(item.get("label", "")).strip().lower(),
                    str(item.get("service", "")).strip().lower(),
                }
                if wanted in labels or any(wanted in label for label in labels if label):
                    matches.append(item)
            if not matches:
                raise MigrationError(
                    f"No RunCloud external backup integration matching {cfg.get('integration_label', 'Backblaze B2')!r} was found"
                )
            if len(matches) > 1:
                descriptions = [f"{item.get('id')}: {item.get('label') or item.get('service')}" for item in matches]
                raise MigrationError(
                    "Multiple matching RunCloud backup integrations were found; set backup.integration_id explicitly: "
                    + ", ".join(descriptions)
                )
        integration = dict(matches[0])
        if not integration.get("id"):
            raise MigrationError(f"RunCloud backup integration has no ID: {redact_sensitive(integration)}")
        self._backup_integration_cache = {
            "id": int(integration["id"]),
            "label": integration.get("label") or integration.get("service") or "external",
            "service": integration.get("service"),
        }
        log(
            f"Using RunCloud backup integration {self._backup_integration_cache['id']} "
            f"({self._backup_integration_cache['label']})"
        )
        return self._backup_integration_cache

    def _backup_request_body(self, site: Mapping[str, Any], destination_db: Mapping[str, Any]) -> dict[str, Any]:
        cfg = dict(self.config.get("backup", {}))
        app_id = int(site["destination"]["webapp"]["id"])
        db_id = int(destination_db.get("id") or destination_db.get("databaseId") or destination_db.get("database_id"))
        storage = str(cfg.get("storage", "external")).strip().lower()
        primary = site["source"]["primary_domain"]
        body: dict[str, Any] = {
            "name": safe_backup_name(f"{cfg.get('name_prefix', 'Migrated')} {primary}"),
            "webApplicationId": app_id,
            "databaseId": db_id,
            "backupType": "full",
            "storage": storage,
            "format": cfg.get("format", "tar"),
            "frequency": cfg.get("frequency", "1 day"),
            "retention": cfg.get("retention", "1 week"),
            "excludeDevelopmentFiles": normalize_bool(cfg.get("exclude_development_files"), True),
            "excludeWordpressCacheFiles": normalize_bool(cfg.get("exclude_wordpress_cache_files"), True),
            "successNotification": normalize_bool(cfg.get("success_notification"), True),
            "failNotification": normalize_bool(cfg.get("fail_notification"), True),
            "excludeFile": list(cfg.get("exclude_file", [])),
            "excludeTable": list(cfg.get("exclude_table", [])),
        }
        if storage == "external":
            body["integrationId"] = self._backup_integration()["id"]
        elif storage not in {"runcloud", "local"}:
            raise MigrationError(f"Unsupported backup.storage {storage!r}; use external, runcloud, or local")
        return body

    @staticmethod
    def _backup_record_request(site: Mapping[str, Any]) -> Mapping[str, Any] | None:
        request = site.get("backup", {}).get("request")
        return request if isinstance(request, Mapping) else None

    def _configure_backup(self, site: dict[str, Any], destination_db: Mapping[str, Any]) -> None:
        cfg = dict(self.config.get("backup", {}))
        if not normalize_bool(cfg.get("enabled"), True):
            site["backup"] = {"status": "SKIPPED"}
            self.state.save()
            return
        body = self._backup_request_body(site, destination_db)
        primary = site["source"]["primary_domain"]
        existing = site.get("backup", {}) if isinstance(site.get("backup"), Mapping) else {}
        existing_id = existing.get("backup_id")
        existing_request = self._backup_record_request(site)
        if existing_id and existing_request:
            existing_storage = str(existing_request.get("storage", "")).lower()
            target_storage = str(body.get("storage", "")).lower()
            if existing_storage == target_storage == "external":
                comparable = ("format", "frequency", "retention", "excludeDevelopmentFiles",
                              "excludeWordpressCacheFiles", "successNotification", "failNotification",
                              "excludeFile", "excludeTable")
                if all(existing_request.get(key) == body.get(key) for key in comparable):
                    log(f"Backup instance {existing_id} already matches the requested B2 schedule for {primary}; skipping")
                    return
                update_body = {key: body[key] for key in (
                    "name", "format", "frequency", "retention", "excludeDevelopmentFiles",
                    "excludeWordpressCacheFiles", "successNotification", "failNotification",
                    "excludeFile", "excludeTable",
                )}
                log(f"Updating backup instance {existing_id} for {primary}")
                response = self.rc.update_backup(int(existing_id), update_body)
                site["backup"] = {
                    **dict(existing),
                    "status": "UPDATED",
                    "backup_id": int(existing_id),
                    "request": body,
                    "update_response": redact_sensitive(response),
                }
                self.state.save()
                if normalize_bool(cfg.get("run_immediately"), True):
                    log(f"Starting on-demand backup for {primary}")
                    site["backup"]["run_response"] = self.rc.run_backup(int(existing_id))
                    site["backup"]["status"] = "ON_DEMAND_REQUESTED"
                    self.state.save()
                return
            log(
                f"Existing backup {existing_id} for {primary} uses {existing_storage or 'unknown'} storage; "
                "creating the requested external B2 backup and leaving the old instance unchanged",
                level="WARN",
            )
            body["name"] = safe_backup_name(f"{cfg.get('name_prefix', 'Migrated')} B2 {primary}")
        log(f"Creating new destination backup instance for {primary}")
        response = self.rc.create_backup(body)
        backup_id = response.get("id") or response.get("backupId")
        if not backup_id:
            raise MigrationError(f"RunCloud backup creation did not return an ID: {response}")
        backup_state: dict[str, Any] = {
            "status": "CREATED",
            "backup_id": int(backup_id),
            "request": body,
            "response": response,
        }
        if existing_id:
            backup_state["previous_backup_id"] = int(existing_id)
        site["backup"] = backup_state
        self.state.save()
        if normalize_bool(cfg.get("run_immediately"), True):
            log(f"Starting on-demand backup for {primary}")
            run_response = self.rc.run_backup(int(backup_id))
            site["backup"]["status"] = "ON_DEMAND_REQUESTED"
            site["backup"]["run_response"] = run_response
            self.state.save()

    def validate_sites(self, sites: Sequence[dict[str, Any]]) -> None:
        self.prepare()
        for site in sites:
            primary = site.get("source", {}).get("primary_domain")
            log(f"Validating {primary}")
            try:
                self._validate_one(site)
                if site.get("validation", {}).get("passed"):
                    if site.get("status") not in {"DNS_UPDATED", "LIVE"}:
                        site["status"] = "READY_FOR_CUTOVER"
                else:
                    site["status"] = "VALIDATION_FAILED"
            except Exception as exc:
                site["validation"] = {"passed": False, "at": utc_now(), "error": str(exc)}
                site["status"] = "VALIDATION_FAILED"
                log(f"Validation error for {primary}: {exc}", level="ERROR")
            self.state.save()

    def _validate_one(self, site: dict[str, Any]) -> None:
        cfg = dict(self.config.get("validation", {}))
        if not normalize_bool(cfg.get("enabled"), True):
            site["validation"] = {"passed": True, "status": "SKIPPED", "at": utc_now()}
            return
        if not site.get("destination", {}).get("webapp", {}).get("id"):
            raise MigrationError("Destination application is not recorded")
        primary = clean_domain(str(site["source"]["primary_domain"]))
        destination_ip = self._destination_ip()
        results: dict[str, Any] = {"at": utc_now(), "checks": {}}
        home_status = self._http_status(destination_ip, primary, "/", int(cfg.get("http_timeout_seconds", 20)))
        results["checks"]["home"] = {"status": home_status}
        login_status = self._http_status(destination_ip, primary, "/wp-login.php", int(cfg.get("http_timeout_seconds", 20)))
        results["checks"]["wp_login"] = {"status": login_status}
        allowed_home = {int(value) for value in cfg.get("allow_home_statuses", [])}
        allowed_login = {int(value) for value in cfg.get("allow_wp_login_statuses", [])}
        pass_home = home_status in allowed_home
        pass_login = login_status in allowed_login
        pass_wp_cli = True
        if normalize_bool(cfg.get("wp_cli"), True) and normalize_bool(self.config.get("ssh", {}).get("enabled"), True):
            wp_result = self._validate_wp_cli(site)
            results["checks"]["wp_cli"] = wp_result
            pass_wp_cli = wp_result.get("passed", False)
        pass_nginx = True
        nginx_enabled = normalize_bool(self.config.get("nginx", {}).get("enabled"), True)
        nginx_state = site.get("nginx", {})
        if nginx_enabled:
            if nginx_state.get("status") != "CONFIGURED":
                pass_nginx = False
                results["checks"]["nginx"] = {
                    "passed": False,
                    "status": nginx_state.get("status") or "NOT_CONFIGURED",
                    "error": "Required Nginx security rules were not configured",
                }
            elif normalize_bool(cfg.get("test_nginx_rules"), True):
                try:
                    nginx_result = self._validate_nginx_rules(site)
                except (SSHError, MigrationError) as exc:
                    nginx_result = {
                        "passed": False,
                        "status": "SKIPPED",
                        "error": f"Nginx runtime check skipped: {exc}",
                    }
                    log(
                        f"Skipping Nginx runtime check for {primary}: {exc}",
                        level="WARN",
                    )
                results["checks"]["nginx"] = nginx_result
                pass_nginx = nginx_result.get("passed", False)
        nginx_required = normalize_bool(cfg.get("nginx_required"), False)
        results["nginx_required"] = nginx_required
        results["passed"] = bool(pass_home and pass_login and pass_wp_cli and (pass_nginx or not nginx_required))
        if not pass_nginx and not nginx_required:
            results["warnings"] = [
                "Nginx security-rule runtime checks failed; migration may continue, but manual review is required.",
            ]
            log(
                f"Nginx security checks failed for {primary}; recording a warning and continuing because "
                "validation.nginx_required=false",
                level="WARN",
            )
        site["validation"] = results
        self.state.save()

    @staticmethod
    def _http_status(ip: str, host: str, path: str, timeout: int) -> int:
        try:
            connection = http.client.HTTPConnection(ip, 80, timeout=timeout)
            connection.request("GET", path, headers={"Host": host, "User-Agent": USER_AGENT, "Connection": "close"})
            response = connection.getresponse()
            status = response.status
            location = response.getheader("Location")
            response.read(4096)
            connection.close()
            if status in {301, 302, 303, 307, 308} and location:
                parsed = urllib.parse.urlparse(location)
                if parsed.scheme.lower() == "https":
                    https_path = parsed.path or path
                    if parsed.query:
                        https_path += "?" + parsed.query
                    try:
                        return Migrator._https_status(ip, host, https_path, timeout)
                    except MigrationError:
                        # A destination certificate may not exist until DNS cutover.
                        # Preserve the HTTP redirect status so the caller can mark the
                        # runtime security check as deferred rather than pretending 403.
                        return status
            return status
        except (OSError, http.client.HTTPException, socket.timeout) as exc:
            raise MigrationError(f"HTTP check failed for http://{host}{path} through {ip}: {exc}") from exc

    @staticmethod
    def _https_status(ip: str, host: str, path: str, timeout: int) -> int:
        raw_socket: socket.socket | None = None
        tls_socket: ssl.SSLSocket | None = None
        try:
            raw_socket = socket.create_connection((ip, 443), timeout=timeout)
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: {USER_AGENT}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii", errors="strict")
            tls_socket.sendall(request)
            response = http.client.HTTPResponse(tls_socket)
            response.begin()
            response.read(4096)
            return response.status
        except (OSError, ssl.SSLError, http.client.HTTPException, socket.timeout) as exc:
            raise MigrationError(f"HTTPS check failed for https://{host}{path} through {ip}: {exc}") from exc
        finally:
            if tls_socket is not None:
                try:
                    tls_socket.close()
                except OSError:
                    pass
            elif raw_socket is not None:
                try:
                    raw_socket.close()
                except OSError:
                    pass

    def _validate_wp_cli(self, site: dict[str, Any]) -> dict[str, Any]:
        webapp = site["destination"]["webapp"]
        root_path = str(webapp.get("root_path") or "")
        public_path = str(webapp.get("public_path") or "")
        if public_path and not public_path.startswith("/"):
            wp_path = f"{root_path.rstrip('/')}/{public_path.strip('/')}"
        else:
            wp_path = public_path or root_path
        if not wp_path:
            return {"passed": False, "error": "Destination root path was not available"}
        username = str(self.destination_user.get("username") or self.destination_user.get("name") or "runcloud")
        quoted_path = shlex.quote(wp_path)
        quoted_user = shlex.quote(username)
        command = (
            "set -e; "
            "if ! command -v wp >/dev/null 2>&1; then echo 'WPCLI_MISSING'; exit 44; fi; "
            f"TARGET_USER={quoted_user}; "
            'if [ "$(id -u)" = 0 ]; then RUN_AS=""; WP_FLAGS="--allow-root"; '
            'elif [ "$(id -un)" = "$TARGET_USER" ]; then RUN_AS=""; WP_FLAGS=""; '
            'elif command -v sudo >/dev/null 2>&1; then RUN_AS="sudo -n -u $TARGET_USER"; '
            'elif command -v runuser >/dev/null 2>&1; then RUN_AS="runuser -u $TARGET_USER --"; WP_FLAGS=""; '
            "else echo 'CANNOT_SWITCH_TO_WEBAPP_USER'; exit 45; fi; "
            f"$RUN_AS wp $WP_FLAGS --path={quoted_path} core is-installed; "
            f"$RUN_AS wp $WP_FLAGS --path={quoted_path} db check --quiet; "
            f"$RUN_AS wp $WP_FLAGS --path={quoted_path} option get home"
        )
        try:
            result = self._ssh_runner().run(command, timeout=180, check=True, root=False)
            return {"passed": True, "stdout": result.stdout.strip()}
        except SSHError as exc:
            if is_ssh_access_error(exc):
                return {
                    "passed": True,
                    "tested": False,
                    "status": "SKIPPED",
                    "reason": "SSH login or privilege access unavailable",
                    "error": str(exc),
                }
            return {
                "passed": False,
                "returncode": exc.returncode,
                "stdout": exc.stdout.strip(),
                "stderr": exc.stderr.strip(),
                "error": str(exc),
            }

    def _validate_nginx_rules(self, site: dict[str, Any]) -> dict[str, Any]:
        primary = clean_domain(str(site["source"]["primary_domain"]))
        ip = self._destination_ip()
        xmlrpc_status = self._http_status(ip, primary, "/xmlrpc.php", 20)
        direct_result: dict[str, Any] = {"tested": False}
        passed_direct = True
        if site.get("nginx", {}).get("block_direct_php"):
            direct_result = self._direct_php_test(site)
            passed_direct = direct_result.get("passed", False)
        redirect_statuses = {301, 302, 303, 307, 308}
        passed_xmlrpc = True
        xmlrpc_deferred = False
        if site.get("nginx", {}).get("block_xmlrpc"):
            passed_xmlrpc = xmlrpc_status in {403, 404}
            if xmlrpc_status in redirect_statuses:
                passed_xmlrpc = True
                xmlrpc_deferred = True
        if direct_result.get("status") in redirect_statuses:
            direct_result["passed"] = True
            direct_result["runtime_deferred_until_ssl"] = True
            passed_direct = True
        return {
            "passed": bool(passed_xmlrpc and passed_direct),
            "xmlrpc_status": xmlrpc_status,
            "xmlrpc_runtime_deferred_until_ssl": xmlrpc_deferred,
            "direct_php": direct_result,
        }

    def _direct_php_test(self, site: dict[str, Any]) -> dict[str, Any]:
        webapp = site["destination"]["webapp"]
        root_path = str(webapp.get("root_path") or "")
        public_path = str(webapp.get("public_path") or "")
        if public_path and not public_path.startswith("/"):
            base_path = f"{root_path.rstrip('/')}/{public_path.strip('/')}"
        else:
            base_path = public_path or root_path
        if not base_path:
            return {"tested": False, "passed": False, "error": "Unknown web root"}
        marker = f"rc-migration-{int(time.time())}"
        filename = f"migration-security-test-{int(time.time())}.php"
        remote_path = f"{base_path.rstrip('/')}/wp-content/uploads/{filename}"
        username = str(self.destination_user.get("username") or self.destination_user.get("name") or "runcloud")
        create_script = rf"""#!/usr/bin/env bash
set -euo pipefail
TARGET={shlex.quote(remote_path)}
mkdir -p "$(dirname "$TARGET")"
printf '%s\n' '<?php echo "{marker}"; ?>' > "$TARGET"
chown {shlex.quote(username)}:{shlex.quote(username)} "$TARGET" || true
chmod 0644 "$TARGET"
"""
        cleanup = f"rm -f {shlex.quote(remote_path)}"
        runner = self._ssh_runner()
        try:
            runner.run_script(create_script, timeout=60, root=True)
            status = self._http_status(self._destination_ip(), clean_domain(str(site["source"]["primary_domain"])), f"/wp-content/uploads/{filename}", 20)
            passed = status in {403, 404}
            return {"tested": True, "passed": passed, "status": status}
        finally:
            runner.run(cleanup, timeout=60, check=False, root=True)

    def cutover_sites(self, sites: Sequence[dict[str, Any]], *, deploy_ssl: bool | None = None) -> None:
        self.prepare()
        if not self.cloudflare:
            raise MigrationError("Cloudflare API token is not configured. Set the configured token environment variable.")
        for site in sites:
            primary = site.get("source", {}).get("primary_domain")
            log(f"Cutting over DNS for {primary}")
            try:
                self._cutover_one(site)
                should_ssl = normalize_bool(self.config.get("ssl", {}).get("deploy_after_cutover"), True) if deploy_ssl is None else deploy_ssl
                if should_ssl:
                    self._deploy_ssl(site)
                site["status"] = "LIVE"
            except Exception as exc:
                site["status"] = "DNS_CUTOVER_FAILED"
                site.setdefault("errors", []).append({"at": utc_now(), "message": str(exc)})
                log(f"Cutover failed for {primary}: {exc}", level="ERROR")
            self.state.save()

    def _cutover_one(self, site: dict[str, Any]) -> None:
        if not site.get("preflight", {}).get("passed"):
            raise MigrationError("Refusing DNS cutover because required preflight checks have not passed")
        if not site.get("validation", {}).get("passed"):
            raise MigrationError("Refusing DNS cutover because destination validation has not passed")
        if site.get("status") == "LIVE":
            log(f"{site['source']['primary_domain']} is already marked LIVE; skipping", level="WARN")
            return
        if not self.cloudflare:
            raise MigrationError("Cloudflare API client is unavailable")

        cf_cfg = dict(self.config.get("cloudflare", {}))
        account_id = cf_cfg.get("account_id")
        source_ip = self._source_ip()
        destination_ip = self._destination_ip()
        source_ipv6 = cf_cfg.get("source_ipv6")
        destination_ipv6 = cf_cfg.get("destination_ipv6")
        names = self._dns_names(site)
        site_names = set(names)
        plan: list[dict[str, Any]] = []
        blockers: list[dict[str, Any]] = []
        no_action: list[dict[str, Any]] = []
        zones_seen: dict[str, dict[str, Any]] = {}

        for name in names:
            zone = self.cloudflare.find_zone(name, str(account_id) if account_id else None)
            if not zone:
                blockers.append({"name": name, "reason": "Cloudflare zone not accessible with configured token"})
                continue
            zone_id = str(zone["id"])
            zones_seen[zone_id] = zone
            records = self.cloudflare.list_records(zone_id, name=name)
            address_records = [record for record in records if str(record.get("type")) in {"A", "AAAA"}]
            cname_records = [record for record in records if str(record.get("type")) == "CNAME"]

            if not address_records:
                if cname_records:
                    for record in cname_records:
                        target = clean_domain(str(record.get("content", "")))
                        if target in site_names or target == clean_domain(str(zone.get("name", ""))):
                            no_action.append({"name": name, "reason": f"CNAME follows {target}", "record": record})
                        else:
                            blockers.append({"name": name, "reason": f"CNAME points outside migrated names: {target}", "record": record})
                else:
                    blockers.append({"name": name, "reason": "No A, AAAA, or CNAME record found"})
                continue

            for record in address_records:
                record_type = str(record.get("type"))
                old_content = str(record.get("content", ""))
                if record_type == "A":
                    new_content = destination_ip
                    expected_source = source_ip
                else:
                    if not destination_ipv6:
                        blockers.append({
                            "name": name,
                            "reason": "AAAA record exists but cloudflare.destination_ipv6 is not configured",
                            "record": record,
                        })
                        continue
                    new_content = str(destination_ipv6)
                    expected_source = str(source_ipv6) if source_ipv6 else None

                if old_content == new_content:
                    no_action.append({"name": name, "reason": f"{record_type} already points to destination", "record": record})
                    continue
                if normalize_bool(cf_cfg.get("update_only_records_pointing_to_source"), True):
                    if expected_source is None:
                        blockers.append({
                            "name": name,
                            "reason": f"Cannot safely verify current {record_type} origin because the source address is not configured",
                            "record": record,
                        })
                        continue
                    if old_content != expected_source:
                        blockers.append({
                            "name": name,
                            "reason": f"{record_type} points to {old_content}, not expected source {expected_source}",
                            "record": record,
                        })
                        continue
                plan.append({
                    "zone_id": zone_id,
                    "zone_name": zone.get("name"),
                    "record_id": str(record["id"]),
                    "name": record.get("name"),
                    "type": record_type,
                    "old_content": old_content,
                    "new_content": new_content,
                    "proxied": record.get("proxied"),
                    "ttl": record.get("ttl"),
                })

        site["dns"] = {
            "status": "PLANNED",
            "planned_at": utc_now(),
            "plan": plan,
            "blockers": blockers,
            "no_action": no_action,
            "changes": site.get("dns", {}).get("changes", []),
        }
        self.state.save()

        if blockers and not normalize_bool(cf_cfg.get("allow_partial_cutover"), False):
            site["dns"]["status"] = "MANUAL_REQUIRED"
            site["status"] = "DNS_MANUAL_REQUIRED"
            self.state.save()
            raise MigrationError(f"Cloudflare cutover has unresolved records; no DNS changes were made: {blockers}")
        if not plan:
            if blockers:
                site["dns"]["status"] = "MANUAL_REQUIRED"
                site["status"] = "DNS_MANUAL_REQUIRED"
                self.state.save()
                raise MigrationError(f"No safe Cloudflare changes are available: {blockers}")
            site["dns"]["status"] = "ALREADY_AT_DESTINATION"
            site["dns"]["at"] = utc_now()
            site["status"] = "DNS_UPDATED"
            self.state.save()
            return

        applied: list[dict[str, Any]] = []
        try:
            for item in plan:
                current_records = self.cloudflare.list_records(item["zone_id"], name=str(item["name"]))
                current = next(
                    (record for record in current_records if str(record.get("id")) == item["record_id"]),
                    None,
                )
                if not current:
                    raise MigrationError(
                        f"Cloudflare record {item['record_id']} disappeared before cutover"
                    )
                if str(current.get("content", "")) != item["old_content"]:
                    raise MigrationError(
                        f"Cloudflare record {item['name']} changed after planning; "
                        f"expected {item['old_content']}, found {current.get('content')}"
                    )
                old_snapshot = {
                    "id": item["record_id"],
                    "zone_id": item["zone_id"],
                    "zone_name": item.get("zone_name"),
                    "name": item.get("name"),
                    "type": item.get("type"),
                    "content": item.get("old_content"),
                    "proxied": item.get("proxied"),
                    "ttl": item.get("ttl"),
                }
                updated = self.cloudflare.patch_record(
                    item["zone_id"], item["record_id"], {"content": item["new_content"]}
                )
                verified_records = self.cloudflare.list_records(item["zone_id"], name=str(item["name"]))
                verified = next(
                    (record for record in verified_records if str(record.get("id")) == item["record_id"]),
                    None,
                )
                if not verified or str(verified.get("content", "")) != item["new_content"]:
                    raise MigrationError(
                        f"Cloudflare did not confirm the new value for {item['name']}"
                    )
                change = {
                    "old": old_snapshot,
                    "new": updated,
                    "new_content": item["new_content"],
                }
                applied.append(change)
                site["dns"]["changes"] = applied
                site["dns"]["status"] = "UPDATING"
                self.state.save()
                log(
                    f"Updated Cloudflare {item['type']} {item['name']}: "
                    f"{item['old_content']} -> {item['new_content']}"
                )
        except Exception as exc:
            rollback_results: list[dict[str, Any]] = []
            if applied and normalize_bool(cf_cfg.get("rollback_on_failure"), True):
                for change in reversed(applied):
                    old = change["old"]
                    try:
                        current_records = self.cloudflare.list_records(
                            str(old["zone_id"]), name=str(old.get("name", ""))
                        )
                        current = next(
                            (record for record in current_records if str(record.get("id")) == str(old["id"])),
                            None,
                        )
                        expected_new = change.get("new_content") or (
                            change.get("new", {}).get("content")
                            if isinstance(change.get("new"), dict)
                            else None
                        )
                        if not current or expected_new is None or str(current.get("content", "")) != str(expected_new):
                            rollback_results.append({
                                "old": old,
                                "success": False,
                                "error": "Refused rollback because the current DNS value changed",
                            })
                            continue
                        restored = self.cloudflare.patch_record(
                            str(old["zone_id"]), str(old["id"]), {"content": old["content"]}
                        )
                        rollback_results.append({"old": old, "restored": restored, "success": True})
                    except Exception as rollback_exc:  # preserve all recovery information
                        rollback_results.append({"old": old, "success": False, "error": str(rollback_exc)})
            site["dns"]["status"] = "FAILED"
            site["dns"]["failure"] = {"at": utc_now(), "error": str(exc), "rollback": rollback_results}
            self.state.save()
            raise MigrationError(f"Cloudflare update failed; rollback results were recorded: {exc}") from exc

        site["dns"]["status"] = "UPDATED"
        site["dns"]["at"] = utc_now()
        site["status"] = "DNS_UPDATED"
        self.state.save()
        if normalize_bool(cf_cfg.get("purge_cache_after_cutover"), False):
            for zone_id in zones_seen:
                self.cloudflare.purge_cache(zone_id)

    def _dns_names(self, site: Mapping[str, Any]) -> list[str]:
        cf_cfg = dict(self.config.get("cloudflare", {}))
        names: list[str] = []
        for domain in site.get("source", {}).get("domains", []):
            raw = domain.get("name")
            if not raw:
                continue
            name = clean_domain(str(raw))
            names.append(name)
            if normalize_bool(cf_cfg.get("include_www"), True) and normalize_bool(domain.get("www"), False):
                names.append(f"www.{name}")
        # Preserve order while removing duplicates.
        return list(dict.fromkeys(names))

    def _deploy_ssl(self, site: dict[str, Any]) -> None:
        cfg = dict(self.config.get("ssl", {}))
        app_id = int(site["destination"]["webapp"]["id"])
        wait_seconds = max(0, int(cfg.get("wait_seconds_before_deploy", 15)))
        if wait_seconds:
            log(f"Waiting {wait_seconds}s before SSL deployment")
            time.sleep(wait_seconds)
        advanced_ssl = normalize_bool(cfg.get("advanced_ssl"), True)
        auto_ssl = normalize_bool(cfg.get("auto_ssl"), False)
        method_response = self.rc.update_ssl_method(
            self.destination_server_id,
            app_id,
            advanced_ssl=advanced_ssl,
            auto_ssl=auto_ssl,
        )
        destination_domains = self.rc.list_domains(self.destination_server_id, app_id)
        wanted_domains = {
            clean_domain(str(domain.get("name")))
            for domain in site.get("source", {}).get("domains", [])
            if domain.get("name")
        }
        deploy_domains = [
            domain for domain in destination_domains
            if domain.get("id") and clean_domain(str(domain.get("name", ""))) in wanted_domains
        ]
        if not deploy_domains:
            raise MigrationError("No destination domains were available for SSL deployment")

        requests: list[dict[str, Any]] = []
        for domain in deploy_domains:
            domain_name = clean_domain(str(domain["name"]))
            log(f"Requesting RunCloud SSL deployment for {domain_name}")
            try:
                response = self.rc.deploy_domain_ssl(
                    self.destination_server_id,
                    app_id,
                    int(domain["id"]),
                    advanced_ssl=advanced_ssl,
                    auto_ssl=auto_ssl,
                    provider=str(cfg.get("provider", "letsencrypt")),
                    authorization_method=str(cfg.get("authorization_method", "http-01")),
                    environment=str(cfg.get("environment", "live")),
                    enable_hsts=normalize_bool(cfg.get("enable_hsts"), True),
                )
            except APIError as exc:
                if exc.status == 403 and "already have ssl installed" in str(exc.body or exc).lower():
                    log(f"SSL is already installed for {domain_name}; treating deployment as complete", level="WARN")
                    response = {
                        "status": "ALREADY_INSTALLED",
                        "message": "RunCloud reports that SSL is already installed",
                        "enableHstsRequested": normalize_bool(cfg.get("enable_hsts"), True),
                    }
                else:
                    raise
            requests.append({
                "domain": domain_name,
                "domain_id": int(domain["id"]),
                "response": redact_sensitive(response),
            })
        already_installed = bool(requests) and all(
            request.get("response", {}).get("status") == "ALREADY_INSTALLED"
            for request in requests
        )
        site["ssl"] = {
            "status": "CONFIGURED" if already_installed else "REQUESTED",
            "at": utc_now(),
            "method_response": redact_sensitive(method_response),
            "requests": requests,
        }

    def rollback_sites(self, sites: Sequence[dict[str, Any]]) -> None:
        self.prepare()
        if not self.cloudflare:
            raise MigrationError("Cloudflare API token is not configured")
        for site in sites:
            primary = site.get("source", {}).get("primary_domain")
            dns = site.get("dns", {})
            changes = dns.get("changes", []) if isinstance(dns, dict) else []
            if not changes:
                log(f"No recorded DNS changes for {primary}; skipping", level="WARN")
                continue
            restored: list[dict[str, Any]] = []
            for change in reversed(changes):
                old = change.get("old", {})
                zone_id = str(old.get("zone_id", ""))
                record_id = str(old.get("id", ""))
                content = old.get("content")
                expected_current = change.get("new_content") or (
                    change.get("new", {}).get("content") if isinstance(change.get("new"), dict) else None
                )
                if not zone_id or not record_id or content is None or expected_current is None:
                    raise MigrationError(f"Incomplete rollback record for {primary}: {old}")
                current_records = self.cloudflare.list_records(zone_id, name=str(old.get("name", "")))
                current = next(
                    (record for record in current_records if str(record.get("id")) == record_id),
                    None,
                )
                if not current or str(current.get("content", "")) != str(expected_current):
                    raise MigrationError(
                        f"Refusing rollback for {old.get('name')}: current DNS value no longer matches "
                        "the recorded destination value"
                    )
                updated = self.cloudflare.patch_record(zone_id, record_id, {"content": content})
                restored.append(updated)
                log(f"Restored {old.get('type')} {old.get('name')} to {content}")
            site["dns"]["rollback"] = {"at": utc_now(), "restored": restored}
            site["dns"]["status"] = "ROLLED_BACK"
            site["status"] = "ROLLED_BACK"
            self.state.save()

    def show_status(self, sites: Sequence[dict[str, Any]] | None = None) -> None:
        selected = list(sites) if sites is not None else list(self.state.data.get("sites", {}).values())
        if not selected:
            print("No sites in state. Run inventory first.")
            return
        headers = ["SITE", "SOURCE APP", "DEST APP", "STATUS", "HUB", "NGINX", "BACKUP", "VALID"]
        rows: list[list[str]] = []
        for site in selected:
            source = site.get("source", {})
            destination = site.get("destination", {})
            rows.append([
                str(source.get("primary_domain") or source.get("key") or "-"),
                str(source.get("webapp", {}).get("id") or "-"),
                str(destination.get("webapp", {}).get("id") or "-"),
                str(site.get("status") or "-"),
                str(site.get("runcloud_hub", {}).get("status") or "-"),
                str(site.get("nginx", {}).get("status") or "-"),
                str(site.get("backup", {}).get("status") or "-"),
                "yes" if site.get("validation", {}).get("passed") else "no",
            ])
        widths = [max(len(headers[index]), *(len(row[index]) for row in rows)) for index in range(len(headers))]
        print("  ".join(headers[index].ljust(widths[index]) for index in range(len(headers))))
        print("  ".join("-" * widths[index] for index in range(len(headers))))
        for row in rows:
            print("  ".join(row[index].ljust(widths[index]) for index in range(len(headers))))


def parse_sites(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def load_config(path: Path) -> dict[str, Any]:
    user_config = load_json(path)
    return deep_merge(DEFAULT_CONFIG, user_config)


def create_run_log(config: Mapping[str, Any], *, config_path: Path, command: str) -> RunLog:
    logs_dir = Path(str(config.get("logs_dir", "./logs"))).expanduser()
    if not logs_dir.is_absolute():
        logs_dir = config_path.parent / logs_dir
    timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    log_path = logs_dir / f"{timestamp}_{safe_name(command)}_{os.getpid()}.json"
    return RunLog(log_path, command=command, config_path=config_path)


def migration_summary(
    migrator: "Migrator | None",
    selected_sites: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    if migrator is None:
        return {}
    sites = list(selected_sites) if selected_sites is not None else list(migrator.state.data.get("sites", {}).values())
    statuses: dict[str, int] = {}
    site_summary: list[dict[str, Any]] = []
    for site in sites:
        status = str(site.get("status") or "UNKNOWN")
        statuses[status] = statuses.get(status, 0) + 1
        source = site.get("source", {})
        destination = site.get("destination", {})
        site_summary.append({
            "domain": source.get("primary_domain") or source.get("key"),
            "status": status,
            "source_app_id": source.get("webapp", {}).get("id"),
            "destination_app_id": destination.get("webapp", {}).get("id"),
            "validation_passed": bool(site.get("validation", {}).get("passed")),
        })
    return {
        "state_file": str(migrator.state.path),
        "site_count": len(sites),
        "statuses": statuses,
        "sites": site_summary,
    }


def require_confirmation(args: argparse.Namespace, action: str) -> None:
    if getattr(args, "yes", False):
        return
    if not sys.stdin.isatty():
        raise MigrationError(f"{action} requires --yes in non-interactive mode")
    answer = input(f"{action}. Type YES to continue: ").strip()
    if answer != "YES":
        raise MigrationError("Cancelled")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Safely migrate WordPress sites between RunCloud servers.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    parser.add_argument("--config", default="runcloud-migrator.json", help="Path to JSON configuration")
    parser.add_argument("--env-file", default=".env", help="Path to dotenv credentials file")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    inventory = subparsers.add_parser("inventory", help="Discover source apps, domains and linked databases")
    inventory.add_argument("--json", action="store_true", help="Print inventory as JSON")

    preflight = subparsers.add_parser("preflight", help="Run read-only checks before cloning")
    group = preflight.add_mutually_exclusive_group(required=True)
    group.add_argument("--sites", help="Comma-separated app names, IDs or domains")
    group.add_argument("--all", action="store_true")

    pilot = subparsers.add_parser("pilot", help="Clone and prepare selected sites without changing DNS")
    pilot.add_argument("--sites", required=True, help="Comma-separated app names, IDs or domains")
    pilot.add_argument("--stop-on-error", action="store_true")
    pilot.add_argument("--yes", action="store_true", help="Skip interactive confirmation")

    migrate = subparsers.add_parser("migrate", help="Clone selected sites or all inventoried sites without changing DNS")
    group = migrate.add_mutually_exclusive_group(required=True)
    group.add_argument("--sites", help="Comma-separated app names, IDs or domains")
    group.add_argument("--all", action="store_true", help="Migrate all inventoried sites")
    migrate.add_argument("--stop-on-error", action="store_true")
    migrate.add_argument("--yes", action="store_true", help="Skip interactive confirmation")

    backup = subparsers.add_parser("backup", help="Create or reconcile scheduled destination backups")
    group = backup.add_mutually_exclusive_group(required=True)
    group.add_argument("--sites", help="Comma-separated app names, IDs or domains")
    group.add_argument("--all", action="store_true", help="Back up all inventoried sites with a destination app")
    backup.add_argument("--stop-on-error", action="store_true")
    backup.add_argument("--yes", action="store_true", help="Skip interactive confirmation")

    validate = subparsers.add_parser("validate", help="Re-run destination tests")
    group = validate.add_mutually_exclusive_group(required=True)
    group.add_argument("--sites", help="Comma-separated app names, IDs or domains")
    group.add_argument("--all", action="store_true")

    status = subparsers.add_parser("status", help="Display migration state")
    status.add_argument("--sites", help="Optional comma-separated selection")

    report = subparsers.add_parser("report", help="Print the detailed migration report as JSON")
    report.add_argument("--sites", help="Optional comma-separated selection")

    cutover = subparsers.add_parser("cutover", help="Explicitly change Cloudflare origin records")
    group = cutover.add_mutually_exclusive_group(required=True)
    group.add_argument("--sites", help="Comma-separated app names, IDs or domains")
    group.add_argument("--all-ready", action="store_true", help="Cut over all sites with successful validation")
    cutover.add_argument("--skip-ssl", action="store_true", help="Do not request RunCloud SSL after DNS update")
    cutover.add_argument("--yes", action="store_true", help="Required confirmation bypass")

    rollback = subparsers.add_parser("rollback", help="Restore Cloudflare records recorded by cutover")
    group = rollback.add_mutually_exclusive_group(required=True)
    group.add_argument("--sites", help="Comma-separated app names, IDs or domains")
    group.add_argument("--all-changed", action="store_true", help="Rollback every site with recorded DNS changes")
    rollback.add_argument("--yes", action="store_true")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    global ACTIVE_RUN_LOG
    parser = build_parser()
    args = parser.parse_args(argv)
    config_path = Path(args.config).expanduser().resolve()
    run_log: RunLog | None = None
    migrator: Migrator | None = None
    tracked_sites: Sequence[Mapping[str, Any]] | None = None
    try:
        env_path = Path(args.env_file).expanduser()
        if not env_path.is_absolute():
            env_path = (config_path.parent / env_path).resolve()
        load_dotenv(env_path)
        config = load_config(config_path)
        run_log = create_run_log(config, config_path=config_path, command=args.command)
        ACTIVE_RUN_LOG = run_log
        run_log.event("INFO", f"Started {args.command} process")
        migrator = Migrator(config, config_path=config_path)

        if args.command == "inventory":
            inventory = migrator.inventory()
            if args.json:
                print(json.dumps(inventory, indent=2))
            else:
                migrator.show_status()
                print(f"\nState file: {migrator.state.path}")
            return 0

        if args.command == "pilot":
            sites = migrator.select_sites(parse_sites(args.sites))
            tracked_sites = sites
            run_log.set_sites(sites)
            migrator.refresh_selected_sites(sites)
            migrator.preflight_sites(sites)
            require_confirmation(args, f"Clone {len(sites)} selected site(s) to the destination without changing DNS")
            migrator.migrate_sites(sites, continue_on_error=not args.stop_on_error)
            migrator.show_status(sites)
            return 0

        if args.command == "migrate":
            if args.all:
                migrator.inventory()
            sites = migrator.select_sites(parse_sites(args.sites), all_sites=args.all)
            tracked_sites = sites
            run_log.set_sites(sites)
            if not args.all:
                migrator.refresh_selected_sites(sites)
            migrator.preflight_sites(sites)
            require_confirmation(args, f"Clone {len(sites)} site(s) to the destination without changing DNS")
            migrator.migrate_sites(sites, continue_on_error=not args.stop_on_error)
            migrator.show_status(sites)
            return 0

        if args.command == "backup":
            if args.all:
                migrator.inventory()
            sites = migrator.select_sites(parse_sites(args.sites), all_sites=args.all)
            sites = [site for site in sites if site.get("destination", {}).get("webapp", {}).get("id")]
            tracked_sites = sites
            run_log.set_sites(sites)
            if not sites:
                raise MigrationError("No selected sites have a recorded destination application")
            require_confirmation(args, f"Create or reconcile B2 backups for {len(sites)} site(s)")
            migrator.backup_sites(sites, continue_on_error=not args.stop_on_error)
            migrator.show_status(sites)
            return 0

        if args.command == "validate":
            migrator.prepare()
            sites = migrator.select_sites(parse_sites(args.sites), all_sites=args.all)
            tracked_sites = sites
            run_log.set_sites(sites)
            migrator.validate_sites(sites)
            migrator.show_status(sites)
            return 0

        if args.command == "status":
            migrator.prepare()
            sites = migrator.select_sites(parse_sites(args.sites)) if args.sites else None
            tracked_sites = sites
            if sites is not None:
                run_log.set_sites(sites)
            migrator.show_status(sites)
            return 0

        if args.command == "preflight":
            if args.all:
                migrator.inventory()
            sites = migrator.select_sites(parse_sites(args.sites), all_sites=args.all)
            tracked_sites = sites
            run_log.set_sites(sites)
            if not args.all:
                migrator.refresh_selected_sites(sites)
            migrator.preflight_sites(sites)
            migrator.show_status(sites)
            return 0

        if args.command == "report":
            migrator.prepare()
            sites = migrator.select_sites(parse_sites(args.sites)) if args.sites else None
            selected = sites if sites is not None else list(migrator.state.data.get("sites", {}).values())
            print(json.dumps(redact_sensitive(selected), indent=2, sort_keys=True))
            return 0

        if args.command == "cutover":
            migrator.prepare()
            if args.all_ready:
                sites = [
                    site for site in migrator.state.data.get("sites", {}).values()
                    if site.get("validation", {}).get("passed") and site.get("status") in {"READY_FOR_CUTOVER", "DNS_CUTOVER_FAILED"}
                ]
            else:
                sites = migrator.select_sites(parse_sites(args.sites))
            tracked_sites = sites
            run_log.set_sites(sites)
            if not sites:
                raise MigrationError("No eligible sites selected for cutover")
            require_confirmation(args, f"CHANGE PUBLIC CLOUDFLARE DNS for {len(sites)} site(s)")
            migrator.cutover_sites(sites, deploy_ssl=not args.skip_ssl)
            migrator.show_status(sites)
            return 0

        if args.command == "rollback":
            migrator.prepare()
            if args.all_changed:
                sites = [site for site in migrator.state.data.get("sites", {}).values() if site.get("dns", {}).get("changes")]
            else:
                sites = migrator.select_sites(parse_sites(args.sites))
            tracked_sites = sites
            run_log.set_sites(sites)
            if not sites:
                raise MigrationError("No sites have recorded DNS changes")
            require_confirmation(args, f"ROLL BACK CLOUDFLARE DNS for {len(sites)} site(s)")
            migrator.rollback_sites(sites)
            migrator.show_status(sites)
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 2
    except KeyboardInterrupt:
        eprint("Interrupted")
        if run_log is not None:
            run_log.finish("INTERRUPTED", summary=migration_summary(migrator, tracked_sites), error="Interrupted")
        return 130
    except MigrationError as exc:
        eprint(f"ERROR: {exc}")
        if run_log is not None:
            run_log.finish("FAILED", summary=migration_summary(migrator, tracked_sites), error=str(exc))
        return 1
    except subprocess.TimeoutExpired as exc:
        eprint(f"ERROR: command timed out: {exc}")
        if run_log is not None:
            run_log.finish("FAILED", summary=migration_summary(migrator, tracked_sites), error=f"Command timed out: {exc}")
        return 1
    finally:
        if run_log is not None:
            if run_log.data.get("status") == "RUNNING":
                run_log.finish("COMPLETED", summary=migration_summary(migrator, tracked_sites))
            else:
                run_log.finish(str(run_log.data.get("status")), summary=migration_summary(migrator, tracked_sites))
            print(f"Run log: {run_log.path}")
        ACTIVE_RUN_LOG = None


if __name__ == "__main__":
    raise SystemExit(main())
