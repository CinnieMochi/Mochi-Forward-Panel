"""Web UI for managing nftables port forwarding rules.

Run behind a reverse proxy with TLS.  The process needs root privileges only
because nftables and sysctl require them; it never places user input in a shell
command.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import math
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone, tzinfo
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Iterator
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from flask import Flask, abort, current_app, flash, g, jsonify, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

from monitoring import TrafficMonitor, probe_tcp, prune_traffic_buckets, reset_counter_baselines
from nft_manager import ForwardRule, NftManager, NftOperationError


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
EMAIL_RE = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]+$")
LOGIN_WINDOW_SECONDS = max(60, int(os.environ.get("PANEL_LOGIN_WINDOW_SECONDS", "600")))
LOGIN_MAX_ATTEMPTS = max(5, int(os.environ.get("PANEL_LOGIN_MAX_ATTEMPTS", "20")))
MAX_AVATAR_BYTES = 5 * 1024 * 1024
_apply_lock = threading.RLock()
UTC_TIME_FORMAT = "%Y-%m-%d %H:%M:%S UTC"


def _resolve_panel_timezone() -> tzinfo:
    """Resolve PANEL_TIMEZONE, falling back to Asia/Shanghai and then UTC.

    A host without any tz database must still boot, so candidates that cannot
    be loaded are skipped instead of raised.
    """
    requested = (os.environ.get("PANEL_TIMEZONE") or "").strip() or "Asia/Shanghai"
    for candidate in (requested, "Asia/Shanghai", "UTC"):
        try:
            return ZoneInfo(candidate)
        except (ZoneInfoNotFoundError, ValueError):
            continue
    return timezone.utc


PANEL_TIMEZONE = _resolve_panel_timezone()
POLICY_INTERVAL_SECONDS = 2
LIVE_CACHE_SECONDS = 2.0
_live_cache_lock = threading.Lock()
_connection_cache: tuple[float, dict[str, object]] = (
    0.0,
    {"ports": {}, "tcp_ports": {}, "udp_ports": {}},
)
_probe_cache: dict[tuple[str, int], tuple[float, dict[str, Any]]] = {}

PANEL_VERSION = "2.0.32"
AGENT_VERSION = "agent-v1.0.4"
AGENT_REMOTE_UPDATE_MIN = (1, 0, 3)
PANEL_UNINSTALL_COMMAND = "curl -fsSL https://raw.githubusercontent.com/CinnieMochi/Mochi-Forward-Panel/main/install.sh -o /tmp/nfp-install.sh && sudo bash /tmp/nfp-install.sh --uninstall --yes --purge"
AGENT_UNINSTALL_COMMAND = """sudo bash -c 'systemctl disable --now mochi-agent 2>/dev/null || true; command -v rc-service >/dev/null 2>&1 && rc-service mochi-agent stop 2>/dev/null || true; rm -f /etc/systemd/system/mochi-agent.service /etc/init.d/mochi-agent /usr/local/sbin/mochi-agent.py /etc/nftables.d/port-forward.conf /etc/sysctl.d/99-mochi-agent-forward.conf /tmp/mochi-agent.sh /tmp/mochi-agent-update.sh /var/log/mochi-agent.log; rm -rf /etc/mochi-agent; rmdir /etc/nftables.d 2>/dev/null || true; if [ -f /run/mochi-agent.pid ]; then kill "$(cat /run/mochi-agent.pid)" 2>/dev/null || true; rm -f /run/mochi-agent.pid; fi; pkill -x mochi-agent 2>/dev/null || true; command -v rc-update >/dev/null 2>&1 && rc-update del mochi-agent >/dev/null 2>&1 || true; command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f mochi-agent remove >/dev/null 2>&1 || true; systemctl daemon-reload 2>/dev/null || true; systemctl reset-failed mochi-agent 2>/dev/null || true; nft delete table ip port_forward 2>/dev/null || true; echo mochi-agent-removed-deps-retained'"""

def agent_version_tuple(value: Any) -> tuple[int, int, int]:
    match = re.match(r"^agent-v(\d+)\.(\d+)\.(\d+)", str(value or ""))
    if not match:
        return (0, 0, 0)
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
UPDATE_REPO = os.environ.get("PANEL_UPDATE_REPO", "CinnieMochi/Mochi-Forward-Panel")
UPDATE_ARCHIVE_NAME = "mochi-forward-panel.tar.gz"
LATEST_RELEASE_TTL = 900.0
_latest_release_lock = threading.Lock()
_latest_release_cache: tuple[float, dict[str, Any]] = (0.0, {})


class ApplyLock:
    """Serialize nft changes across worker processes on Linux."""

    def __init__(self, data_dir: Path) -> None:
        self.path = data_dir / ".nft-apply.lock"
        self.handle: Any = None

    def __enter__(self) -> "ApplyLock":
        _apply_lock.acquire()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.path.open("a+")
        try:
            import fcntl  # Linux deployment only

            fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX)
        except ImportError:
            # The in-process lock still makes development on Windows safe.
            pass
        return self

    def __exit__(self, *args: object) -> None:
        try:
            try:
                import fcntl

                fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            except ImportError:
                pass
            if self.handle:
                self.handle.close()
        finally:
            _apply_lock.release()


def now() -> str:
    return datetime.now(timezone.utc).strftime(UTC_TIME_FORMAT)


def local_day_utc_bounds(at: datetime | None = None) -> tuple[str, str]:
    """UTC [start, end) bounds for the current calendar day in PANEL_TIMEZONE."""
    current = (at or datetime.now(timezone.utc)).astimezone(PANEL_TIMEZONE)
    start_local = current.replace(hour=0, minute=0, second=0, microsecond=0)
    start_utc = start_local.astimezone(timezone.utc).strftime(UTC_TIME_FORMAT)
    end_utc = (start_local + timedelta(days=1)).astimezone(timezone.utc).strftime(UTC_TIME_FORMAT)
    return start_utc, end_utc


def window_traffic_totals(connection: sqlite3.Connection, now_dt: datetime | None = None) -> dict[str, int]:
    """Rolling 24h / 7d / 30d traffic across all owners from 5-minute traffic_buckets."""
    at = now_dt or datetime.now(timezone.utc)
    c24 = (at - timedelta(hours=24)).strftime(UTC_TIME_FORMAT)
    c7 = (at - timedelta(hours=24 * 7)).strftime(UTC_TIME_FORMAT)
    c30 = (at - timedelta(hours=24 * 30)).strftime(UTC_TIME_FORMAT)
    row = connection.execute(
        "SELECT "
        "COALESCE(SUM(CASE WHEN bucket_at >= ? THEN inbound_bytes + outbound_bytes ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN bucket_at >= ? THEN inbound_bytes + outbound_bytes ELSE 0 END), 0), "
        "COALESCE(SUM(CASE WHEN bucket_at >= ? THEN inbound_bytes + outbound_bytes ELSE 0 END), 0) "
        "FROM traffic_buckets WHERE bucket_at >= ?",
        (c24, c7, c30, c30),
    ).fetchone()
    return {"win24": int(row[0] or 0), "win7d": int(row[1] or 0), "win30d": int(row[2] or 0)}


NODE_ONLINE_SECONDS = 30
LIVE_STATS_SECONDS = 10


def node_online(last_seen: Any, at: datetime | None = None) -> bool:
    if not last_seen:
        return False
    try:
        seen = parse_utc(str(last_seen))
    except Exception:
        return False
    if seen is None:
        return False
    return ((at or datetime.now(timezone.utc)) - seen).total_seconds() < NODE_ONLINE_SECONDS


def live_cutoff_strings(at: datetime | None = None) -> tuple[str, str]:
    current = at or datetime.now(timezone.utc)
    fresh = (current - timedelta(seconds=LIVE_STATS_SECONDS)).strftime(UTC_TIME_FORMAT)
    online = (current - timedelta(seconds=NODE_ONLINE_SECONDS)).strftime(UTC_TIME_FORMAT)
    return fresh, online


NODE_LIVE_JOIN = (
    "FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port "
    "JOIN nodes nd ON nd.id = s.node_id "
    "WHERE r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ?"
)


def parse_utc(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.strptime(value, UTC_TIME_FORMAT).replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def validate_expiry(value: str) -> str | None:
    value = value.strip()
    if not value:
        return None
    try:
        local = datetime.strptime(value, "%Y-%m-%dT%H:%M").replace(tzinfo=PANEL_TIMEZONE)
    except ValueError as exc:
        raise ValueError("到期时间必须精确到分钟。") from exc
    return local.astimezone(timezone.utc).strftime(UTC_TIME_FORMAT)


def validate_reset_schedule(day_value: str, time_value: str) -> tuple[int, int]:
    try:
        day = int(day_value)
    except ValueError as exc:
        raise ValueError("月流量重置日必须是 1–31。") from exc
    if not 1 <= day <= 31:
        raise ValueError("月流量重置日必须是 1–31。")
    try:
        reset_time = datetime.strptime(time_value, "%H:%M").time()
    except ValueError as exc:
        raise ValueError("月流量重置时间必须精确到分钟。") from exc
    return day, reset_time.hour * 60 + reset_time.minute


def month_last_day(year: int, month: int) -> int:
    if month == 12:
        return (datetime(year + 1, 1, 1) - timedelta(days=1)).day
    return (datetime(year, month + 1, 1) - timedelta(days=1)).day


def monthly_cycle_start(user: sqlite3.Row | dict[str, Any], at: datetime | None = None) -> datetime:
    """Return this user's current monthly quota period in the panel timezone."""
    local_now = (at or datetime.now(timezone.utc)).astimezone(PANEL_TIMEZONE)
    reset_day = int(user["monthly_reset_day"])
    reset_minute = int(user["monthly_reset_minute"])

    def scheduled(year: int, month: int) -> datetime:
        day = min(reset_day, month_last_day(year, month))
        return datetime(year, month, day, reset_minute // 60, reset_minute % 60, tzinfo=PANEL_TIMEZONE)

    start = scheduled(local_now.year, local_now.month)
    if local_now < start:
        previous_year, previous_month = (local_now.year - 1, 12) if local_now.month == 1 else (local_now.year, local_now.month - 1)
        start = scheduled(previous_year, previous_month)
    return start.astimezone(timezone.utc)


def format_expiry(value: str | None) -> str:
    expiry = parse_utc(value)
    return "永不到期" if expiry is None else expiry.astimezone(PANEL_TIMEZONE).strftime("%Y年%m月%d日 %H:%M")


def expiry_input_value(value: str | None) -> str:
    expiry = parse_utc(value)
    return "" if expiry is None else expiry.astimezone(PANEL_TIMEZONE).strftime("%Y-%m-%dT%H:%M")


def format_reset_schedule(day: int, minute: int) -> str:
    return f"每月{day}日 {minute // 60:02d}:{minute % 60:02d}"


def pause_label(reason: str | None) -> str:
    return {
        "disabled": "账户已停用",
        "expired": "已到期",
        "quota": "月流量已用尽",
        "port_range": "端口超出允许范围",
        "manual": "已手动停用",
    }.get(reason or "", "运行中")


def validate_username(value: str) -> str:
    value = value.strip()
    if not USERNAME_RE.fullmatch(value):
        raise ValueError("用户名须为 3–32 位，仅可使用字母、数字、下划线、连字符或句点。")
    return value


def validate_password(value: str) -> str:
    if not 12 <= len(value) <= 256:
        raise ValueError("密码长度须为 12–256 个字符。")
    return value


def validate_email(value: str) -> str:
    value = value.strip().lower()
    if not EMAIL_RE.fullmatch(value) or len(value) > 254:
        raise ValueError("请输入有效的邮箱地址。")
    return value


def validate_rule_note(value: str, label: str = "规则备注") -> str:
    value = value.strip()
    if len(value) > 80:
        raise ValueError(f"{label}最多 80 个字符。")
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ValueError(f"{label}不能包含换行或控制字符。")
    return value


def parse_bounded_int(value: str | None, label: str, minimum: int, maximum: int) -> int:
    try:
        parsed = int(value or "")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}必须是整数。") from exc
    if not minimum <= parsed <= maximum:
        raise ValueError(f"{label}须为 {minimum}–{maximum}。")
    return parsed


def parse_bounded_float(value: str | None, label: str, minimum: float, maximum: float) -> float:
    try:
        parsed = float(value or "")
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label}必须是数字。") from exc
    if not math.isfinite(parsed) or not minimum <= parsed <= maximum:
        raise ValueError(f"{label}须为 {minimum:g}–{maximum:g}。")
    return parsed


def account_identifier_conflicts(connection: sqlite3.Connection, username: str, email: str, excluded_id: int | None = None) -> bool:
    sql = "SELECT 1 FROM users WHERE (username COLLATE NOCASE IN (?, ?) OR email COLLATE NOCASE IN (?, ?))"
    params: list[Any] = [username, email, username, email]
    if excluded_id is not None:
        sql += " AND id != ?"
        params.append(excluded_id)
    return connection.execute(sql + " LIMIT 1", params).fetchone() is not None


def validate_entry_address(value: str) -> str:
    """Accept an optional public IPv4 address shown to one account only."""
    value = value.strip()
    if not value:
        return ""
    try:
        return str(ipaddress.IPv4Address(value))
    except ipaddress.AddressValueError as exc:
        raise ValueError("入口地址必须是有效的 IPv4 地址，或留空。") from exc


IDENTITY_ID_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
IDENTITY_ID_LENGTH = 8


def new_identity_id() -> str:
    """Return a stable, concise public account identifier."""
    return "".join(secrets.choice(IDENTITY_ID_ALPHABET) for _ in range(IDENTITY_ID_LENGTH))


def assign_missing_identity_ids(connection: sqlite3.Connection) -> None:
    """Backfill missing and retire the former usr_<hex> public ID format."""
    rows = connection.execute("SELECT id, identity_id FROM users").fetchall()
    for row in rows:
        user_id, previous_id = row[0], row[1] or ""
        if len(previous_id) == IDENTITY_ID_LENGTH and all(char in IDENTITY_ID_ALPHABET for char in previous_id):
            continue
        while True:
            identity_id = new_identity_id()
            try:
                connection.execute("UPDATE users SET identity_id = ? WHERE id = ?", (identity_id, user_id))
                if previous_id:
                    connection.execute("UPDATE audit_events SET target = ? WHERE target = ?", (identity_id, previous_id))
                break
            except sqlite3.IntegrityError:
                continue


def image_extension(payload: bytes) -> str:
    if payload.startswith(bytes.fromhex("89504e470d0a1a0a")):
        return "png"
    if payload.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if payload.startswith(b"RIFF") and payload[8:12] == b"WEBP":
        return "webp"
    raise ValueError("头像仅支持 PNG、JPEG 或 WebP 图片。")


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        connection = sqlite3.connect(current_app.config["DATABASE"], timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


def close_db(_: object | None = None) -> None:
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_schema(app: Flask) -> None:
    data_dir = Path(app.config["DATA_DIR"])
    data_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    connection = sqlite3.connect(app.config["DATABASE"])
    try:
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA synchronous = NORMAL")
        connection.execute("PRAGMA busy_timeout = 15000")
        connection.execute("PRAGMA foreign_keys = ON")
        connection.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                identity_id TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'user')),
                active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0, 1)),
                entry_address TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS forward_rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                listen_port INTEGER NOT NULL UNIQUE CHECK(listen_port BETWEEN 1 AND 65535),
                destination_ip TEXT NOT NULL,
                destination_port INTEGER NOT NULL CHECK(destination_port BETWEEN 1 AND 65535),
                owner_id INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_id INTEGER REFERENCES users(id),
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details TEXT NOT NULL DEFAULT '',
                remote_addr TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS rule_counter_state (
                rule_id INTEGER PRIMARY KEY REFERENCES forward_rules(id) ON DELETE CASCADE,
                inbound_bytes INTEGER NOT NULL DEFAULT 0,
                outbound_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                sampled_at TEXT NOT NULL,
                inbound_bps REAL NOT NULL DEFAULT 0,
                outbound_bps REAL NOT NULL DEFAULT 0,
                rx_bps REAL NOT NULL DEFAULT 0,
                tx_bps REAL NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS traffic_buckets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_id INTEGER NOT NULL,
                owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                bucket_at TEXT NOT NULL,
                inbound_bytes INTEGER NOT NULL DEFAULT 0,
                outbound_bytes INTEGER NOT NULL DEFAULT 0,
                rx_bytes INTEGER NOT NULL DEFAULT 0,
                tx_bytes INTEGER NOT NULL DEFAULT 0,
                raw_inbound_bytes INTEGER NOT NULL DEFAULT 0,
                raw_outbound_bytes INTEGER NOT NULL DEFAULT 0,
                UNIQUE(rule_id, owner_id, bucket_at)
            );
            CREATE TABLE IF NOT EXISTS rule_totals (
                listen_port INTEGER NOT NULL,
                owner_id INTEGER NOT NULL,
                inbound_bytes INTEGER NOT NULL DEFAULT 0,
                outbound_bytes INTEGER NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (listen_port, owner_id)
            );
            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                region TEXT NOT NULL DEFAULT '',
                token_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL DEFAULT 'pending',
                hostname TEXT NOT NULL DEFAULT '',
                address TEXT NOT NULL DEFAULT '',
                agent_version TEXT NOT NULL DEFAULT '',
                info TEXT NOT NULL DEFAULT '{}',
                last_seen TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                sort_order INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS login_attempts (
                remote_addr TEXT NOT NULL,
                attempted_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS firewall_retry_jobs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation TEXT NOT NULL CHECK(operation IN ('open', 'close')),
                rule_id INTEGER NOT NULL DEFAULT 0,
                listen_port INTEGER NOT NULL,
                destination_ip TEXT NOT NULL,
                destination_port INTEGER NOT NULL,
                remove_listen_port INTEGER NOT NULL DEFAULT 1,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                last_attempt_at TEXT NOT NULL DEFAULT '',
                UNIQUE(operation, rule_id, listen_port, destination_ip, destination_port, remove_listen_port)
            );
            CREATE TABLE IF NOT EXISTS schema_migrations (
                name TEXT PRIMARY KEY,
                applied_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS node_agent_updates (
                node_id INTEGER PRIMARY KEY REFERENCES nodes(id) ON DELETE CASCADE,
                target_version TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                requested_at TEXT NOT NULL,
                requested_by INTEGER,
                sent_at TEXT NOT NULL DEFAULT '',
                completed_at TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_login_attempts_addr_time ON login_attempts(remote_addr, attempted_at);
            CREATE INDEX IF NOT EXISTS idx_rules_owner ON forward_rules(owner_id);
            CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_traffic_owner_time ON traffic_buckets(owner_id, bucket_at);
            CREATE INDEX IF NOT EXISTS idx_traffic_bucket_time ON traffic_buckets(bucket_at);
            CREATE TABLE IF NOT EXISTS traffic_packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                bytes INTEGER NOT NULL CHECK(bytes > 0),
                cycle_start TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                note TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_packages_owner_cycle
                ON traffic_packages(owner_id, cycle_start);
            """
        )
        user_columns = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
        for name, sql in {
            "identity_id": "ALTER TABLE users ADD COLUMN identity_id TEXT",
            "max_rules": "ALTER TABLE users ADD COLUMN max_rules INTEGER NOT NULL DEFAULT 10",
            "port_min": "ALTER TABLE users ADD COLUMN port_min INTEGER NOT NULL DEFAULT 1024",
            "port_max": "ALTER TABLE users ADD COLUMN port_max INTEGER NOT NULL DEFAULT 65535",
            "default_inbound_mbps": "ALTER TABLE users ADD COLUMN default_inbound_mbps INTEGER NOT NULL DEFAULT 0",
            "default_outbound_mbps": "ALTER TABLE users ADD COLUMN default_outbound_mbps INTEGER NOT NULL DEFAULT 0",
            "email": "ALTER TABLE users ADD COLUMN email TEXT",
            "avatar_filename": "ALTER TABLE users ADD COLUMN avatar_filename TEXT",
            "monthly_quota_bytes": "ALTER TABLE users ADD COLUMN monthly_quota_bytes INTEGER NOT NULL DEFAULT 0",
            "expires_at": "ALTER TABLE users ADD COLUMN expires_at TEXT",
            "monthly_reset_day": "ALTER TABLE users ADD COLUMN monthly_reset_day INTEGER NOT NULL DEFAULT 1",
            "monthly_reset_minute": "ALTER TABLE users ADD COLUMN monthly_reset_minute INTEGER NOT NULL DEFAULT 0",
            "entry_address": "ALTER TABLE users ADD COLUMN entry_address TEXT NOT NULL DEFAULT ''",
            "session_version": "ALTER TABLE users ADD COLUMN session_version INTEGER NOT NULL DEFAULT 0",
            "usage_offset_bytes": "ALTER TABLE users ADD COLUMN usage_offset_bytes INTEGER NOT NULL DEFAULT 0",
            "usage_offset_cycle_start": "ALTER TABLE users ADD COLUMN usage_offset_cycle_start TEXT NOT NULL DEFAULT ''",
            "policy_version": "ALTER TABLE users ADD COLUMN policy_version INTEGER NOT NULL DEFAULT 0",
        }.items():
            if name not in user_columns:
                connection.execute(sql)
        assign_missing_identity_ids(connection)
        connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_identity_unique ON users(identity_id) WHERE identity_id IS NOT NULL AND identity_id != ''")
        connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique ON users(email COLLATE NOCASE) WHERE email IS NOT NULL")
        rule_columns = {row[1] for row in connection.execute("PRAGMA table_info(forward_rules)")}
        for name, sql in {
            "inbound_limit_mbps": "ALTER TABLE forward_rules ADD COLUMN inbound_limit_mbps INTEGER NOT NULL DEFAULT 0",
            "outbound_limit_mbps": "ALTER TABLE forward_rules ADD COLUMN outbound_limit_mbps INTEGER NOT NULL DEFAULT 0",
            "paused_reason": "ALTER TABLE forward_rules ADD COLUMN paused_reason TEXT NOT NULL DEFAULT ''",
            "note": "ALTER TABLE forward_rules ADD COLUMN note TEXT NOT NULL DEFAULT ''",
            "uses_owner_defaults": "ALTER TABLE forward_rules ADD COLUMN uses_owner_defaults INTEGER NOT NULL DEFAULT 0",
            "manual_disabled": "ALTER TABLE forward_rules ADD COLUMN manual_disabled INTEGER NOT NULL DEFAULT 0",
            "node_id": "ALTER TABLE forward_rules ADD COLUMN node_id INTEGER NOT NULL DEFAULT 0",
            "protocol": "ALTER TABLE forward_rules ADD COLUMN protocol TEXT NOT NULL DEFAULT 'both'",
        }.items():
            if name not in rule_columns:
                connection.execute(sql)
        node_cols = {row[1] for row in connection.execute("PRAGMA table_info(nodes)")}
        for name, sql in {
            "display_ip": "ALTER TABLE nodes ADD COLUMN display_ip TEXT NOT NULL DEFAULT ''",
            "port_min": "ALTER TABLE nodes ADD COLUMN port_min INTEGER NOT NULL DEFAULT 0",
            "port_max": "ALTER TABLE nodes ADD COLUMN port_max INTEGER NOT NULL DEFAULT 0",
            "token_expires_at": "ALTER TABLE nodes ADD COLUMN token_expires_at TEXT",
            "multiplier": "ALTER TABLE nodes ADD COLUMN multiplier REAL NOT NULL DEFAULT 1",
            "metrics": "ALTER TABLE nodes ADD COLUMN metrics TEXT NOT NULL DEFAULT '{}'",
            "max_connections": "ALTER TABLE nodes ADD COLUMN max_connections INTEGER NOT NULL DEFAULT 0",
            "rate_limit_mbps": "ALTER TABLE nodes ADD COLUMN rate_limit_mbps INTEGER NOT NULL DEFAULT 0",
            "sort_order": "ALTER TABLE nodes ADD COLUMN sort_order INTEGER NOT NULL DEFAULT 0",
        }.items():
            if name not in node_cols:
                connection.execute(sql)
        connection.execute("UPDATE nodes SET sort_order = id WHERE sort_order = 0")
        user_cols = {row[1] for row in connection.execute("PRAGMA table_info(users)")}
        if "max_connections" not in user_cols:
            connection.execute("ALTER TABLE users ADD COLUMN max_connections INTEGER NOT NULL DEFAULT 0")
        connection.execute("CREATE TABLE IF NOT EXISTS node_assignments (id INTEGER PRIMARY KEY AUTOINCREMENT, node_id INTEGER NOT NULL, user_id INTEGER NOT NULL, port_start INTEGER NOT NULL, port_end INTEGER NOT NULL, created_at TEXT NOT NULL, UNIQUE(node_id, user_id))")
        connection.execute("CREATE TABLE IF NOT EXISTS node_rule_stats (node_id INTEGER NOT NULL, listen_port INTEGER NOT NULL, raw_out INTEGER NOT NULL DEFAULT 0, raw_in INTEGER NOT NULL DEFAULT 0, latency_ms REAL, conn_tcp INTEGER NOT NULL DEFAULT 0, conn_udp INTEGER NOT NULL DEFAULT 0, out_bps REAL NOT NULL DEFAULT 0, in_bps REAL NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT '', PRIMARY KEY(node_id, listen_port))")
        connection.execute("CREATE TABLE IF NOT EXISTS node_rule_daily (node_id INTEGER NOT NULL, listen_port INTEGER NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(node_id, listen_port, day))")
        connection.execute("CREATE TABLE IF NOT EXISTS node_traffic_totals (node_id INTEGER PRIMARY KEY, inbound_bytes INTEGER NOT NULL DEFAULT 0, outbound_bytes INTEGER NOT NULL DEFAULT 0, updated_at TEXT NOT NULL DEFAULT '')")
        try:
            if connection.execute("SELECT COUNT(*) FROM node_traffic_totals").fetchone()[0] == 0:
                for _nr in connection.execute("SELECT id FROM nodes ORDER BY id").fetchall():
                    _nid = int(_nr[0])
                    _daily = int(connection.execute("SELECT COALESCE(SUM(bytes),0) FROM node_rule_daily WHERE node_id = ?", (_nid,)).fetchone()[0] or 0)
                    _rt = connection.execute(
                        "SELECT COALESCE(SUM(t.inbound_bytes),0), COALESCE(SUM(t.outbound_bytes),0) "
                        "FROM forward_rules r JOIN rule_totals t ON t.listen_port = r.listen_port AND t.owner_id = r.owner_id "
                        "WHERE r.node_id = ?", (_nid,)).fetchone()
                    _ri, _ro = int(_rt[0] or 0), int(_rt[1] or 0)
                    if _ri + _ro > 0 and _daily > 0:
                        _in = int(round(_daily * _ri / float(_ri + _ro))); _out = _daily - _in
                    else:
                        _in = _daily // 2; _out = _daily - _in
                    connection.execute("INSERT OR IGNORE INTO node_traffic_totals(node_id, inbound_bytes, outbound_bytes, updated_at) VALUES (?,?,?,?)", (_nid, _in, _out, now()))
        except Exception:
            pass
        counter_columns = {row[1] for row in connection.execute("PRAGMA table_info(rule_counter_state)")}
        for name, sql in {
            "inbound_bps": "ALTER TABLE rule_counter_state ADD COLUMN inbound_bps REAL NOT NULL DEFAULT 0",
            "outbound_bps": "ALTER TABLE rule_counter_state ADD COLUMN outbound_bps REAL NOT NULL DEFAULT 0",
            "rx_bytes": "ALTER TABLE rule_counter_state ADD COLUMN rx_bytes INTEGER NOT NULL DEFAULT 0",
            "tx_bytes": "ALTER TABLE rule_counter_state ADD COLUMN tx_bytes INTEGER NOT NULL DEFAULT 0",
            "rx_bps": "ALTER TABLE rule_counter_state ADD COLUMN rx_bps REAL NOT NULL DEFAULT 0",
            "tx_bps": "ALTER TABLE rule_counter_state ADD COLUMN tx_bps REAL NOT NULL DEFAULT 0",
        }.items():
            if name not in counter_columns:
                connection.execute(sql)
        # Existing nft configurations expose only logical request/reply
        # counters. Seed the new physical-direction baselines from their sum so
        # the first sample after an in-place upgrade cannot report a spike.
        if "rx_bytes" not in counter_columns:
            connection.execute(
                "UPDATE rule_counter_state SET rx_bytes=inbound_bytes+outbound_bytes"
            )
        if "tx_bytes" not in counter_columns:
            connection.execute(
                "UPDATE rule_counter_state SET tx_bytes=inbound_bytes+outbound_bytes"
            )
        if "rx_bps" not in counter_columns:
            connection.execute(
                "UPDATE rule_counter_state SET rx_bps=inbound_bps+outbound_bps"
            )
        if "tx_bps" not in counter_columns:
            connection.execute(
                "UPDATE rule_counter_state SET tx_bps=inbound_bps+outbound_bps"
            )
        traffic_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(traffic_buckets)")
        }
        physical_history_migration = connection.execute(
            """SELECT 1 FROM schema_migrations
               WHERE name='physical_rx_tx_history_v1'"""
        ).fetchone() is None
        logical_history_migration = connection.execute(
            """SELECT 1 FROM schema_migrations
               WHERE name='logical_direction_history_v1'"""
        ).fetchone() is None
        if "rx_bytes" not in traffic_columns:
            connection.execute(
                "ALTER TABLE traffic_buckets ADD COLUMN rx_bytes INTEGER NOT NULL DEFAULT 0"
            )
            connection.execute(
                """UPDATE traffic_buckets
                   SET rx_bytes=inbound_bytes+outbound_bytes"""
            )
        if "tx_bytes" not in traffic_columns:
            connection.execute(
                "ALTER TABLE traffic_buckets ADD COLUMN tx_bytes INTEGER NOT NULL DEFAULT 0"
            )
            connection.execute(
                """UPDATE traffic_buckets
                   SET tx_bytes=inbound_bytes+outbound_bytes"""
            )
        raw_bandwidth_columns_added = False
        if "raw_inbound_bytes" not in traffic_columns:
            connection.execute(
                "ALTER TABLE traffic_buckets ADD COLUMN raw_inbound_bytes INTEGER NOT NULL DEFAULT 0"
            )
            raw_bandwidth_columns_added = True
        if "raw_outbound_bytes" not in traffic_columns:
            connection.execute(
                "ALTER TABLE traffic_buckets ADD COLUMN raw_outbound_bytes INTEGER NOT NULL DEFAULT 0"
            )
            raw_bandwidth_columns_added = True
        if raw_bandwidth_columns_added:
            # Older rows only persisted the billed (multiplier-applied) byte
            # counts. Reconstruct the raw bandwidth estimate from the current
            # node multiplier for existing rules; rows without a rule keep the
            # stored value (multiplier 1 fallback).
            connection.execute(
                """UPDATE traffic_buckets
                   SET raw_inbound_bytes = CAST(ROUND(inbound_bytes / COALESCE(
                           (SELECT CASE WHEN n.multiplier IS NOT NULL AND n.multiplier > 0 THEN n.multiplier ELSE 1.0 END
                              FROM forward_rules r JOIN nodes n ON n.id = r.node_id
                             WHERE r.id = traffic_buckets.rule_id), 1.0)) AS INTEGER),
                       raw_outbound_bytes = CAST(ROUND(outbound_bytes / COALESCE(
                           (SELECT CASE WHEN n.multiplier IS NOT NULL AND n.multiplier > 0 THEN n.multiplier ELSE 1.0 END
                              FROM forward_rules r JOIN nodes n ON n.id = r.node_id
                             WHERE r.id = traffic_buckets.rule_id), 1.0)) AS INTEGER)
                   WHERE raw_inbound_bytes = 0 AND raw_outbound_bytes = 0
                     AND (inbound_bytes <> 0 OR outbound_bytes <> 0)"""
            )
        # Traffic history must survive rule deletion, and ownership changes
        # within one five-minute bucket must retain separate owner totals.
        traffic_foreign_keys = connection.execute("PRAGMA foreign_key_list(traffic_buckets)").fetchall()
        traffic_unique_indexes: set[tuple[str, ...]] = set()
        for index_row in connection.execute("PRAGMA index_list('traffic_buckets')").fetchall():
            if not int(index_row[2]):
                continue
            index_name = str(index_row[1]).replace('"', '""')
            columns = tuple(
                str(column_row[2])
                for column_row in connection.execute(
                    f'PRAGMA index_info("{index_name}")'
                ).fetchall()
            )
            traffic_unique_indexes.add(columns)
        legacy_staging_exists = connection.execute(
            """SELECT 1 FROM sqlite_master
               WHERE type='table' AND name='traffic_buckets_without_rule_fk'"""
        ).fetchone() is not None
        traffic_migration_required = (
            any(row[2] == "forward_rules" for row in traffic_foreign_keys)
            or ("rule_id", "owner_id", "bucket_at") not in traffic_unique_indexes
            or ("rule_id", "bucket_at") in traffic_unique_indexes
            or legacy_staging_exists
        )
        if traffic_migration_required:
            # Finish earlier additive migrations before opening the dedicated
            # atomic table-rebuild transaction.
            connection.commit()
            try:
                connection.execute("BEGIN IMMEDIATE")
                if legacy_staging_exists:
                    # Recover data left by the older non-transactional
                    # migration.  Matching IDs/unique rows are already present
                    # in the authoritative table and are intentionally ignored.
                    legacy_staging_columns = {
                        row[1]
                        for row in connection.execute(
                            "PRAGMA table_info(traffic_buckets_without_rule_fk)"
                        )
                    }
                    legacy_rx = (
                        "rx_bytes"
                        if "rx_bytes" in legacy_staging_columns
                        else "inbound_bytes+outbound_bytes"
                    )
                    legacy_tx = (
                        "tx_bytes"
                        if "tx_bytes" in legacy_staging_columns
                        else "inbound_bytes+outbound_bytes"
                    )
                    legacy_raw_in = (
                        "raw_inbound_bytes"
                        if "raw_inbound_bytes" in legacy_staging_columns
                        else "inbound_bytes"
                    )
                    legacy_raw_out = (
                        "raw_outbound_bytes"
                        if "raw_outbound_bytes" in legacy_staging_columns
                        else "outbound_bytes"
                    )
                    connection.execute(
                        f"""INSERT OR IGNORE INTO traffic_buckets
                            (id, rule_id, owner_id, bucket_at, inbound_bytes,
                             outbound_bytes, rx_bytes, tx_bytes,
                             raw_inbound_bytes, raw_outbound_bytes)
                            SELECT id, rule_id, owner_id, bucket_at,
                                   inbound_bytes, outbound_bytes,
                                   {legacy_rx}, {legacy_tx},
                                   {legacy_raw_in}, {legacy_raw_out}
                            FROM traffic_buckets_without_rule_fk"""
                    )
                    connection.execute("DROP TABLE traffic_buckets_without_rule_fk")
                connection.execute("DROP TABLE IF EXISTS traffic_buckets_migration_v2")
                connection.execute(
                    """CREATE TABLE traffic_buckets_migration_v2 (
                           id INTEGER PRIMARY KEY AUTOINCREMENT,
                           rule_id INTEGER NOT NULL,
                           owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                           bucket_at TEXT NOT NULL,
                           inbound_bytes INTEGER NOT NULL DEFAULT 0,
                           outbound_bytes INTEGER NOT NULL DEFAULT 0,
                           rx_bytes INTEGER NOT NULL DEFAULT 0,
                           tx_bytes INTEGER NOT NULL DEFAULT 0,
                           raw_inbound_bytes INTEGER NOT NULL DEFAULT 0,
                           raw_outbound_bytes INTEGER NOT NULL DEFAULT 0,
                           UNIQUE(rule_id, owner_id, bucket_at)
                       )"""
                )
                connection.execute(
                    """INSERT INTO traffic_buckets_migration_v2
                           (rule_id, owner_id, bucket_at, inbound_bytes,
                            outbound_bytes, rx_bytes, tx_bytes,
                            raw_inbound_bytes, raw_outbound_bytes)
                       SELECT rule_id, owner_id, bucket_at,
                               SUM(inbound_bytes), SUM(outbound_bytes),
                               SUM(rx_bytes), SUM(tx_bytes),
                               SUM(raw_inbound_bytes), SUM(raw_outbound_bytes)
                       FROM traffic_buckets
                       GROUP BY rule_id, owner_id, bucket_at"""
                )
                connection.execute("DROP TABLE traffic_buckets")
                connection.execute(
                    "ALTER TABLE traffic_buckets_migration_v2 RENAME TO traffic_buckets"
                )
                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_traffic_owner_time
                       ON traffic_buckets(owner_id, bucket_at)"""
                )
                connection.execute(
                    """CREATE INDEX IF NOT EXISTS idx_traffic_bucket_time
                       ON traffic_buckets(bucket_at)"""
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        if physical_history_migration:
            # A forwarded byte normally traverses the host once on RX and once
            # on TX.  Old history only recorded one logical copy split into
            # request/reply directions, so the closest recoverable physical
            # history is logical_total on each wire leg.
            #
            # Administrators can calibrate "used traffic" to an absolute value
            # through an offset.  Compensate that active-cycle offset by the
            # migration's measured-usage increase so their explicitly entered
            # value does not jump when the service first starts this version.
            migrated_at = datetime.now(timezone.utc)
            users_for_offset = connection.execute(
                """SELECT id, monthly_reset_day, monthly_reset_minute,
                          usage_offset_bytes, usage_offset_cycle_start
                   FROM users"""
            ).fetchall()
            for (
                owner_id,
                reset_day,
                reset_minute,
                usage_offset,
                offset_cycle_start,
            ) in users_for_offset:
                owner_policy = {
                    "monthly_reset_day": reset_day,
                    "monthly_reset_minute": reset_minute,
                }
                cycle_start = monthly_cycle_start(
                    owner_policy, migrated_at
                ).strftime(UTC_TIME_FORMAT)
                if (offset_cycle_start or "") != cycle_start:
                    continue
                totals = connection.execute(
                    """SELECT
                           COALESCE(SUM(inbound_bytes)+SUM(outbound_bytes), 0),
                           COALESCE(SUM(rx_bytes)+SUM(tx_bytes), 0)
                       FROM traffic_buckets
                       WHERE owner_id=? AND bucket_at>=?""",
                    (owner_id, cycle_start),
                ).fetchone()
                migration_increase = int(totals[1]) - int(totals[0])
                if migration_increase:
                    connection.execute(
                        """UPDATE users
                           SET usage_offset_bytes=?
                           WHERE id=? AND usage_offset_cycle_start=?""",
                        (
                            int(usage_offset) - migration_increase,
                            owner_id,
                            cycle_start,
                        ),
                    )
            connection.execute(
                """INSERT INTO schema_migrations(name, applied_at)
                   VALUES ('physical_rx_tx_history_v1', ?)""",
                (now(),),
            )
        if logical_history_migration:
            # Billing moved from the NIC-side pair (rx+tx, which counts every
            # forwarded byte twice) to the logical directions (one copy). Keep
            # the usage already shown for the current cycle unchanged by folding
            # the difference into the calibration offset; like any other offset
            # it expires with the cycle.
            migrated_at = datetime.now(timezone.utc)
            owners_for_usage = connection.execute(
                """SELECT id, monthly_reset_day, monthly_reset_minute,
                          usage_offset_bytes, usage_offset_cycle_start
                   FROM users"""
            ).fetchall()
            for (
                owner_id,
                reset_day,
                reset_minute,
                usage_offset,
                offset_cycle_start,
            ) in owners_for_usage:
                owner_policy = {
                    "monthly_reset_day": reset_day,
                    "monthly_reset_minute": reset_minute,
                }
                cycle_start = monthly_cycle_start(
                    owner_policy, migrated_at
                ).strftime(UTC_TIME_FORMAT)
                totals = connection.execute(
                    """SELECT
                           COALESCE(SUM(CASE WHEN rx_bytes = 0 AND tx_bytes = 0
                                             THEN inbound_bytes + outbound_bytes
                                             ELSE rx_bytes + tx_bytes END), 0),
                           COALESCE(SUM(inbound_bytes) + SUM(outbound_bytes), 0)
                       FROM traffic_buckets
                       WHERE owner_id=? AND bucket_at>=?""",
                    (owner_id, cycle_start),
                ).fetchone()
                wire_usage, logical_usage = int(totals[0]), int(totals[1])
                active_offset = (
                    int(usage_offset)
                    if (offset_cycle_start or "") == cycle_start
                    else 0
                )
                connection.execute(
                    """UPDATE users
                       SET usage_offset_bytes=?, usage_offset_cycle_start=?
                       WHERE id=?""",
                    (
                        active_offset + (wire_usage - logical_usage),
                        cycle_start,
                        owner_id,
                    ),
                )
            connection.execute(
                """INSERT INTO schema_migrations(name, applied_at)
                   VALUES ('logical_direction_history_v1', ?)""",
                (now(),),
            )
        rule_totals_columns = {
            row[1] for row in connection.execute("PRAGMA table_info(rule_totals)")
        }
        if "listen_port" not in rule_totals_columns and "rule_id" in rule_totals_columns:
            # v1.5.2 keyed lifetime totals by rule id.  The panel now tracks them
            # per (listen_port, owner_id): a user keeps the port's total while the
            # destination changes, a different user starts from zero.
            connection.execute("ALTER TABLE rule_totals RENAME TO rule_totals_rule_id")
            connection.execute(
                """CREATE TABLE rule_totals (
                       listen_port INTEGER NOT NULL,
                       owner_id INTEGER NOT NULL,
                       inbound_bytes INTEGER NOT NULL DEFAULT 0,
                       outbound_bytes INTEGER NOT NULL DEFAULT 0,
                       updated_at TEXT NOT NULL DEFAULT '',
                       PRIMARY KEY (listen_port, owner_id)
                   )"""
            )
            connection.execute(
                """INSERT OR IGNORE INTO rule_totals
                       (listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at)
                   SELECT r.listen_port, r.owner_id,
                          COALESCE(SUM(o.inbound_bytes), 0),
                          COALESCE(SUM(o.outbound_bytes), 0),
                          COALESCE(MAX(o.updated_at), '')
                   FROM rule_totals_rule_id o
                   JOIN forward_rules r ON r.id = o.rule_id
                   GROUP BY r.listen_port, r.owner_id"""
            )
            connection.execute("DROP TABLE rule_totals_rule_id")
            connection.execute(
                "INSERT INTO schema_migrations(name, applied_at) VALUES ('rule_totals_port_owner_v1', ?)",
                (now(),),
            )
        if connection.execute(
            "SELECT 1 FROM schema_migrations WHERE name='rule_totals_backfill_v1'"
        ).fetchone() is None:
            connection.execute(
                """INSERT OR IGNORE INTO rule_totals
                       (listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at)
                   SELECT r.listen_port, t.owner_id,
                          COALESCE(SUM(t.inbound_bytes), 0),
                          COALESCE(SUM(t.outbound_bytes), 0), ?
                   FROM traffic_buckets t
                   JOIN forward_rules r ON r.id = t.rule_id
                   GROUP BY r.listen_port, t.owner_id""",
                (now(),),
            )
            connection.execute(
                "INSERT INTO schema_migrations(name, applied_at) VALUES ('rule_totals_backfill_v1', ?)",
                (now(),),
            )
        count = connection.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count == 0:
            username = os.environ.get("PANEL_ADMIN_USERNAME", "")
            password = os.environ.get("PANEL_ADMIN_PASSWORD", "")
            try:
                username = validate_username(username)
                validate_password(password)
            except ValueError as exc:
                raise RuntimeError(
                    "首次启动必须设置 PANEL_ADMIN_USERNAME 和长度至少 12 位的 PANEL_ADMIN_PASSWORD。"
                ) from exc
            identity_id = new_identity_id()
            cursor = connection.execute(
                "INSERT INTO users (identity_id, username, password_hash, role, active, created_at) VALUES (?, ?, ?, 'admin', 1, ?)",
                (identity_id, username, generate_password_hash(password), now()),
            )
            admin_id = int(cursor.lastrowid)
            manager = NftManager(
                app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"]
            )
            # Adopt rules made by the supplied script, but do not load or change them.
            for rule in manager.import_rules_from_config():
                connection.execute(
                    "INSERT OR IGNORE INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                    (rule.listen_port, rule.destination_ip, rule.destination_port, admin_id, now()),
                )
            connection.execute(
                "INSERT INTO audit_events (actor_id, action, target, details, remote_addr, created_at) VALUES (?, 'bootstrap', ?, ?, '', ?)",
                (admin_id, identity_id, f"首次管理员账户已创建; username={username}", now()),
            )
        buckets = prune_traffic_buckets(connection)
        pruned = prune_expired_packages(connection)
        if pruned or buckets:
            app.logger.info("Pruned %s traffic buckets and %s expired packages", buckets, pruned)
        connection.commit()
    finally:
        connection.close()


def add_audit(action: str, target: str, details: str = "", actor_id: int | None = None) -> None:
    connection = get_db()
    connection.execute(
        "INSERT INTO audit_events (actor_id, action, target, details, remote_addr, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (actor_id if actor_id is not None else session.get("user_id"), action, target, details, request.remote_addr or "", now()),
    )


def current_user() -> sqlite3.Row | None:
    user_id = session.get("user_id")
    if not user_id:
        return None
    user = get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user is None or not user["active"] or session.get("session_version") != int(user["session_version"]):
        session.clear()
        return None
    return user


def csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def require_csrf() -> None:
    expected = session.get("csrf_token", "")
    supplied = request.form.get("csrf_token", "") or request.headers.get("X-CSRF-Token", "")
    if not expected or not supplied or not hmac.compare_digest(expected, supplied):
        abort(400, "CSRF 校验失败，请刷新页面后重试。")


def login_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if current_user() is None:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def admin_required(view: Callable[..., Any]) -> Callable[..., Any]:
    @wraps(view)
    @login_required
    def wrapped(*args: Any, **kwargs: Any) -> Any:
        if current_user()["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)

    return wrapped


def page_context(**extra: Any) -> dict[str, Any]:
    _pc_user = current_user()
    _pc_avatar = False
    try:
        _pc_avatar = bool(_pc_user is not None and _pc_user["avatar_filename"] and os.path.exists(os.path.join(current_app.config["UPLOAD_DIR"], _pc_user["avatar_filename"])))
    except Exception:
        _pc_avatar = False
    return {"user": _pc_user, "csrf_token": csrf_token(), "panel_version": PANEL_VERSION, "avatar_ok": _pc_avatar, **extra}


def _rate_limit_remaining(remote_addr: str) -> int:
    connection = get_db()
    current = int(time.time())
    cutoff = current - LOGIN_WINDOW_SECONDS
    connection.execute("DELETE FROM login_attempts WHERE attempted_at <= ?", (cutoff,))
    row = connection.execute(
        "SELECT COUNT(*) AS attempts, MIN(attempted_at) AS oldest FROM login_attempts WHERE remote_addr = ?",
        (remote_addr,),
    ).fetchone()
    if int(row["attempts"]) < LOGIN_MAX_ATTEMPTS:
        return 0
    return max(1, int(row["oldest"]) + LOGIN_WINDOW_SECONDS - current)


def _record_failed_login(remote_addr: str) -> None:
    get_db().execute(
        "INSERT INTO login_attempts (remote_addr, attempted_at) VALUES (?, ?)",
        (remote_addr[:255], int(time.time())),
    )


def _clear_failed_logins(remote_addr: str) -> None:
    get_db().execute("DELETE FROM login_attempts WHERE remote_addr = ?", (remote_addr,))


def measured_monthly_usage(
    connection: sqlite3.Connection,
    user: sqlite3.Row | dict[str, Any],
    at: datetime | None = None,
) -> int:
    start = monthly_cycle_start(user, at).strftime(UTC_TIME_FORMAT)
    # Billing follows the logical directions: inbound_bytes is the reply path
    # (target -> client, the 下行 side) and outbound_bytes the forward path
    # (client -> target, the 上行 side). Each forwarded byte is counted once,
    # and traffic discarded by the per-rule limiter is excluded because those
    # counters sit after the policing rule.
    row = connection.execute(
        "SELECT COALESCE(SUM(inbound_bytes) + SUM(outbound_bytes), 0) "
        "FROM traffic_buckets WHERE owner_id=? AND bucket_at>=?",
        (user["id"], start),
    ).fetchone()
    return int(row[0])


def monthly_usage(connection: sqlite3.Connection, user: sqlite3.Row | dict[str, Any], at: datetime | None = None) -> int:
    cycle_start = monthly_cycle_start(user, at).strftime(UTC_TIME_FORMAT)
    offset = 0
    if (user["usage_offset_cycle_start"] or "") == cycle_start:
        offset = int(user["usage_offset_bytes"])
    return max(0, measured_monthly_usage(connection, user, at) + offset)


def monthly_cycle_end(user: sqlite3.Row | dict[str, Any], at: datetime | None = None) -> datetime:
    """Return the instant this billing cycle ends (the next reset boundary)."""
    start = monthly_cycle_start(user, at)
    return monthly_cycle_start(user, start + timedelta(days=32))


def prune_expired_packages(connection: sqlite3.Connection, days: int = 120) -> int:
    """Drop packages whose cycle ended long ago; they can never be billed again."""
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime(UTC_TIME_FORMAT)
    return connection.execute("DELETE FROM traffic_packages WHERE expires_at < ?", (cutoff,)).rowcount


def human_bytes(value: int) -> str:
    size = float(max(0, int(value)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            return f"{size:.2f} {unit}"
        size /= 1024
    return f"{size:.2f} TB"


def package_breakdown(
    connection: sqlite3.Connection,
    user: sqlite3.Row | dict[str, Any],
    usage: int,
    at: datetime | None = None,
) -> tuple[int, list[dict[str, Any]]]:
    """Split this cycle's add-on packages and work out how much of each is used.

    Base quota is consumed first, then packages oldest-first, so a package only
    starts draining once everything before it is gone.
    """
    cycle = monthly_cycle_start(user, at).strftime(UTC_TIME_FORMAT)
    _check_at = (at or datetime.now(timezone.utc)).strftime(UTC_TIME_FORMAT)
    rows = connection.execute(
        "SELECT * FROM traffic_packages WHERE owner_id = ? AND cycle_start = ? AND (expires_at IS NULL OR expires_at = '' OR expires_at > ?) ORDER BY id",
        (user["id"], cycle, _check_at),
    ).fetchall()
    base = int(user["monthly_quota_bytes"])
    remaining = 0 if not base else max(0, int(usage) - base)
    total = 0
    items: list[dict[str, Any]] = []
    for row in rows:
        size = int(row["bytes"])
        total += size
        used = min(remaining, size)
        remaining -= used
        items.append(
            {
                "id": int(row["id"]),
                "bytes": size,
                "used": used,
                "exhausted": used >= size,
                "label": human_bytes(size),
                "used_label": human_bytes(used),
                "expires_at": row["expires_at"],
                "note": row["note"],
                "created_at": row["created_at"],
            }
        )
    return total, items


def package_bytes(
    connection: sqlite3.Connection, user: sqlite3.Row | dict[str, Any], at: datetime | None = None
) -> int:
    return package_breakdown(connection, user, 0, at)[0]


def user_overview_snapshot(connection: sqlite3.Connection, user: sqlite3.Row | dict[str, Any], at: datetime | None = None) -> dict[str, Any]:
    """All per-user numbers shown on the overview page (shared by page render and live API)."""
    now_dt = at or datetime.now(timezone.utc)
    usage = monthly_usage(connection, user, now_dt)
    bonus, packages_raw = package_breakdown(connection, user, usage, now_dt)
    packages: list[dict[str, Any]] = []
    for p in packages_raw:
        item = dict(p)
        size = max(1, int(item.get("bytes") or 0))
        used = int(item.get("used") or 0)
        item["remaining_bytes"] = max(0, int(item.get("bytes") or 0) - used)
        item["remaining_label"] = human_bytes(item["remaining_bytes"])
        item["percent"] = round(min(100.0, used * 100.0 / size), 1)
        packages.append(item)
    base_quota = int(user["monthly_quota_bytes"] or 0)
    cycle_total = base_quota + bonus if base_quota else bonus
    remaining = max(0, cycle_total - usage) if cycle_total else 0
    used_percent = min(100.0, usage * 100.0 / cycle_total) if cycle_total else 0.0
    start = monthly_cycle_start(user, now_dt)
    end = monthly_cycle_end(user, now_dt)
    days_left = max(0, math.ceil((end - now_dt).total_seconds() / 86400))
    rule_count = int(connection.execute("SELECT COUNT(*) FROM forward_rules WHERE owner_id = ?", (int(user["id"]),)).fetchone()[0])
    max_rules = int(user["max_rules"] or 0)
    expiry = None
    try:
        expiry = parse_utc(user["expires_at"]) if user["expires_at"] else None
    except Exception:
        expiry = None
    future_cycles = 0
    future_quota = 0
    if expiry and expiry > end and base_quota:
        cursor = end
        while future_cycles < 1200:
            next_end = monthly_cycle_end(user, cursor + timedelta(seconds=1))
            if next_end > expiry:
                break
            future_cycles += 1
            future_quota += base_quota
            cursor = next_end
    current_ids = {int(p["id"]) for p in packages}
    other_pkg_remaining = 0
    other_packages: list[dict[str, Any]] = []
    for prow in connection.execute("SELECT * FROM traffic_packages WHERE owner_id = ?", (int(user["id"]),)).fetchall():
        if int(prow["id"]) in current_ids:
            continue
        try:
            pexp = parse_utc(prow["expires_at"]) if prow["expires_at"] else None
        except Exception:
            pexp = None
        if pexp is not None and pexp <= now_dt:
            continue
        other_pkg_remaining += int(prow["bytes"])
        other_packages.append({"id": int(prow["id"]), "label": human_bytes(int(prow["bytes"])), "bytes": int(prow["bytes"]), "expires_at": prow["expires_at"], "note": prow["note"], "created_at": prow["created_at"]})
    cur_pkg_remaining = 0
    for pkg_item in packages:
        try:
            cur_pkg_remaining += max(0, int(pkg_item["bytes"]) - int(pkg_item["used"]))
        except Exception:
            pass
    total_pkg_remaining = cur_pkg_remaining + other_pkg_remaining
    available_total = remaining + future_quota + other_pkg_remaining
    _life = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes), 0) AS s FROM rule_totals WHERE owner_id = ?", (int(user["id"]),)).fetchone()
    lifetime_used = int(_life["s"] or 0)
    return {
        "available_bytes": available_total,
        "available_label": f"{available_total / 1073741824:.2f} GB",
        "lifetime_bytes": lifetime_used,
        "lifetime_label": f"{lifetime_used / 1073741824:.2f} GB",
        "available_future_cycles": future_cycles,
        "available_future_label": f"{future_quota / 1073741824:.2f} GB",
        "available_pkg_label": f"{total_pkg_remaining / 1073741824:.2f} GB",
        "remaining_bytes": remaining,
        "remaining_label": human_bytes(remaining),
        "used_bytes": usage,
        "used_label": human_bytes(usage),
        "used_percent": round(used_percent, 1),
        "used_percent_text": f"{used_percent:.0f}",
        "cycle_total_bytes": cycle_total,
        "cycle_total_label": human_bytes(cycle_total),
        "base_quota_bytes": base_quota,
        "base_quota_label": human_bytes(base_quota) if base_quota else "不限",
        "bonus_bytes": bonus,
        "bonus_label": human_bytes(bonus),
        "package_count": len(packages),
        "packages": packages,
        "other_packages": other_packages,
        "cycle_start_label": start.astimezone(PANEL_TIMEZONE).strftime("%Y/%m/%d %H:%M"),
        "cycle_end_label": end.astimezone(PANEL_TIMEZONE).strftime("%Y/%m/%d %H:%M"),
        "user_expires_label": format_expiry(user["expires_at"]),
        "days_left": days_left,
        "rule_count": rule_count,
        "max_rules": max_rules,
        "rule_left": max(0, max_rules - rule_count) if max_rules else 0,
        "rule_percent": round(min(100.0, rule_count * 100.0 / max_rules), 1) if max_rules else 0,
    }


def desired_pause_reason(
    user: sqlite3.Row | dict[str, Any],
    usage: int,
    at: datetime | None = None,
    bonus_bytes: int = 0,
) -> str:
    if not int(user["active"]):
        return "disabled"
    current = at or datetime.now(timezone.utc)
    expiry = parse_utc(user["expires_at"])
    if expiry is not None and current >= expiry:
        return "expired"
    quota = int(user["monthly_quota_bytes"])
    if quota and usage >= quota + max(0, int(bonus_bytes)):
        return "quota"
    return ""


def desired_rule_pause_reason(
    rule: sqlite3.Row | dict[str, Any],
    user: sqlite3.Row | dict[str, Any],
    usage: int,
    at: datetime | None = None,
    bonus_bytes: int = 0,
) -> str:
    if int(rule["manual_disabled"] or 0) or str((rule["paused_reason"] if "paused_reason" in rule.keys() else "") or "") == "manual":
        return "manual"
    account_reason = desired_pause_reason(user, usage, at, bonus_bytes)
    if account_reason:
        return account_reason
    if not int(user["port_min"]) <= int(rule["listen_port"]) <= int(user["port_max"]):
        return "port_range"
    return ""


def queue_firewall_retry(
    connection: sqlite3.Connection,
    operation: str,
    rule: ForwardRule,
    warnings: list[str],
    *,
    rule_id: int | None = None,
    remove_listen_port: bool = True,
) -> None:
    """Persist a failed firewall operation for idempotent background retry."""
    stored_rule_id = int(rule_id if rule_id is not None else (rule.id or 0))
    key = (
        operation,
        stored_rule_id,
        rule.listen_port,
        rule.destination_ip,
        rule.destination_port,
        int(remove_listen_port),
    )
    if not warnings:
        connection.execute(
            """DELETE FROM firewall_retry_jobs
               WHERE operation=? AND rule_id=? AND listen_port=?
                 AND destination_ip=? AND destination_port=?
                 AND remove_listen_port=?""",
            key,
        )
        return
    error = "; ".join(warnings)[:1000]
    connection.execute(
        """INSERT INTO firewall_retry_jobs
           (operation, rule_id, listen_port, destination_ip, destination_port,
            remove_listen_port, attempts, last_error, created_at, last_attempt_at)
           VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
           ON CONFLICT(operation, rule_id, listen_port, destination_ip,
                       destination_port, remove_listen_port)
           DO UPDATE SET attempts=firewall_retry_jobs.attempts+1,
                         last_error=excluded.last_error,
                         last_attempt_at=excluded.last_attempt_at""",
        (*key, error, now(), now()),
    )


def process_firewall_retries(
    connection: sqlite3.Connection,
    manager: NftManager,
    active_rules: list[ForwardRule],
) -> bool:
    """Retry queued firewall work and discard jobs that are no longer relevant."""
    jobs = connection.execute("SELECT * FROM firewall_retry_jobs ORDER BY id").fetchall()
    if not jobs:
        return False
    active_by_id = {int(rule.id): rule for rule in active_rules if rule.id is not None}
    for job in jobs:
        retry_rule = ForwardRule(
            id=int(job["rule_id"]) or None,
            listen_port=int(job["listen_port"]),
            destination_ip=str(job["destination_ip"]),
            destination_port=int(job["destination_port"]),
        )
        if job["operation"] == "open":
            current = active_by_id.get(int(job["rule_id"]))
            if (
                current is None
                or current.listen_port != retry_rule.listen_port
                or (current.destination_ip, current.destination_port)
                != (retry_rule.destination_ip, retry_rule.destination_port)
            ):
                connection.execute("DELETE FROM firewall_retry_jobs WHERE id=?", (job["id"],))
                continue
            warnings = manager.firewall_open(current)
        else:
            listen_port_in_use = any(
                item.listen_port == retry_rule.listen_port for item in active_rules
            )
            destination_still_used = any(
                (item.destination_ip, item.destination_port)
                == (retry_rule.destination_ip, retry_rule.destination_port)
                for item in active_rules
            )
            warnings = manager.firewall_close(
                retry_rule,
                destination_still_used,
                remove_listen_port=bool(job["remove_listen_port"]) and not listen_port_in_use,
            )
        if warnings:
            connection.execute(
                """UPDATE firewall_retry_jobs
                   SET attempts=attempts+1, last_error=?, last_attempt_at=?
                   WHERE id=?""",
                ("; ".join(warnings)[:1000], now(), job["id"]),
            )
        else:
            connection.execute("DELETE FROM firewall_retry_jobs WHERE id=?", (job["id"],))
    return True


def cached_connection_snapshot() -> dict[str, object]:
    """Return the latest background snapshot without running conntrack in a request."""
    with _live_cache_lock:
        return _connection_cache[1]


def cached_probe(address: str, port: int) -> dict[str, Any]:
    """Return the latest background TCP probe for a target."""
    with _live_cache_lock:
        cached = _probe_cache.get((address, port))
        return cached[1] if cached else {"reachable": False, "latency_ms": None}


def _version_key(value: str) -> tuple[int, ...]:
    """Turn "v1.2.10" into a comparable tuple, ignoring any suffix."""
    return tuple(int(part) for part in re.findall(r"\d+", value or "")) or (0,)


def fetch_latest_release(force: bool = False) -> dict[str, Any]:
    """Return the newest published release, cached for LATEST_RELEASE_TTL.

    Failures are cached too: the background thread must not hammer the GitHub
    API every two seconds while the network is down.
    """
    global _latest_release_cache
    sampled = time.monotonic()
    with _latest_release_lock:
        cached_at, cached = _latest_release_cache
        if not force and cached_at and sampled - cached_at < LATEST_RELEASE_TTL:
            return dict(cached)
    payload: dict[str, Any] = {}
    request_obj = urllib.request.Request(
        f"https://api.github.com/repos/{UPDATE_REPO}/releases/latest",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"mochi-forward-panel/{PANEL_VERSION}",
        },
    )
    try:
        with urllib.request.urlopen(request_obj, timeout=8) as response:
            payload = json.loads(response.read(200_000).decode("utf-8", "replace"))
    except (urllib.error.URLError, ValueError, OSError):
        payload = {}
    tag = str(payload.get("tag_name") or "").strip().lstrip("v")
    result: dict[str, Any] = {}
    if tag:
        assets = {str(item.get("name")): str(item.get("digest") or "") for item in payload.get("assets") or []}
        result = {
            "tag": tag,
            "html_url": str(payload.get("html_url") or ""),
            "published_at": str(payload.get("published_at") or ""),
            "digest": assets.get(UPDATE_ARCHIVE_NAME, ""),
        }
    with _latest_release_lock:
        _latest_release_cache = (sampled, result)
    return dict(result)


def latest_release_cached() -> dict[str, Any]:
    with _latest_release_lock:
        return dict(_latest_release_cache[1])


def update_status_path(app: Flask) -> Path:
    return Path(app.config["DATA_DIR"]) / "update.status"


def read_update_status(app: Flask) -> dict[str, Any]:
    try:
        payload = json.loads(update_status_path(app).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"phase": "idle", "message": "", "at": ""}
    return payload if isinstance(payload, dict) else {"phase": "idle", "message": "", "at": ""}


UPDATE_ACTIVE_PHASES = {"queued", "checking", "downloading", "installing", "restarting"}
UPDATE_STATUS_STALE_SECONDS = 600


def update_status_is_stale(status: dict[str, Any]) -> bool:
    """An interrupted update leaves its phase behind; do not block forever."""
    stamp = parse_utc(status.get("at"))
    if stamp is None:
        return True
    return (datetime.now(timezone.utc) - stamp).total_seconds() > UPDATE_STATUS_STALE_SECONDS


def launch_self_update(app: Flask, tag: str | None) -> tuple[bool, str]:
    """Start deploy/self-update.sh as a transient systemd unit.

    It has to be detached: the script restarts this very service, so a child
    process owned by the web worker would be killed mid-update.
    """
    script = Path(__file__).resolve().parent / "deploy" / "self-update.sh"
    if not script.is_file():
        return False, "更新脚本 deploy/self-update.sh 不存在，请用安装器手动升级。"
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        return False, "面板必须以 root 身份运行才能自我更新。"
    if not shutil.which("systemd-run"):
        return False, "系统缺少 systemd-run，请用安装器手动升级。"
    current = read_update_status(app)
    if current.get("phase") in UPDATE_ACTIVE_PHASES and not update_status_is_stale(current):
        return False, "已有更新任务正在进行，请稍候。"
    data_dir = Path(app.config["DATA_DIR"])
    with ApplyLock(data_dir):
        runner = Path(tempfile.mkstemp(prefix="nfp-selfupdate-", suffix=".sh")[1])
        try:
            shutil.copy2(script, runner)
            os.chmod(runner, 0o700)
            update_status_path(app).write_text(
                json.dumps({"phase": "queued", "message": "已排队，正在启动更新", "at": now()}),
                encoding="utf-8",
            )
        except OSError as exc:
            return False, f"无法准备更新任务：{exc}"
    command = [
        "systemd-run",
        "--quiet",
        "--collect",
        f"--unit=nfp-selfupdate-{int(time.time())}-{secrets.token_hex(2)}",
        "--property=Type=oneshot",
        "/bin/bash",
        str(runner),
    ]
    if tag:
        command.append(tag)
    try:
        subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            close_fds=True,
        )
    except OSError as exc:
        return False, f"无法启动更新任务：{exc}"
    return True, "更新任务已启动，面板将在完成后自动重启。"


def refresh_live_observability(app: Flask) -> None:
    """Refresh conntrack and TCP latency probes outside web requests."""
    global _connection_cache
    connection = sqlite3.connect(app.config["DATABASE"], timeout=15)
    connection.row_factory = sqlite3.Row
    try:
        rules = connection.execute(
            "SELECT destination_ip, destination_port FROM forward_rules "
            "WHERE paused_reason='' AND node_id = 0 ORDER BY id"
        ).fetchall()
    finally:
        connection.close()

    manager = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
    connection_snapshot = manager.connection_snapshot()
    targets = sorted({(str(row["destination_ip"]), int(row["destination_port"])) for row in rules})
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(targets)))) as executor:
        results = list(executor.map(lambda target: probe_tcp(target[0], target[1]), targets))
    sampled_at = time.monotonic()
    with _live_cache_lock:
        _connection_cache = (sampled_at, connection_snapshot)
        _probe_cache.clear()
        _probe_cache.update(
            {
                target: (sampled_at, result)
                for target, result in zip(targets, results)
            }
        )


def reconcile_rule_state(app: Flask, at: datetime | None = None, force_apply: bool = False) -> bool:
    """Persist and load only rules whose accounts are currently allowed to forward."""
    connection = sqlite3.connect(app.config["DATABASE"], timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        with ApplyLock(Path(app.config["DATA_DIR"])):
            all_rows = connection.execute(
                "SELECT * FROM forward_rules ORDER BY listen_port"
            ).fetchall()
            rows = [r for r in all_rows if int(r["node_id"] or 0) == 0]
            remote_rows = [r for r in all_rows if int(r["node_id"] or 0) != 0]
            manager = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
            previously_enabled = [row_to_rule(row) for row in rows if not row["paused_reason"]]
            retried_firewall = process_firewall_retries(connection, manager, previously_enabled)
            prune_traffic_buckets(connection)
            try:
                connection.execute(
                    "DELETE FROM node_rule_stats WHERE NOT EXISTS ("
                    "SELECT 1 FROM forward_rules r WHERE r.node_id = node_rule_stats.node_id "
                    "AND r.listen_port = node_rule_stats.listen_port)"
                )
            except Exception:
                pass
            try:
                prune_expired_packages(connection)
            except Exception:
                pass
            # Reconcile node rules (node_id != 0): only update paused_reason in DB;
            # the WebSocket bridge pushes the new rendered rules to each node within ~0.5s.
            _rt = at or datetime.now(timezone.utc)
            _owners = {int(o["id"]): o for o in connection.execute("SELECT * FROM users").fetchall()}
            _usage_cache: dict[int, int] = {}
            _bonus_cache: dict[int, int] = {}
            for _row in remote_rows:
                _oid = int(_row["owner_id"])
                _owner = _owners.get(_oid)
                if _owner is None:
                    continue
                if _oid not in _usage_cache:
                    _usage_cache[_oid] = monthly_usage(connection, _owner, _rt)
                    _bonus_cache[_oid] = package_bytes(connection, _owner, _rt)
                _reason = desired_rule_pause_reason(_row, _owner, _usage_cache[_oid], _rt, _bonus_cache[_oid])
                if (_row["paused_reason"] or "") != _reason:
                    connection.execute("UPDATE forward_rules SET paused_reason=? WHERE id=?", (_reason, _row["id"]))
                    _action = "rule_paused" if _reason else "rule_resumed"
                    _details = "%s → %s:%s; reason=%s; node=%s" % (_row["listen_port"], _row["destination_ip"], _row["destination_port"], _reason or "policy cleared", int(_row["node_id"]))
                    connection.execute(
                        "INSERT INTO audit_events (actor_id, action, target, details, remote_addr, created_at) VALUES (NULL, ?, ?, ?, 'policy-scheduler', ?)",
                        (_action, _owner["identity_id"], _details, now()),
                    )
            connection.commit()
            if not rows:
                connection.commit()
                return retried_firewall
            TrafficMonitor(manager).sample(connection, rows)
            check_time = at or datetime.now(timezone.utc)
            owners = {
                int(owner["id"]): owner
                for owner in connection.execute("SELECT * FROM users").fetchall()
            }
            usage_by_owner: dict[int, int] = {}
            bonus_by_owner: dict[int, int] = {}
            reasons: dict[int, str] = {}
            for row in rows:
                owner_id = int(row["owner_id"])
                owner = owners[owner_id]
                if owner_id not in usage_by_owner:
                    usage_by_owner[owner_id] = monthly_usage(connection, owner, check_time)
                    bonus_by_owner[owner_id] = package_bytes(connection, owner, check_time)
                reasons[int(row["id"])] = desired_rule_pause_reason(
                    row,
                    owner,
                    usage_by_owner[owner_id],
                    check_time,
                    bonus_by_owner[owner_id],
                )
            changed = [row for row in rows if (row["paused_reason"] or "") != reasons[int(row["id"])]]
            if not changed and not force_apply:
                connection.commit()
                return retried_firewall
            enabled = [row_to_rule(row) for row in rows if not reasons[int(row["id"])]]
            manager.apply_rules(enabled)
            reset_counter_baselines(connection, enabled)

            firewall_warnings: dict[int, list[str]] = {}
            firewall_closed: set[int] = set()
            if force_apply:
                for rule in enabled:
                    if rule.id is not None:
                        warnings = manager.firewall_open(rule)
                        firewall_warnings[int(rule.id)] = warnings
                        queue_firewall_retry(
                            connection,
                            "open",
                            rule,
                            warnings,
                            rule_id=int(rule.id),
                        )
                for row in rows:
                    rule_id = int(row["id"])
                    if not reasons[rule_id]:
                        continue
                    previous = row_to_rule(row)
                    destination_still_used = any(
                        (item.destination_ip, item.destination_port)
                        == (previous.destination_ip, previous.destination_port)
                        for item in enabled
                    )
                    warnings = manager.firewall_close(previous, destination_still_used)
                    firewall_warnings.setdefault(rule_id, []).extend(warnings)
                    queue_firewall_retry(
                        connection,
                        "close",
                        previous,
                        warnings,
                        rule_id=rule_id,
                    )
                    firewall_closed.add(rule_id)
            else:
                for row in changed:
                    if not reasons[int(row["id"])]:
                        rule = row_to_rule(row)
                        warnings = manager.firewall_open(rule)
                        firewall_warnings[int(row["id"])] = warnings
                        queue_firewall_retry(
                            connection,
                            "open",
                            rule,
                            warnings,
                            rule_id=int(row["id"]),
                        )

            for row in changed:
                rule_id = int(row["id"])
                if row["paused_reason"] and not reasons[rule_id]:
                    continue
                if not row["paused_reason"] and reasons[rule_id] and rule_id not in firewall_closed:
                    previous = row_to_rule(row)
                    destination_still_used = any(
                        (item.destination_ip, item.destination_port)
                        == (previous.destination_ip, previous.destination_port)
                        for item in enabled
                    )
                    warnings = manager.firewall_close(previous, destination_still_used)
                    firewall_warnings.setdefault(rule_id, []).extend(warnings)
                    queue_firewall_retry(
                        connection,
                        "close",
                        previous,
                        warnings,
                        rule_id=rule_id,
                    )

            for row in changed:
                reason = reasons[int(row["id"])]
                connection.execute("UPDATE forward_rules SET paused_reason=? WHERE id=?", (reason, row["id"]))
                action = "rule_paused" if reason else "rule_resumed"
                warnings = "; ".join(firewall_warnings.get(int(row["id"]), []))
                details = (
                    f"{row['listen_port']} → {row['destination_ip']}:{row['destination_port']}; "
                    f"reason={reason or 'policy cleared'}"
                    + (f"; {warnings}" if warnings else "")
                )
                connection.execute(
                    "INSERT INTO audit_events (actor_id, action, target, details, remote_addr, created_at) VALUES (NULL, ?, ?, ?, 'policy-scheduler', ?)",
                    (action, owners[int(row["owner_id"])]["identity_id"], details, now()),
                )
            connection.commit()
            return True
    finally:
        connection.close()


def start_policy_scheduler(app: Flask) -> None:
    if not app.config.get("POLICY_SCHEDULER_ENABLED", True):
        return

    # Bind the targets now.  Looking them up by module-global name on every
    # tick would let anything that rebinds app.reconcile_rule_state (a test
    # patch, for instance) silently capture the background loop.
    reconcile = reconcile_rule_state
    observe = refresh_live_observability

    def worker() -> None:
        while True:
            started = time.monotonic()
            try:
                reconcile(app)
            except Exception:
                app.logger.exception("Rule policy reconciliation failed")
            time.sleep(max(0.1, POLICY_INTERVAL_SECONDS - (time.monotonic() - started)))

    def observability_worker() -> None:
        while True:
            started = time.monotonic()
            try:
                observe(app)
            except Exception:
                app.logger.exception("Live connection and latency refresh failed")
            try:
                fetch_latest_release()
            except Exception:
                app.logger.exception("Release lookup failed")
            time.sleep(max(0.1, LIVE_CACHE_SECONDS - (time.monotonic() - started)))

    threading.Thread(target=worker, name="nfp-policy-scheduler", daemon=True).start()
    threading.Thread(target=observability_worker, name="nfp-live-observability", daemon=True).start()


_dns_cache: dict[str, tuple[float, str]] = {}
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def resolve_ipv4_cached(host: str) -> str:
    host = str(host or "").strip()
    try:
        ipaddress.IPv4Address(host)
        return host
    except Exception:
        pass
    now_ts = time.time()
    hit = _dns_cache.get(host)
    if hit and now_ts - hit[0] < 60:
        return hit[1]
    ipv = socket.gethostbyname(host)
    _dns_cache[host] = (now_ts, ipv)
    return ipv


def validate_destination_host(value: str) -> str:
    text = str(value or "").strip()
    try:
        ipaddress.IPv4Address(text)
        return text
    except Exception:
        pass
    if _HOSTNAME_RE.match(text):
        return text.lower()
    raise NftOperationError("目标地址不是有效的 IPv4 或域名。")


AGENT_INSTALL_SCRIPT = r'''#!/usr/bin/env bash
# Mochi Forward node agent installer (WebSocket long connection). Usage:
#   curl -fsSL <panel>/agent/install.sh -o /tmp/mochi-agent.sh
#   sudo bash /tmp/mochi-agent.sh --panel <panel-url> --token <node-token>
set -euo pipefail
PANEL=""; TOKEN=""
while [ $# -gt 0 ]; do
  case "$1" in
    --panel) PANEL="${2:-}"; shift 2 ;;
    --token) TOKEN="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done
if [ -z "$PANEL" ] || [ -z "$TOKEN" ]; then echo "usage: mochi-agent.sh --panel URL --token TOKEN" >&2; exit 1; fi
if [ "$(id -u)" -ne 0 ]; then echo "please run as root (or via sudo)" >&2; exit 1; fi
log() { echo "[mochi-agent] $*"; }
OS_ID=""; OS_VERSION=""; OS_PRETTY=""; OS_LIKE=""
if [ -r /etc/os-release ]; then
  . /etc/os-release
  OS_ID="${ID:-}"; OS_VERSION="${VERSION_ID:-}"; OS_PRETTY="${PRETTY_NAME:-}"; OS_LIKE="${ID_LIKE:-}"
fi
VIRT="unknown"
if command -v systemd-detect-virt >/dev/null 2>&1; then VIRT="$(systemd-detect-virt 2>/dev/null || echo none)"; fi
INIT_KIND="none"
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then INIT_KIND="systemd"
elif command -v rc-service >/dev/null 2>&1; then INIT_KIND="openrc"
elif [ -d /etc/init.d ]; then INIT_KIND="sysv"
fi
find_nft() {
  command -v nft 2>/dev/null && return 0
  for _cand in /usr/sbin/nft /sbin/nft /usr/bin/nft /usr/local/sbin/nft /usr/local/bin/nft; do
    if [ -x "$_cand" ]; then echo "$_cand"; return 0; fi
  done
  return 1
}
PKG=""
if command -v apt-get >/dev/null 2>&1; then PKG="apt"
elif command -v dnf >/dev/null 2>&1; then PKG="dnf"
elif command -v yum >/dev/null 2>&1; then PKG="yum"
elif command -v apk >/dev/null 2>&1; then PKG="apk"
elif command -v pacman >/dev/null 2>&1; then PKG="pacman"
elif command -v zypper >/dev/null 2>&1; then PKG="zypper"
fi
install_pkgs() {
  [ "$#" -gt 0 ] || return 0
  case "$PKG" in
    apt)
      DEBIAN_FRONTEND=noninteractive apt-get update -qq || { echo "[mochi-agent] apt-get update failed" >&2; return 1; }
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" ;;
    dnf) dnf install -y -q "$@" ;;
    yum) yum install -y -q "$@" ;;
    apk) apk add --no-cache "$@" ;;
    pacman) pacman -Sy --noconfirm --needed "$@" ;;
    zypper) zypper --non-interactive install -y "$@" ;;
    *) return 1 ;;
  esac
}
python_ok() { "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 8) else 1)' >/dev/null 2>&1; }
pick_python() {
  for _py in python3 python3.13 python3.12 python3.11 python3.10 python3.9; do
    _path="$(command -v "$_py" 2>/dev/null || true)"
    if [ -n "$_path" ] && python_ok "$_path"; then echo "$_path"; return 0; fi
  done
  return 1
}
log "detected OS: ${OS_PRETTY:-unknown} (id=${OS_ID:-unknown} version=${OS_VERSION:-unknown}); virt=${VIRT}; init=${INIT_KIND}; package_manager=${PKG:-none}"
PYBIN="$(pick_python || true)"
need_pkgs=""
[ -z "$PYBIN" ] && need_pkgs="$need_pkgs python3"
find_nft >/dev/null 2>&1 || need_pkgs="$need_pkgs nftables"
[ -d /etc/ssl/certs ] || need_pkgs="$need_pkgs ca-certificates"
if [ -n "$need_pkgs" ]; then
  log "detected missing dependencies:$need_pkgs"
  if [ -z "$PKG" ]; then
    echo "[mochi-agent] unsupported OS/package manager; cannot auto-install:$need_pkgs" >&2
    exit 1
  fi
  log "installing dependencies with $PKG ..."
  install_pkgs $need_pkgs || { echo "[mochi-agent] dependency installation failed:$need_pkgs" >&2; exit 1; }
fi
PYBIN="$(pick_python || true)"
if [ -z "$PYBIN" ]; then
  echo "[mochi-agent] Python 3.8+ is required but not available (python3: $(python3 --version 2>&1 || echo missing)); please install Python 3.8 or newer" >&2
  exit 1
fi
NFT_BIN="$(find_nft || true)"
if [ -z "$NFT_BIN" ]; then
  log "nft not found - installing nftables package ..."
  if [ -z "$PKG" ]; then echo "[mochi-agent] nftables is required and no supported package manager was found" >&2; exit 1; fi
  install_pkgs nftables || true
  NFT_BIN="$(find_nft || true)"
fi
if [ -z "$NFT_BIN" ]; then echo "[mochi-agent] nftables (nft) installation failed" >&2; exit 1; fi
if ! "$PYBIN" -c "import websockets" >/dev/null 2>&1; then
  log "python websockets module missing - installing ..."
  case "$PKG" in
    apt) install_pkgs python3-websockets >/dev/null 2>&1 || true ;;
    apk) install_pkgs py3-websockets >/dev/null 2>&1 || true ;;
    pacman) install_pkgs python-websockets >/dev/null 2>&1 || true ;;
    dnf|yum) install_pkgs python3-websockets >/dev/null 2>&1 || true ;;
    zypper) install_pkgs python3-websockets >/dev/null 2>&1 || true ;;
  esac
fi
if ! "$PYBIN" -c "import websockets" >/dev/null 2>&1; then
  log "installing websockets with pip ..."
  if ! "$PYBIN" -m pip --version >/dev/null 2>&1; then
    case "$PKG" in
      apt) install_pkgs python3-pip >/dev/null 2>&1 || true ;;
      dnf|yum) install_pkgs python3-pip >/dev/null 2>&1 || true ;;
      apk) install_pkgs py3-pip >/dev/null 2>&1 || true ;;
      pacman) install_pkgs python-pip >/dev/null 2>&1 || true ;;
      zypper) install_pkgs python3-pip >/dev/null 2>&1 || true ;;
    esac
  fi
  if "$PYBIN" -m pip --version >/dev/null 2>&1; then
    "$PYBIN" -m pip install --quiet --break-system-packages websockets >/dev/null 2>&1 || "$PYBIN" -m pip install --quiet websockets >/dev/null 2>&1 || true
    if ! "$PYBIN" -c "import websockets" >/dev/null 2>&1; then
      "$PYBIN" -m pip install --quiet --break-system-packages "websockets<14" >/dev/null 2>&1 || "$PYBIN" -m pip install --quiet "websockets<14" >/dev/null 2>&1 || true
    fi
  fi
fi
if ! "$PYBIN" -c "import websockets" >/dev/null 2>&1; then echo "[mochi-agent] python websockets module installation failed" >&2; exit 1; fi
log "environment ready: $("$PYBIN" --version 2>&1) at $PYBIN; nft=$NFT_BIN; system=${OS_PRETTY:-unknown}; virt=${VIRT}; init=${INIT_KIND}"
if [ -w /proc/sys/net/ipv4/ip_forward ]; then
  if command -v sysctl >/dev/null 2>&1; then sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true; else echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null || true; fi
  if [ -d /etc/sysctl.d ]; then printf "net.ipv4.ip_forward = 1\n" > /etc/sysctl.d/99-mochi-agent-forward.conf; fi
fi
if command -v modprobe >/dev/null 2>&1; then modprobe nf_tables >/dev/null 2>&1 || true; fi
if ! "$NFT_BIN" list tables >/dev/null 2>&1; then
  echo "[mochi-agent] warning: nft is installed but kernel netfilter is not usable; forwarding rules may fail to apply" >&2
fi
install -d -m 0700 /etc/mochi-agent
install -d -m 0755 /etc/nftables.d
umask 077
printf "NFP_PANEL=%s\nNFP_TOKEN=%s\n" "$PANEL" "$TOKEN" > /etc/mochi-agent/agent.env
OS_ID="$OS_ID" OS_VERSION="$OS_VERSION" OS_PRETTY="$OS_PRETTY" OS_LIKE="$OS_LIKE" VIRT="$VIRT" INIT_KIND="$INIT_KIND" PKG="$PKG" PYBIN="$PYBIN" "$PYBIN" - <<'PLATFORMEOF'
import json, os, platform
data = {"os_id": os.environ.get("OS_ID", ""), "os_version": os.environ.get("OS_VERSION", ""), "os_pretty": os.environ.get("OS_PRETTY", ""), "os_like": os.environ.get("OS_LIKE", ""), "kernel": platform.release(), "arch": platform.machine(), "package_manager": os.environ.get("PKG", ""), "virtualization": os.environ.get("VIRT", ""), "init": os.environ.get("INIT_KIND", ""), "python": os.environ.get("PYBIN", "")}
try:
    with open("/etc/mochi-agent/platform.json", "w") as fh:
        json.dump(data, fh, ensure_ascii=False)
except Exception:
    pass
PLATFORMEOF
rm -f /etc/mochi-agent/updating
cat > /usr/local/sbin/mochi-agent.py <<'PYEOF'
#!/usr/bin/env python3
"""Mochi Forward node agent (WebSocket long connection + metrics reporting)."""
import asyncio, hashlib, json, os, platform, re, shutil, socket, struct, subprocess, time
try:
    import ctypes as _ctypes
    _libc = _ctypes.CDLL(None)
    _libc.prctl.argtypes = [_ctypes.c_int, _ctypes.c_char_p, _ctypes.c_ulong, _ctypes.c_ulong, _ctypes.c_ulong]
    _libc.prctl(15, b"mochi-agent", 0, 0, 0)  # PR_SET_NAME -> top shows mochi-agent instead of python3
except Exception:
    pass

AGENT_VERSION = "agent-v1.0.4"
PANEL = os.environ.get("NFP_PANEL", "").rstrip("/")
TOKEN = os.environ.get("NFP_TOKEN", "")
STATE_PATH = "/etc/mochi-agent/state.json"
CONF_PATH = "/etc/nftables.d/port-forward.conf"
NFT = shutil.which("nft") or "/usr/sbin/nft"
TABLE = "port_forward"
_PREV = {}


def _meminfo():
    try:
        data = {}
        for line in open("/proc/meminfo"):
            key, _, rest = line.partition(":")
            data[key] = rest.strip()
        total = int(data.get("MemTotal", "0 kB").split()[0])
        avail = int(data.get("MemAvailable", data.get("MemFree", "0 kB")).split()[0])
        return total, total - avail
    except Exception:
        return 0, 0


def _load():
    try:
        return "%.2f" % os.getloadavg()[0]
    except Exception:
        return ""


def _address():
    for _target in (("8.8.8.8", 80), ("1.1.1.1", 80), ("2001:4860:4860::8888", 80)):
        try:
            _fam = socket.AF_INET6 if ":" in _target[0] else socket.AF_INET
            s = socket.socket(_fam, socket.SOCK_DGRAM)
            s.connect(_target)
            ip = s.getsockname()[0]
            s.close()
            if ip:
                return ip
        except Exception:
            continue
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return ""


def _load_state():
    try:
        with open(STATE_PATH) as fh:
            return json.load(fh)
    except Exception:
        return {}


def _save_state(state):
    tmp = STATE_PATH + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(state, fh)
    os.replace(tmp, STATE_PATH)


def _nft(args):
    try:
        return subprocess.run([NFT] + args, capture_output=True, text=True)
    except OSError as exc:
        return subprocess.CompletedProcess([NFT] + args, 127, "", str(exc))


def apply_desired(payload):
    script = payload.get("nft") or ""
    if not script.strip():
        return payload.get("nft_error") or "no-script"
    digest = payload.get("nft_sha256") or hashlib.sha256(script.encode()).hexdigest()
    state = _load_state()
    if state.get("applied") == digest:
        # After a node reboot the saved state survives but the kernel table is gone; re-apply in that case.
        if _nft(["list", "table", "ip", TABLE]).returncode == 0:
            return "unchanged"
    lines = script.splitlines()
    head = []
    if lines and lines[0].startswith("#!"):
        head = [lines.pop(0)]
    exists = _nft(["list", "table", "ip", TABLE]).returncode == 0
    tx = list(head)
    tx.append("# Loaded by mochi-agent as a single nftables transaction.")
    if exists:
        tx.append("delete table ip " + TABLE)
    tx.extend(lines)
    path = "/etc/mochi-agent/desired.nft"
    with open(path, "w") as fh:
        fh.write("\n".join(tx) + "\n")
    check = _nft(["-c", "-f", path])
    if check.returncode != 0:
        state["last_error"] = (check.stderr or check.stdout).strip()[:500]
        state["last_attempt"] = int(time.time())
        _save_state(state)
        return "check-failed"
    result = _nft(["-f", path])
    if result.returncode != 0:
        state["last_error"] = (result.stderr or result.stdout).strip()[:500]
        state["last_attempt"] = int(time.time())
        _save_state(state)
        return "apply-failed"
    try:
        with open(CONF_PATH, "w") as fh:
            fh.write(script)
    except Exception:
        pass
    state.update({"applied": digest, "applied_at": int(time.time()), "last_error": "", "rules": len(payload.get("rules") or [])})
    _save_state(state)
    return "applied"


def _nft_bytes():
    out = {}
    r = _nft(["list", "table", "ip", TABLE])
    if r.returncode != 0:
        return out
    rx = re.compile(r'counter packets (\d+) bytes (\d+) .*comment "nfp:traffic-(out|in):(\d+)"')
    for line in r.stdout.splitlines():
        m = rx.search(line)
        if m:
            port = int(m.group(4)); kind = m.group(3); b = int(m.group(2))
            out.setdefault(port, {"out": 0, "in": 0})[kind] = b
    return out


def _connections(ports, local_ip):
    res = {p: {"tcp": 0, "udp": 0} for p in ports}
    try:
        if os.path.exists("/proc/net/nf_conntrack"):
            for line in open("/proc/net/nf_conntrack"):
                parts = line.split()
                if len(parts) < 4:
                    continue
                proto = parts[2]
                if proto not in ("tcp", "udp"):
                    continue
                kv = {}
                for _tok in parts:
                    if "=" in _tok:
                        _k, _v = _tok.split("=", 1)
                        if _k not in kv:
                            kv[_k] = _v
                try:
                    dp = int(kv.get("dport", "0"))
                except Exception:
                    continue
                if dp in res and kv.get("dst") == local_ip:
                    res[dp][proto] += 1
    except Exception:
        pass
    return res


def _conntrack_counts():
    path = "/proc/net/nf_conntrack"
    if not os.path.exists(path):
        return None, None
    try:
        tcp_c = udp_c = 0
        with open(path) as fh:
            for line in fh:
                parts = line.split()
                if len(parts) > 2:
                    if parts[2] == "tcp":
                        tcp_c += 1
                    elif parts[2] == "udp":
                        udp_c += 1
        return tcp_c, udp_c
    except Exception:
        return None, None


def _read_text(path):
    try:
        with open(path) as fh:
            return fh.read().strip()
    except Exception:
        return ""


def _cgroup_base():
    if not os.path.exists("/sys/fs/cgroup/cgroup.controllers"):
        return ""
    try:
        for line in open("/proc/self/cgroup"):
            parts = line.strip().split(":", 2)
            if len(parts) == 3 and parts[0] == "0" and parts[1] == "":
                rel = parts[2].lstrip("/")
                path = os.path.join("/sys/fs/cgroup", rel) if rel else "/sys/fs/cgroup"
                if os.path.isdir(path):
                    return path
    except Exception:
        pass
    return "/sys/fs/cgroup"


def _cgroup_metrics():
    base = _cgroup_base()
    if not base:
        return None, None, None, None
    mem_used = mem_total = None
    try:
        cur = _read_text(os.path.join(base, "memory.current"))
        mx = _read_text(os.path.join(base, "memory.max"))
        if cur and mx and mx != "max":
            mem_used = int(cur)
            mem_total = int(mx)
    except Exception:
        mem_used = mem_total = None
    quota = None
    try:
        parts = _read_text(os.path.join(base, "cpu.max")).split()
        if len(parts) == 2 and parts[0] != "max":
            q = int(parts[0]); per = int(parts[1])
            if q > 0 and per > 0:
                quota = float(q) / float(per)
    except Exception:
        quota = None
    usage = None
    try:
        for line in _read_text(os.path.join(base, "cpu.stat")).splitlines():
            bits = line.split()
            if len(bits) == 2 and bits[0] == "usage_usec":
                usage = int(bits[1])
                break
    except Exception:
        usage = None
    return mem_used, mem_total, quota, usage


def _cgroup_cpu_pct(quota, usage):
    if usage is None:
        return None
    now_t = time.monotonic()
    prev = _PREV.get("cg_cpu")
    _PREV["cg_cpu"] = (now_t, usage)
    if not prev or now_t <= prev[0]:
        return 0.0
    dt = now_t - prev[0]
    du = max(0, usage - prev[1])
    ratio = quota if quota and quota > 0 else float(max(1, os.cpu_count() or 1))
    pct = (du / (dt * 1000000.0)) / ratio * 100.0
    return round(max(0.0, min(100.0, pct)), 1)


def _schedule_agent_update(info):
    marker = "/etc/mochi-agent/updating"
    try:
        if os.path.exists(marker) and (time.time() - os.path.getmtime(marker)) < 180:
            return
        with open(marker, "w") as fh:
            fh.write(str((info or {}).get("version") or "latest"))
    except Exception:
        pass
    inner = (
        'set -a; . /etc/mochi-agent/agent.env 2>/dev/null; set +a; '
        'rm -f /tmp/mochi-agent-update.sh; '
        '(command -v curl >/dev/null 2>&1 && curl -fsSL --max-time 30 "$NFP_PANEL/agent/install.sh" -o /tmp/mochi-agent-update.sh || '
        'wget -qO /tmp/mochi-agent-update.sh "$NFP_PANEL/agent/install.sh") && '
        'bash /tmp/mochi-agent-update.sh --panel "$NFP_PANEL" --token "$NFP_TOKEN"'
    )
    try:
        if shutil.which("systemd-run") and os.path.isdir("/run/systemd/system"):
            unit = "mochi-agent-updater-%d" % int(time.time())
            subprocess.Popen(["systemd-run", "--unit=" + unit, "--collect", "--quiet", "/bin/bash", "-c", inner], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        else:
            subprocess.Popen(["/bin/bash", "-c", inner], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        print("agent update scheduled:", str((info or {}).get("version") or "latest"), flush=True)
    except Exception as exc:
        print("agent update failed:", exc, flush=True)
        try:
            os.remove(marker)
        except Exception:
            pass


def _latency(host, port, timeout=0.8):
    try:
        t0 = time.perf_counter()
        s = socket.create_connection((str(host), int(port)), timeout=timeout)
        elapsed = round((time.perf_counter() - t0) * 1000, 1)
        # Close the handshake-only probe socket with RST (SO_LINGER 0) so a
        # 1-second probe cadence does not accumulate 60s TIME_WAIT sockets or
        # 120s conntrack TIME_WAIT entries on the node. Failure to set the
        # option must never turn a successful probe into a null latency.
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except Exception:
            pass
        try:
            s.close()
        except Exception:
            pass
        return elapsed
    except Exception:
        return None


def _cpu_pct():
    try:
        parts = [int(x) for x in open("/proc/stat").readline().split()[1:]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        total = sum(parts)
        prev = _PREV.get("cpu")
        _PREV["cpu"] = (total, idle)
        if not prev:
            return 0.0
        dt = total - prev[0]
        di = idle - prev[1]
        return round(max(0.0, min(100.0, 100.0 * (dt - di) / dt)), 1) if dt > 0 else 0.0
    except Exception:
        return 0.0


def _net_bytes():
    rx = tx = 0
    try:
        for i, line in enumerate(open("/proc/net/dev")):
            if i < 2 or ":" not in line:
                continue
            name, rest = line.split(":", 1)
            if name.strip() == "lo":
                continue
            cols = rest.split()
            rx += int(cols[0]); tx += int(cols[8])
    except Exception:
        pass
    return rx, tx


def system_metrics():
    mem_total, mem_used = _meminfo()
    mem_used_bytes = mem_used * 1024
    mem_total_bytes = mem_total * 1024
    cg_mem_used, cg_mem_total, cg_quota, cg_cpu_usage = _cgroup_metrics()
    if cg_mem_used is not None and cg_mem_total:
        mem_used_bytes = cg_mem_used
        mem_total_bytes = cg_mem_total
    cpu_pct = _cgroup_cpu_pct(cg_quota, cg_cpu_usage)
    if cpu_pct is None:
        cpu_pct = _cpu_pct()
    disk_total = disk_used = 0
    try:
        st = os.statvfs("/")
        disk_total = st.f_blocks * st.f_frsize
        disk_used = (st.f_blocks - st.f_bfree) * st.f_frsize
    except Exception:
        pass
    uptime = 0
    try:
        uptime = int(float(open("/proc/uptime").read().split()[0]))
    except Exception:
        pass
    rx, tx = _net_bytes()
    now_t = time.time()
    nrx = ntx = 0.0
    prev = _PREV.get("net")
    _PREV["net"] = (now_t, rx, tx)
    if prev and now_t > prev[0]:
        nrx = round(max(0, rx - prev[1]) / (now_t - prev[0]), 1)
        ntx = round(max(0, tx - prev[2]) / (now_t - prev[0]), 1)
    tcp_c, udp_c = _conntrack_counts()
    return {"cpus": os.cpu_count(), "load": _load(), "cpu_pct": cpu_pct,
            "mem_pct": round(mem_used_bytes * 100.0 / mem_total_bytes, 1) if mem_total_bytes else 0,
            "mem_used": mem_used_bytes, "mem_total": mem_total_bytes,
            "disk_pct": round(disk_used * 100.0 / disk_total, 1) if disk_total else 0,
            "disk_used": disk_used, "disk_total": disk_total,
            "tcp_conns": tcp_c, "udp_conns": udp_c,
            "uptime": uptime, "net_rx_bps": nrx, "net_tx_bps": ntx}


def build_heartbeat():
    state = _load_state()
    sm = system_metrics()
    return {"hostname": socket.gethostname(), "address": _address(), "agent_version": AGENT_VERSION,
            "info": {"cpus": os.cpu_count(), "load": _load(), "mem": "%.0f%%" % (sm.get("mem_pct", 0) or 0), "kernel": platform.release()},
            "nft_status": state.get("applied", ""), "nft_error": state.get("last_error", "")}


def build_report(payload, local_ip):
    rules = payload.get("rules") or []
    counters = _nft_bytes()
    ports = []
    for r in rules:
        try:
            ports.append(int(r.get("listen_port")))
        except Exception:
            pass
    conns = _connections(ports, local_ip)
    lat = {}
    try:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=min(8, max(1, len(rules)))) as ex:
            futures = {ex.submit(_latency, str(r.get("destination_ip") or ""), r.get("destination_port") or 0): int(r.get("listen_port")) for r in rules}
            for fut, p in futures.items():
                try:
                    lat[p] = fut.result(timeout=1.0)
                except Exception:
                    lat[p] = None
    except Exception:
        lat = {}
    per = {}
    for r in rules:
        try:
            port = int(r.get("listen_port"))
        except Exception:
            continue
        per[str(port)] = {"out": int(counters.get(port, {}).get("out", 0)), "in": int(counters.get(port, {}).get("in", 0)),
                          "tcp": int(conns.get(port, {}).get("tcp", 0)), "udp": int(conns.get(port, {}).get("udp", 0)),
                          "latency_ms": lat.get(port)}
    return {"system": system_metrics(), "rules": per}


async def run_ws():
    import ssl as _ssl
    import websockets
    base = PANEL.replace("https://", "wss://").replace("http://", "ws://")
    url = base + "/agent/ws"
    ctx = _ssl.create_default_context() if url.startswith("wss://") else None
    import inspect as _inspect
    _hp = {"Authorization": "Bearer " + TOKEN}
    _auth_kw = {}
    try:
        _params = _inspect.signature(websockets.connect).parameters
        if "additional_headers" in _params:
            _auth_kw["additional_headers"] = _hp
        else:
            _auth_kw["extra_headers"] = _hp
    except Exception:
        _auth_kw["extra_headers"] = _hp
    backoff = 1
    _loop = asyncio.get_running_loop()
    while True:
        payload = None
        try:
            async with websockets.connect(url, ping_interval=10, ping_timeout=10, max_size=2 ** 22, open_timeout=15, ssl=ctx, **_auth_kw) as ws:
                backoff = 1
                async def receiver():
                    nonlocal payload
                    async for raw in ws:
                        try:
                            msg = json.loads(raw)
                        except Exception:
                            continue
                        if msg.get("type") == "rules":
                            payload = msg
                            try:
                                status = apply_desired(msg)
                                if status != "unchanged":
                                    print("agent:", status, flush=True)
                            except Exception as exc:
                                print("agent apply error:", exc, flush=True)
                            try:
                                with open("/etc/mochi-agent/rules.json", "w") as fh:
                                    json.dump(msg.get("rules", []), fh)
                            except Exception:
                                pass
                        elif msg.get("type") == "agent_update":
                            try:
                                _schedule_agent_update(msg.get("data") or {})
                            except Exception as exc:
                                print("agent update schedule error:", exc, flush=True)
                rt = asyncio.create_task(receiver())
                tick = 0
                try:
                    await ws.send(json.dumps({"type": "heartbeat", "data": build_heartbeat()}))
                except Exception:
                    pass
                while not rt.done():
                    if tick % 10 == 0:
                        try:
                            await ws.send(json.dumps({"type": "heartbeat", "data": build_heartbeat()}))
                        except Exception:
                            break
                    if payload is not None:
                        try:
                            body = await _loop.run_in_executor(None, build_report, payload, _address())
                            await ws.send(json.dumps({"type": "report", "data": body}))
                        except Exception as exc:
                            print("agent report error:", exc, flush=True)
                    tick += 1
                    await asyncio.sleep(1)
        except Exception as exc:
            print("agent ws error:", exc, flush=True)
        await asyncio.sleep(backoff)
        backoff = min(30, backoff * 2)


def main():
    asyncio.run(run_ws())


if __name__ == "__main__":
    main()
PYEOF
chmod 0755 /usr/local/sbin/mochi-agent.py
if [ "$INIT_KIND" = "systemd" ]; then
  cat > /etc/systemd/system/mochi-agent.service <<UNIT
[Unit]
Description=Mochi Forward Node Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=/etc/mochi-agent/agent.env
ExecStart=$PYBIN /usr/local/sbin/mochi-agent.py
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=/etc/mochi-agent /etc/nftables.d

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable mochi-agent >/dev/null 2>&1 || true
  systemctl restart mochi-agent
  sleep 1
  echo "Mochi Forward agent (WS) installed: $(systemctl is-active mochi-agent 2>/dev/null || echo unknown)"
elif [ "$INIT_KIND" = "openrc" ]; then
  cat > /etc/init.d/mochi-agent <<'OPENRC'
#!/sbin/openrc-run
name="mochi-agent"
description="Mochi Forward Node Agent"
command="__PYBIN__"
command_args="/usr/local/sbin/mochi-agent.py"
command_background="yes"
pidfile="/run/mochi-agent.pid"
depend() {
  need net
  after firewall
}
start_pre() {
  set -a
  . /etc/mochi-agent/agent.env
  set +a
  export NFP_PANEL NFP_TOKEN
}
OPENRC
  sed -i "s|__PYBIN__|$PYBIN|g" /etc/init.d/mochi-agent
  chmod 0755 /etc/init.d/mochi-agent
  rc-update add mochi-agent default >/dev/null 2>&1 || true
  rc-service mochi-agent restart >/dev/null 2>&1 || true
  sleep 1
  echo "Mochi Forward agent (WS) installed: $(rc-service mochi-agent status 2>&1 | tail -1)"
elif [ "$INIT_KIND" = "sysv" ]; then
  cat > /etc/init.d/mochi-agent <<'SYSV'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          mochi-agent
# Required-Start:    $network $remote_fs
# Required-Stop:     $network $remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Mochi Forward Node Agent
### END INIT INFO
DAEMON="__PYBIN__"
ARGS="/usr/local/sbin/mochi-agent.py"
PIDFILE="/run/mochi-agent.pid"
start() {
  if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then return 0; fi
  set -a
  . /etc/mochi-agent/agent.env
  set +a
  nohup "$DAEMON" "$ARGS" >> /var/log/mochi-agent.log 2>&1 &
  echo $! > "$PIDFILE"
}
stop() {
  if [ -f "$PIDFILE" ]; then kill "$(cat "$PIDFILE")" 2>/dev/null || true; rm -f "$PIDFILE"; fi
}
case "$1" in
  start) start ;;
  stop) stop ;;
  restart) stop; sleep 1; start ;;
  status) if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then echo running; else echo stopped; exit 3; fi ;;
  *) echo "usage: $0 {start|stop|restart|status}"; exit 2 ;;
esac
SYSV
  sed -i "s|__PYBIN__|$PYBIN|g" /etc/init.d/mochi-agent
  chmod 0755 /etc/init.d/mochi-agent
  if command -v update-rc.d >/dev/null 2>&1; then update-rc.d mochi-agent defaults >/dev/null 2>&1 || true; fi
  if command -v chkconfig >/dev/null 2>&1; then chkconfig mochi-agent on >/dev/null 2>&1 || true; fi
  /etc/init.d/mochi-agent restart >/dev/null 2>&1 || true
  sleep 1
  echo "Mochi Forward agent (WS) installed: $(/etc/init.d/mochi-agent status 2>&1 | tail -1)"
else
  echo "[mochi-agent] no service manager detected; starting mochi-agent in background (no boot autostart)"
  if [ -f /run/mochi-agent.pid ]; then kill "$(cat /run/mochi-agent.pid)" 2>/dev/null || true; rm -f /run/mochi-agent.pid; fi
  for _p in $(pgrep -f '^([^ ]*/)?python3 /usr/local/sbin/mochi-agent.py$' 2>/dev/null || true); do kill "$_p" 2>/dev/null || true; done
  nohup env NFP_PANEL="$PANEL" NFP_TOKEN="$TOKEN" "$PYBIN" /usr/local/sbin/mochi-agent.py >/var/log/mochi-agent.log 2>&1 &
  echo $! > /run/mochi-agent.pid
  sleep 1
  echo "Mochi Forward agent (WS) started in background: pid $(cat /run/mochi-agent.pid 2>/dev/null || echo unknown)"
fi
'''


def create_app(test_config: dict[str, Any] | None = None) -> Flask:
    data_dir = Path(os.environ.get("PANEL_DATA_DIR", "/var/lib/mochi-forward-panel"))
    secret_key = os.environ.get("PANEL_SECRET_KEY")
    if not secret_key and not test_config:
        raise RuntimeError("必须设置 PANEL_SECRET_KEY（例如 openssl rand -hex 32）。")

    app = Flask(__name__)
    proxy_count = max(0, int(os.environ.get("PANEL_TRUSTED_PROXY_COUNT", "0")))
    if proxy_count:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxy_count, x_proto=proxy_count, x_host=proxy_count)
    app.config.from_mapping(
        SECRET_KEY=secret_key or "test-secret-only",
        DATA_DIR=str(data_dir),
        DATABASE=str(data_dir / "panel.db"),
        FORWARD_CONFIG=os.environ.get("PANEL_FORWARD_CONFIG", "/etc/nftables.d/port-forward.conf"),
        MAIN_CONFIG=os.environ.get("PANEL_MAIN_CONFIG", "/etc/nftables.conf"),
        SYSCTL_CONFIG=os.environ.get("PANEL_SYSCTL_CONFIG", "/etc/sysctl.d/99-nft-forward.conf"),
        UPLOAD_DIR=str(data_dir / "avatars"),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("PANEL_COOKIE_SECURE", "1") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(days=7),
        SESSION_REFRESH_EACH_REQUEST=False,
        MAX_CONTENT_LENGTH=MAX_AVATAR_BYTES + 64 * 1024,
        POLICY_SCHEDULER_ENABLED=os.environ.get("PANEL_POLICY_SCHEDULER", "1") == "1",
    )
    if test_config:
        app.config.update(test_config)
        if "POLICY_SCHEDULER_ENABLED" not in test_config:
            app.config["POLICY_SCHEDULER_ENABLED"] = False

    init_schema(app)
    app.jinja_env.filters["expiry_time"] = format_expiry
    app.jinja_env.filters["expiry_input"] = expiry_input_value
    app.jinja_env.filters["reset_schedule"] = format_reset_schedule
    app.jinja_env.filters["pause_label"] = pause_label
    app.jinja_env.filters["bytes_label"] = human_bytes
    app.teardown_appcontext(close_db)
    start_policy_scheduler(app)

    @app.after_request
    def add_security_headers(response: Any) -> Any:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if (response.mimetype or "").startswith("text/html") or (response.mimetype or "") == "application/json" or request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.get("/healthz")
    def healthz() -> Any:
        """Readiness probe for the installer and the reverse proxy.

        Deliberately unauthenticated and database-free so it stays cheap and
        reveals nothing beyond "the WSGI app answered".
        """
        return jsonify({"status": "ok"})

    @app.get("/api/version")
    @login_required
    def version_api() -> Any:
        latest = (
            fetch_latest_release(force=True)
            if request.args.get("refresh") == "1"
            else latest_release_cached()
        )
        latest_tag = str(latest.get("tag") or "")
        return jsonify(
            {
                "current": PANEL_VERSION,
                "latest": latest_tag or PANEL_VERSION,
                "latest_known": bool(latest_tag),
                "update_available": bool(latest_tag) and _version_key(latest_tag) > _version_key(PANEL_VERSION),
                "release_url": str(latest.get("html_url") or ""),
                "published_at": str(latest.get("published_at") or ""),
                "publisher": UPDATE_REPO,
                "can_update": current_user()["role"] == "admin",
                "status": read_update_status(app),
            }
        )

    @app.get("/api/update-status")
    @login_required
    def update_status_api() -> Any:
        return jsonify(read_update_status(app))

    @app.post("/api/update")
    @admin_required
    def start_update() -> Any:
        require_csrf()
        tag = (request.form.get("tag") or "").strip()
        if tag and not re.fullmatch(r"v?\d+\.\d+\.\d+", tag):
            return jsonify({"ok": False, "message": "版本号格式不正确。"}), 400
        if tag and _version_key(tag) <= _version_key(PANEL_VERSION):
            return (
                jsonify(
                    {
                        "ok": False,
                        "message": f"目标版本 {tag} 不高于当前 v{PANEL_VERSION}，已拒绝；如需回滚请通过 SSH 手动处理。",
                    }
                ),
                409,
            )
        started, message = launch_self_update(app, tag or None)
        add_audit(
            "panel_update",
            tag or "latest",
            f"self-update {'started' if started else 'rejected'}: {message}",
        )
        get_db().commit()
        return jsonify({"ok": started, "message": message}), 202 if started else 409

    def _rule_totals_map(connection: sqlite3.Connection) -> dict[tuple[int, int], tuple[int, int]]:
        return {
            (int(item["listen_port"]), int(item["owner_id"])): (int(item["inbound_bytes"]), int(item["outbound_bytes"]))
            for item in connection.execute("SELECT listen_port, owner_id, inbound_bytes, outbound_bytes FROM rule_totals")
        }

    def _nodes_map(connection: sqlite3.Connection) -> dict[int, dict[str, Any]]:
        result: dict[int, dict[str, Any]] = {}
        try:
            _now = datetime.now(timezone.utc)
            for row in connection.execute("SELECT id, name, display_ip, address, multiplier, last_seen FROM nodes ORDER BY sort_order ASC, id ASC").fetchall():
                ip = str(row["display_ip"] or row["address"] or "")
                online = False
                try:
                    if row["last_seen"]:
                        online = node_online(row["last_seen"], _now)
                except Exception:
                    online = False
                result[int(row["id"])] = {"name": str(row["name"]), "ip": ip, "multiplier": float(row["multiplier"] or 1), "state": "online" if online else "offline"}
        except Exception:
            pass
        return result

    def _port_ranges_for_user(connection: sqlite3.Connection, user: sqlite3.Row) -> dict[int, str]:
        out: dict[int, str] = {}
        try:
            for r in connection.execute("SELECT node_id, port_start, port_end FROM node_assignments WHERE user_id = ?", (int(user["id"]),)).fetchall():
                out[int(r["node_id"])] = f"{int(r['port_start'])}–{int(r['port_end'])}"

        except Exception:
            pass
        return out


    def _visible_nodes_map(connection: sqlite3.Connection, user: sqlite3.Row) -> dict[int, dict[str, Any]]:
        full = _nodes_map(connection)
        allowed = {int(r["node_id"]) for r in connection.execute("SELECT node_id FROM node_assignments WHERE user_id = ?", (user["id"],)).fetchall()}
        return {k: v for k, v in full.items() if k in allowed}


    def _stats_map(connection: sqlite3.Connection) -> dict[tuple[int, int], dict[str, Any]]:
        out: dict[tuple[int, int], dict[str, Any]] = {}
        try:
            _fresh_cut, _online_cut = live_cutoff_strings()
            for row in connection.execute(
                "SELECT s.node_id, s.listen_port, s.latency_ms, s.conn_tcp, s.conn_udp " + NODE_LIVE_JOIN,
                (_fresh_cut, _online_cut),
            ).fetchall():
                out[(int(row["node_id"]), int(row["listen_port"]))] = {"latency": row["latency_ms"], "tcp": int(row["conn_tcp"] or 0), "udp": int(row["conn_udp"] or 0)}
        except Exception:
            pass
        return out

    def _conn_summary(connection: sqlite3.Connection, owner_id: int | None) -> tuple[int, int]:
        _fresh_cut, _online_cut = live_cutoff_strings()
        sql = "SELECT COALESCE(SUM(s.conn_tcp),0) AS tcp, COALESCE(SUM(s.conn_udp),0) AS udp " + NODE_LIVE_JOIN
        params: list[Any] = [_fresh_cut, _online_cut]
        if owner_id is not None:
            sql += " AND r.owner_id = ?"
            params.append(owner_id)
        row = connection.execute(sql, params).fetchone()
        return int(row["tcp"] or 0), int(row["udp"] or 0)

    def _node_view(row: sqlite3.Row) -> dict[str, Any]:
        try:
            info = json.loads(row["info"] or "{}")
        except (TypeError, ValueError):
            info = {}
        if not isinstance(info, dict):
            info = {}
        last_seen = str(row["last_seen"] or "")
        online = node_online(last_seen)
        state = "online" if online else ("offline" if last_seen else "pending")
        mem_pct = None
        mem_raw = str(info.get("mem", "") or "").strip()
        if mem_raw.endswith("%"):
            try:
                mem_pct = max(0, min(100, int(float(mem_raw[:-1]))))
            except ValueError:
                mem_pct = None
        return {
            "id": int(row["id"]),
            "name": row["name"],
            "region": row["region"],
            "state": state,
            "state_label": {"online": "在线", "offline": "离线", "pending": "等待接入"}[state],
            "hostname": row["hostname"],
            "address": row["address"],
            "agent_version": str((row["agent_version"] if "agent_version" in row.keys() else "") or ""),
            "last_seen": last_seen,
            "info": info,
            "mem_pct": mem_pct,
            "display_ip": str((row["display_ip"] if "display_ip" in row.keys() else "") or row["address"] or ""),
            "multiplier": float(row["multiplier"] or 1) if "multiplier" in row.keys() else 1.0,
            "metrics": (json.loads(row["metrics"] or "{}") if ("metrics" in row.keys() and online) else {}),
            "rate_limit_mbps": int(row["rate_limit_mbps"] or 0) if "rate_limit_mbps" in row.keys() else 0,
            "max_connections": int(row["max_connections"] or 0) if "max_connections" in row.keys() else 0,
            "last_seen_short": last_seen[:16] if last_seen else "",
        }

    def _agent_node() -> sqlite3.Row | None:
        token = (request.headers.get("X-Node-Token") or "").strip()
        if not token or len(token) > 200:
            return None
        digest = hashlib.sha256(token.encode()).hexdigest()
        row = get_db().execute("SELECT * FROM nodes WHERE token_hash = ?", (digest,)).fetchone()
        if row is not None:
            try:
                if row["token_expires_at"]:
                    exp = parse_utc(str(row["token_expires_at"]))
                    if exp is not None and exp <= datetime.now(timezone.utc):
                        return None
            except Exception:
                pass
        return row

    @app.get("/")
    @login_required
    def overview() -> str:
        user = current_user()
        connection = get_db()
        snap = user_overview_snapshot(connection, user)
        packages = snap["packages"]
        other_packages = snap["other_packages"]
        ov = snap
        try:
            status = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"]).status()
        except Exception as exc:
            status = {"nft_available": False, "nft_table_loaded": False, "ip_forward": False, "firewall_available": False, "firewall": f"检测失败：{exc}"}
        past_packages = connection.execute("SELECT * FROM traffic_packages WHERE owner_id = ? AND expires_at <= ? ORDER BY id DESC LIMIT 6", (user["id"], now())).fetchall()
        return render_template("overview.html", **page_context(ov=ov, status=status, packages=packages, other_packages=other_packages, past_packages=past_packages))

    def _rules_return_target() -> str:
        """Safe same-site URL to return to after a rule create/edit/delete/toggle.

        The rule dialogs post the current page as a hidden next field. Only
        local absolute paths for known rule pages are accepted (no scheme/host,
        no protocol-relative //, no backslash or control characters), so the
        value can never turn into an open redirect. Falls back to a same-host
        Referer and finally to /rules.
        """
        candidate = (request.form.get("next") or "").strip()
        if not candidate:
            referrer = request.referrer or ""
            if referrer:
                try:
                    parsed_ref = urlsplit(referrer)
                except Exception:
                    parsed_ref = None
                if parsed_ref is not None and (not parsed_ref.netloc or parsed_ref.netloc == request.host):
                    candidate = parsed_ref.path + (("?" + parsed_ref.query) if parsed_ref.query else "")
        if candidate and not any(ch in candidate for ch in ("\r", "\n", "\\")):
            try:
                parsed = urlsplit(candidate)
            except Exception:
                parsed = None
            if (
                parsed is not None
                and not parsed.scheme
                and not parsed.netloc
                and parsed.path in ("/", "/rules", "/admin/rules")
            ):
                if parsed.path != "/admin/rules" or str(current_user()["role"]) == "admin":
                    return parsed.path + (("?" + parsed.query) if parsed.query else "")
        return url_for("rules_page")

    @app.get("/rules")
    @login_required
    def rules_page() -> str:
        user = current_user()
        connection = get_db()
        rules = connection.execute(
            "SELECT r.*, u.username AS owner_name, u.identity_id AS owner_identity_id FROM forward_rules r JOIN users u ON u.id = r.owner_id WHERE r.owner_id = ? ORDER BY r.listen_port",
            (user["id"],),
        ).fetchall()
        conn_tcp, conn_udp = _conn_summary(connection, int(user["id"]))
        return render_template("rules.html", **page_context(
            rules=rules, owners=[], show_owner_selector=False, rule_totals=_rule_totals_map(connection), nodes_map=_visible_nodes_map(connection, user),
            stats_map=_stats_map(connection), conn_tcp=conn_tcp, conn_udp=conn_udp,
            port_ranges=_port_ranges_for_user(connection, user),
        ))

    @app.get("/admin/overview")
    @admin_required
    def admin_overview() -> str:
        connection = get_db()
        now_dt = datetime.now(timezone.utc)
        day = now_dt.astimezone(PANEL_TIMEZONE).strftime("%Y-%m-%d")
        _today_start, _today_end = local_day_utc_bounds(now_dt)
        _fresh_cut, _online_cut = live_cutoff_strings(now_dt)
        users = connection.execute("SELECT * FROM users ORDER BY id").fetchall()
        nodes = connection.execute("SELECT * FROM nodes ORDER BY sort_order ASC, id ASC").fetchall()
        node_rows = []
        online_nodes = 0
        for n in nodes:
            online = False
            try:
                if n["last_seen"]:
                    online = node_online(n["last_seen"], now_dt)
            except Exception:
                online = False
            if online:
                online_nodes += 1
            rc = connection.execute("SELECT COUNT(*) FROM forward_rules WHERE node_id = ?", (int(n["id"]),)).fetchone()[0]
            node_rows.append({"id": int(n["id"]), "name": n["name"], "online": online, "rules": int(rc), "multiplier": float(n["multiplier"] or 1), "address": n["display_ip"] or n["address"] or ""})
        total_rules = connection.execute("SELECT COUNT(*) FROM forward_rules").fetchone()[0]
        active_rules = connection.execute("SELECT COUNT(*) FROM forward_rules WHERE paused_reason = ''").fetchone()[0]
        total_in, total_out = connection.execute("SELECT COALESCE(SUM(inbound_bytes),0), COALESCE(SUM(outbound_bytes),0) FROM rule_totals").fetchone()
        today_bucket = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes),0) FROM traffic_buckets WHERE bucket_at >= ? AND bucket_at < ?", (_today_start, _today_end)).fetchone()[0]
        user_rows = []
        for u in users:
            uid = int(u["id"])
            rc = connection.execute("SELECT COUNT(*) FROM forward_rules WHERE owner_id = ?", (uid,)).fetchone()[0]
            tot = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes),0) FROM rule_totals WHERE owner_id = ?", (uid,)).fetchone()[0]
            conns = connection.execute("SELECT COALESCE(SUM(s.conn_tcp + s.conn_udp),0) " + NODE_LIVE_JOIN + " AND r.owner_id = ?", (_fresh_cut, _online_cut, uid)).fetchone()[0]
            tday = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes),0) FROM traffic_buckets WHERE owner_id = ? AND bucket_at >= ? AND bucket_at < ?", (uid, _today_start, _today_end)).fetchone()[0]
            usage = monthly_usage(connection, u)
            quota = int(u["monthly_quota_bytes"] or 0)
            user_rows.append({"username": u["username"], "identity_id": u["identity_id"], "role": u["role"], "active": int(u["active"]), "rules": int(rc), "max_rules": int(u["max_rules"] or 0), "total_label": human_bytes(int(tot)), "today_label": human_bytes(int(tday)), "usage_label": human_bytes(int(usage)), "quota_label": human_bytes(quota) if quota else "不限", "conns": int(conns), "expires_at": format_expiry(u["expires_at"]), "id": uid, "total_bytes": int(tot)})
        summary = {"users": len(users), "users_active": sum(1 for u in users if int(u["active"])), "rules": int(total_rules), "rules_active": int(active_rules), "nodes": len(nodes), "nodes_online": online_nodes, "total_label": human_bytes(int(total_in) + int(total_out)), "today_label": human_bytes(int(today_bucket)), "conns": sum(r["conns"] for r in user_rows)}
        trend_rows = connection.execute("SELECT substr(bucket_at,1,13) AS h, SUM(inbound_bytes + outbound_bytes) AS b FROM traffic_buckets WHERE bucket_at >= ? GROUP BY h ORDER BY h", ((now_dt - timedelta(hours=24)).strftime(UTC_TIME_FORMAT),)).fetchall()
        trend = [[str(r["h"])[-2:] + ":00", int(r["b"] or 0)] for r in trend_rows]
        share = [[r["username"], int(r["total_bytes"])] for r in user_rows]
        try:
            _aux = connection.execute("SELECT COALESCE(SUM(s.in_bps),0), COALESCE(SUM(s.out_bps),0) " + NODE_LIVE_JOIN, (_fresh_cut, _online_cut)).fetchone()
            _rx, _tx = float(_aux[0] or 0), float(_aux[1] or 0)
        except Exception:
            _rx = _tx = 0.0
        _wins = window_traffic_totals(connection, now_dt)
        _tc = connection.execute("SELECT COALESCE(SUM(s.conn_tcp),0), COALESCE(SUM(s.conn_udp),0) " + NODE_LIVE_JOIN, (_fresh_cut, _online_cut)).fetchone()
        extra = {"tcp": int(_tc[0] or 0), "udp": int(_tc[1] or 0), "rx": human_bytes(int(_rx)) + "/s", "tx": human_bytes(int(_tx)) + "/s",
                 "win24": human_bytes(_wins["win24"]), "win7d": human_bytes(_wins["win7d"]), "win30d": human_bytes(_wins["win30d"]),
                 "top_conn": [dict(x) for x in connection.execute("SELECT u.username, r.listen_port, r.note, s.conn_tcp, s.conn_udp FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port JOIN users u ON u.id = r.owner_id JOIN nodes nd ON nd.id = s.node_id WHERE r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ? ORDER BY (s.conn_tcp + s.conn_udp) DESC LIMIT 5", (_fresh_cut, _online_cut)).fetchall()]}
        tab = request.args.get("tab", "overview")
        if tab not in {"overview", "bandwidth", "traffic", "connections"}:
            tab = "overview"
        return render_template("admin_overview.html", **page_context(summary=summary, user_rows=user_rows, node_rows=node_rows, trend=trend, share=share, extra=extra, tab=tab))

    @app.get("/api/admin/nodes_live")
    @admin_required
    def admin_nodes_live() -> Any:
        connection = get_db()
        now_dt = datetime.now(timezone.utc)
        _fresh_cut, _online_cut = live_cutoff_strings(now_dt)
        out = {}
        for row in connection.execute("SELECT * FROM nodes ORDER BY sort_order ASC, id ASC").fetchall():
            nid = int(row["id"])
            online = node_online(row["last_seen"], now_dt)
            st = connection.execute(
                "SELECT COALESCE(SUM(s.conn_tcp),0) + COALESCE(SUM(s.conn_udp),0) AS c, COALESCE(SUM(s.out_bps),0) AS up, COALESCE(SUM(s.in_bps),0) AS down "
                "FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port JOIN nodes nd ON nd.id = s.node_id "
                "WHERE s.node_id = ? AND r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ?",
                (nid, _fresh_cut, _online_cut),
            ).fetchone()
            tt = connection.execute("SELECT COALESCE(inbound_bytes,0), COALESCE(outbound_bytes,0) FROM node_traffic_totals WHERE node_id = ?", (nid,)).fetchone()
            down_total = int(tt[0]) if tt else 0; up_total = int(tt[1]) if tt else 0
            metrics = {}
            if online:
                try:
                    metrics = json.loads(row["metrics"] or "{}")
                except Exception:
                    metrics = {}
            try:
                info = json.loads(row["info"] or "{}")
            except Exception:
                info = {}
            out[str(nid)] = {"conn": int(st["c"] or 0), "up": float(st["up"] or 0), "down": float(st["down"] or 0),
                             "total": up_total + down_total, "up_total": up_total, "down_total": down_total,
                             "cpu": metrics.get("cpu_pct"), "mem": metrics.get("mem_pct"), "disk": metrics.get("disk_pct"),
                             "uptime": metrics.get("uptime"), "net_rx_bps": metrics.get("net_rx_bps"), "net_tx_bps": metrics.get("net_tx_bps"),
                             "tcp_conns": metrics.get("tcp_conns"), "udp_conns": metrics.get("udp_conns"), "load": metrics.get("load"),
                             "agent_version": str(row["agent_version"] or ""), "hostname": str(row["hostname"] or ""),
                             "address": str(row["address"] or ""), "kernel": str(info.get("kernel", "") or ""),
                             "last_seen_short": str(row["last_seen"] or "")[:16], "online": online}
        return jsonify({"nodes": out, "ts": now()})

    @app.get("/api/admin/overview_live")
    @admin_required
    def admin_overview_live() -> Any:
        connection = get_db()
        now_dt = datetime.now(timezone.utc)
        _today_start, _today_end = local_day_utc_bounds(now_dt)
        _fresh_cut, _online_cut = live_cutoff_strings(now_dt)
        users = connection.execute("SELECT * FROM users ORDER BY id").fetchall()
        totals_by_owner = {
            int(r["owner_id"]): int(r["b"] or 0)
            for r in connection.execute(
                "SELECT owner_id, COALESCE(SUM(inbound_bytes + outbound_bytes), 0) AS b FROM rule_totals GROUP BY owner_id"
            ).fetchall()
        }
        out = {}
        share = []
        conns_total = 0
        for u in users:
            uid = int(u["id"])
            conns = connection.execute("SELECT COALESCE(SUM(s.conn_tcp + s.conn_udp),0) " + NODE_LIVE_JOIN + " AND r.owner_id = ?", (_fresh_cut, _online_cut, uid)).fetchone()[0]
            tday = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes),0) FROM traffic_buckets WHERE owner_id = ? AND bucket_at >= ? AND bucket_at < ?", (uid, _today_start, _today_end)).fetchone()[0]
            usage = monthly_usage(connection, u)
            _rc = connection.execute("SELECT COUNT(*) FROM forward_rules WHERE owner_id = ?", (uid,)).fetchone()[0]
            _tot = int(totals_by_owner.get(uid, 0))
            out[str(uid)] = {"conns": int(conns), "today": human_bytes(int(tday)), "usage": human_bytes(int(usage)), "rules": int(_rc), "max_rules": int(u["max_rules"] or 0), "total": human_bytes(_tot)}
            share.append([str(u["username"]), _tot])
            conns_total += int(conns)
        today_bucket = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes),0) FROM traffic_buckets WHERE bucket_at >= ? AND bucket_at < ?", (_today_start, _today_end)).fetchone()[0]
        total = connection.execute("SELECT COALESCE(SUM(inbound_bytes + outbound_bytes),0) FROM rule_totals").fetchone()[0]
        try:
            _aux = connection.execute("SELECT COALESCE(SUM(s.in_bps),0), COALESCE(SUM(s.out_bps),0) " + NODE_LIVE_JOIN, (_fresh_cut, _online_cut)).fetchone()
            _rx, _tx = float(_aux[0] or 0), float(_aux[1] or 0)
        except Exception:
            _rx = _tx = 0.0
        nodes_out = {}
        for _n in connection.execute("SELECT id, last_seen FROM nodes ORDER BY sort_order ASC, id ASC").fetchall():
            _nid = int(_n["id"])
            _online = False
            try:
                if _n["last_seen"]:
                    _online = node_online(_n["last_seen"], now_dt)
            except Exception:
                pass
            _nrc = connection.execute("SELECT COUNT(*) FROM forward_rules WHERE node_id = ?", (_nid,)).fetchone()[0]
            nodes_out[str(_nid)] = {"online": _online, "rules": int(_nrc)}
        _su = connection.execute("SELECT COUNT(*) AS n, COALESCE(SUM(active),0) AS a FROM users").fetchone()
        _sr = connection.execute("SELECT COUNT(*) AS n, COALESCE(SUM(CASE WHEN paused_reason = '' THEN 1 ELSE 0 END),0) AS a FROM forward_rules").fetchone()
        _sn = int(connection.execute("SELECT COUNT(*) FROM nodes").fetchone()[0] or 0)
        _sn_on = sum(1 for _v in nodes_out.values() if _v.get("online"))
        _sum_tc = connection.execute("SELECT COALESCE(SUM(s.conn_tcp),0), COALESCE(SUM(s.conn_udp),0) " + NODE_LIVE_JOIN, (_fresh_cut, _online_cut)).fetchone()
        _sum_tcp = int(_sum_tc[0] or 0); _sum_udp = int(_sum_tc[1] or 0)
        _wins = window_traffic_totals(connection, now_dt)
        top_conn = [dict(x) for x in connection.execute(
            "SELECT u.username, r.listen_port, r.note, s.conn_tcp, s.conn_udp FROM node_rule_stats s "
            "JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port "
            "JOIN users u ON u.id = r.owner_id JOIN nodes nd ON nd.id = s.node_id "
            "WHERE r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ? "
            "ORDER BY (s.conn_tcp + s.conn_udp) DESC, r.listen_port ASC LIMIT 5",
            (_fresh_cut, _online_cut),
        ).fetchall()]
        return jsonify({
            "users": out, "nodes": nodes_out, "share": share, "top_conn": top_conn,
            "summary": {
                "users": int(_su["n"] or 0), "users_active": int(_su["a"] or 0),
                "rules": int(_sr["n"] or 0), "rules_active": int(_sr["a"] or 0),
                "nodes": _sn, "nodes_online": _sn_on, "conns": conns_total,
                "today": human_bytes(int(today_bucket)), "total": human_bytes(int(total)),
                "rx": human_bytes(int(_rx)) + "/s", "tx": human_bytes(int(_tx)) + "/s",
                "tcp": _sum_tcp, "udp": _sum_udp,
                "win24": human_bytes(_wins["win24"]), "win7d": human_bytes(_wins["win7d"]), "win30d": human_bytes(_wins["win30d"]),
            }, "ts": now(),
        })

    @app.get("/admin/rules")
    @admin_required
    def admin_rules() -> str:
        connection = get_db()
        rules = connection.execute(
            "SELECT r.*, u.username AS owner_name, u.identity_id AS owner_identity_id FROM forward_rules r JOIN users u ON u.id = r.owner_id ORDER BY r.listen_port"
        ).fetchall()
        owners = connection.execute("SELECT id, identity_id, username FROM users WHERE active = 1 ORDER BY username").fetchall()
        conn_tcp, conn_udp = _conn_summary(connection, None)
        return render_template("admin_rules.html", **page_context(
            rules=rules, owners=owners, show_owner_selector=True, rule_totals=_rule_totals_map(connection), nodes_map=_nodes_map(connection), admin_view=True,
            stats_map=_stats_map(connection), conn_tcp=conn_tcp, conn_udp=conn_udp,
        ))

    @app.get("/nodes")
    @login_required
    def nodes_page() -> str:
        connection = get_db()
        nodes = [_node_view(row) for row in connection.execute("SELECT * FROM nodes ORDER BY sort_order ASC, id ASC").fetchall()]
        _fresh_cut, _online_cut = live_cutoff_strings()
        for _n in nodes:
            try:
                _nid = int(_n["id"])
                _st = connection.execute(
                    "SELECT COALESCE(SUM(s.conn_tcp),0) AS t, COALESCE(SUM(s.conn_udp),0) AS u "
                    "FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port JOIN nodes nd ON nd.id = s.node_id "
                    "WHERE s.node_id = ? AND r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ?",
                    (_nid, _fresh_cut, _online_cut),
                ).fetchone()
                _n["conn_tcp"], _n["conn_udp"] = int(_st["t"]), int(_st["u"])
                _tt = connection.execute("SELECT COALESCE(SUM(inbound_bytes),0) AS i, COALESCE(SUM(outbound_bytes),0) AS o FROM node_traffic_totals WHERE node_id = ?", (_nid,)).fetchone()
                _n["down_total"], _n["up_total"] = int(_tt["i"]), int(_tt["o"])
                _n["total_bytes"] = _n["down_total"] + _n["up_total"]
                _rt = connection.execute(
                    "SELECT COALESCE(SUM(s.out_bps),0) AS up, COALESCE(SUM(s.in_bps),0) AS down, MIN(s.latency_ms) AS lat "
                    "FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port JOIN nodes nd ON nd.id = s.node_id "
                    "WHERE s.node_id = ? AND r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ?",
                    (_nid, _fresh_cut, _online_cut),
                ).fetchone()
                _n["rate_up"], _n["rate_down"], _n["min_latency"] = float(_rt["up"] or 0), float(_rt["down"] or 0), _rt["lat"]
                _mm = _n.get("metrics") or {}
                _n["throughput"] = float(_mm.get("net_tx_bps") or 0) + float(_mm.get("net_rx_bps") or 0)
            except Exception:
                _n["conn_tcp"] = _n["conn_udp"] = _n["total_bytes"] = _n["down_total"] = _n["up_total"] = 0
                _n["rate_up"] = _n["rate_down"] = _n["throughput"] = 0.0
                _n["min_latency"] = None
        manager = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
        try:
            nft_loaded = bool(manager.status().get("nft_table_loaded"))
        except NftOperationError:
            nft_loaded = False
        try:
            local_ip = manager.local_ipv4()
        except Exception:
            local_ip = "127.0.0.1"
        local_kernel = ""
        local_mem_pct = None
        try:
            import platform as _platform
            local_kernel = _platform.release()
        except Exception:
            local_kernel = ""
        try:
            with open("/proc/meminfo") as fh:
                meminfo = {}
                for line in fh:
                    key, _, rest = line.partition(":")
                    meminfo[key] = rest.strip()
            total_kb = int(meminfo.get("MemTotal", "0 kB").split()[0])
            avail_kb = int(meminfo.get("MemAvailable", meminfo.get("MemFree", "0 kB")).split()[0])
            if total_kb:
                local_mem_pct = int(round((total_kb - avail_kb) * 100.0 / total_kb))
        except Exception:
            local_mem_pct = None
        local_node = {
            "name": "本机节点", "hostname": socket.gethostname(), "address": local_ip,
            "nft_loaded": nft_loaded, "kernel": local_kernel, "mem_pct": local_mem_pct,
        }
        port_ranges = {}
        for _prow in connection.execute("SELECT id, port_min, port_max FROM nodes ORDER BY sort_order ASC, id ASC").fetchall():
            _pmn, _pmx = int(_prow["port_min"] or 0), int(_prow["port_max"] or 0)
            port_ranges[int(_prow["id"])] = ("%d–%d" % (_pmn, _pmx)) if (_pmn and _pmx) else "不限"
        _cu = current_user()
        rule_limit = int(_cu["max_rules"] or 0) if _cu is not None else 0
        return render_template("nodes.html", **page_context(nodes=nodes, local_node=local_node, port_ranges=port_ranges, rule_limit=rule_limit))

    @app.get("/packages")
    @login_required
    def packages_page() -> str:
        user = current_user()
        connection = get_db()
        usage = monthly_usage(connection, user)
        _bonus, items = package_breakdown(connection, user, usage)
        cards = []
        for item in items:
            size = max(1, int(item["bytes"]))
            card = dict(item)
            card["percent"] = round(min(100.0, int(item["used"]) * 100.0 / size), 1)
            card["remaining_label"] = human_bytes(max(0, int(item["bytes"]) - int(item["used"])))
            cards.append(card)
        history = connection.execute("SELECT * FROM traffic_packages WHERE owner_id = ? ORDER BY id DESC", (user["id"],)).fetchall()
        return render_template("packages.html", **page_context(items=cards, history=history))

    @app.get("/audit")
    @login_required
    def audit() -> str:
        user = current_user()
        events = get_db().execute(
            "SELECT a.*, COALESCE(u.username, '系统/已删除用户') AS actor_name FROM audit_events a LEFT JOIN users u ON u.id = a.actor_id WHERE a.actor_id = ? ORDER BY a.id DESC LIMIT 300",
            (user["id"],),
        ).fetchall()
        return render_template("audit.html", **page_context(
            events=events, scope_title="操作审计", scope_eyebrow="ACCOUNT · AUDIT", scope_desc="只显示你自己的操作记录",
        ))

    @app.get("/admin/audit")
    @admin_required
    def admin_audit() -> str:
        events = get_db().execute(
            "SELECT a.*, COALESCE(u.username, '系统/已删除用户') AS actor_name FROM audit_events a LEFT JOIN users u ON u.id = a.actor_id ORDER BY a.id DESC LIMIT 300"
        ).fetchall()
        return render_template("audit.html", **page_context(
            events=events, scope_title="全站审计", scope_eyebrow="ADMIN · AUDIT", scope_desc="全站所有用户的操作记录",
        ))

    @app.get("/admin/nodes")
    @admin_required
    def admin_nodes() -> str:
        connection = get_db()
        _fresh_cut, _online_cut = live_cutoff_strings()
        nodes = []
        for row in connection.execute("SELECT * FROM nodes ORDER BY sort_order ASC, id ASC").fetchall():
            view = _node_view(row)
            try:
                view["display_ip"] = row["display_ip"]
                view["port_min"] = int(row["port_min"] or 0)
                view["port_max"] = int(row["port_max"] or 0)
                view["multiplier"] = float(row["multiplier"] or 1)
                view["rate_limit_mbps"] = int(row["rate_limit_mbps"] or 0)
                view["max_connections"] = int(row["max_connections"] or 0)
                view["metrics"] = json.loads(row["metrics"] or "{}") if view.get("state") == "online" else {}
            except Exception:
                view["metrics"] = {}
            try:
                _st = connection.execute(
                    "SELECT COALESCE(SUM(s.conn_tcp),0) AS t, COALESCE(SUM(s.conn_udp),0) AS u, COALESCE(SUM(s.out_bps),0) AS up, COALESCE(SUM(s.in_bps),0) AS down "
                    "FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port JOIN nodes nd ON nd.id = s.node_id "
                    "WHERE s.node_id = ? AND r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ?",
                    (int(row["id"]), _fresh_cut, _online_cut),
                ).fetchone()
                view["conn"] = int(_st["t"] or 0) + int(_st["u"] or 0)
                view["rate_up"] = float(_st["up"] or 0)
                view["rate_down"] = float(_st["down"] or 0)
                _tt = connection.execute("SELECT COALESCE(SUM(inbound_bytes),0) AS i, COALESCE(SUM(outbound_bytes),0) AS o FROM node_traffic_totals WHERE node_id = ?", (int(row["id"]),)).fetchone()
                view["down_total"], view["up_total"] = int(_tt["i"]), int(_tt["o"])
                view["total_bytes"] = view["down_total"] + view["up_total"]
                _ac = connection.execute("SELECT COUNT(*) FROM node_assignments WHERE node_id = ?", (int(row["id"]),)).fetchone()[0]
                _pmn = int(row["port_min"] or 0)
                _pmx = int(row["port_max"] or 0)
                view["port_summary"] = (("%d–%d" % (_pmn, _pmx)) if (_pmn and _pmx) else "不限")
            except Exception:
                view["conn"] = 0; view["rate_up"] = view["rate_down"] = 0.0; view["total_bytes"] = 0; view["down_total"] = view["up_total"] = 0; view["port_summary"] = "未分配"
            nodes.append(view)
        assignments = connection.execute("SELECT a.*, u.username FROM node_assignments a JOIN users u ON u.id = a.user_id ORDER BY a.node_id, u.username").fetchall()
        users = connection.execute("SELECT id, username FROM users ORDER BY username").fetchall()
        new_command = session.get("new_node_command")
        new_node_name = session.get("new_node_name")
        new_node_id = session.get("new_node_id")
        new_command_expires_at = None
        if new_command:
            exp_dt = parse_utc(str(session.get("new_node_expires_at") or ""))
            if exp_dt is not None and exp_dt > datetime.now(timezone.utc):
                new_command_expires_at = int(exp_dt.timestamp())
            else:
                new_command = new_node_name = new_node_id = None
                session.pop("new_node_command", None)
                session.pop("new_node_name", None)
                session.pop("new_node_id", None)
                session.pop("new_node_expires_at", None)
                flash("安装授权已过期（10 分钟有效），请点击「接入设置」重新生成。", "error")
        access_connected_name = None
        if new_node_id:
            try:
                _nrow = connection.execute("SELECT last_seen FROM nodes WHERE id = ?", (int(new_node_id),)).fetchone()
                _ts = parse_utc(str(_nrow["last_seen"] or "")) if _nrow and _nrow["last_seen"] else None
                if node_online(_nrow["last_seen"] if _nrow else ""):
                    access_connected_name = new_node_name
                    new_command = new_node_name = new_node_id = None
                    new_command_expires_at = None
                    for _k in ("new_node_command", "new_node_name", "new_node_id", "new_node_expires_at"):
                        session.pop(_k, None)
            except Exception:
                pass
        return render_template("admin_nodes.html", **page_context(nodes=nodes, assignments=assignments, users=users, new_command=new_command, new_node_name=new_node_name, new_node_id=new_node_id, new_command_expires_at=new_command_expires_at, access_connected_name=access_connected_name, agent_version=AGENT_VERSION, panel_uninstall_command=PANEL_UNINSTALL_COMMAND, agent_uninstall_command=AGENT_UNINSTALL_COMMAND))

    @app.post("/admin/nodes/<int:node_id>/edit")
    @admin_required
    def admin_node_edit(node_id: int) -> Any:
        require_csrf()
        connection = get_db()
        if connection.execute("SELECT 1 FROM nodes WHERE id = ?", (node_id,)).fetchone() is None:
            abort(404)
        name = str(request.form.get("name", "")).strip()[:60] or f"node-{node_id}"
        region = str(request.form.get("region", "")).strip()[:60]
        display_ip = str(request.form.get("display_ip", "")).strip()[:64]
        try:
            multiplier = max(0.01, min(100.0, float(request.form.get("multiplier", "1") or "1")))
        except ValueError:
            multiplier = 1.0
        try:
            rate = parse_bounded_int(request.form.get("rate_limit_mbps", "0") or "0", "限速", 0, 100000)
            maxconn = parse_bounded_int(request.form.get("max_connections", "0") or "0", "最大连接数", 0, 10000000)
        except Exception as exc:
            flash(str(exc), "error")
            return redirect(url_for("admin_nodes"))
        try:
            port_min = parse_bounded_int((request.form.get("port_min") or "0").strip() or "0", "可用端口起始", 0, 65535)
            port_max = parse_bounded_int((request.form.get("port_max") or "0").strip() or "0", "可用端口结束", 0, 65535)
        except Exception as exc:
            flash(str(exc), "error")
            return redirect(url_for("admin_nodes"))
        if (port_min == 0) != (port_max == 0):
            flash("可用端口范围需同时填写起始与结束，或都留空表示不限。", "error")
            return redirect(url_for("admin_nodes"))
        if port_min and port_max:
            if port_min > port_max:
                flash("可用端口起始不能大于结束。", "error")
                return redirect(url_for("admin_nodes"))
            bad = connection.execute("SELECT a.port_start, a.port_end, u.username FROM node_assignments a JOIN users u ON u.id=a.user_id WHERE a.node_id=? AND (a.port_start < ? OR a.port_end > ?)", (node_id, port_min, port_max)).fetchall()
            if bad:
                names = "、".join("%s（%s–%s）" % (b["username"], b["port_start"], b["port_end"]) for b in bad)
                flash("以下已分配用户的端口超出新的可用端口范围 %s–%s，请先调整或取消分配：%s" % (port_min, port_max, names), "error")
                return redirect(url_for("admin_nodes"))
        connection.execute("UPDATE nodes SET name=?, region=?, display_ip=?, multiplier=?, rate_limit_mbps=?, max_connections=?, port_min=?, port_max=? WHERE id=?", (name, region, display_ip, multiplier, rate, maxconn, port_min, port_max, node_id))
        add_audit("node_edit", name, f"id={node_id}; display_ip={display_ip}; multiplier={multiplier}; rate={rate}; maxconn={maxconn}; ports={port_min or 0}-{port_max or 0}")
        connection.commit()
        flash("节点信息已更新。", "success")
        return redirect(url_for("admin_nodes"))

    @app.post("/admin/nodes/<int:node_id>/assign")
    @admin_required
    def admin_node_assign(node_id: int) -> Any:
        require_csrf()
        connection = get_db()
        node_row = connection.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if node_row is None:
            abort(404)
        try:
            user_id = parse_bounded_int(request.form.get("user_id"), "用户", 1, 2 ** 63 - 1)
            if connection.execute("SELECT 1 FROM users WHERE id = ?", (user_id,)).fetchone() is None:
                raise NftOperationError("用户不存在。")
            port_start = NftManager.validate_port(request.form.get("port_start", ""))
            port_end = NftManager.validate_port(request.form.get("port_end", ""))
            if port_start > port_end:
                raise NftOperationError("端口段起始不能大于结束。")
            _pmin = int(node_row["port_min"] or 0)
            _pmax = int(node_row["port_max"] or 0)
            if _pmin and _pmax and (port_start < _pmin or port_end > _pmax):
                raise NftOperationError(f"端口范围必须在节点可用端口 {_pmin}–{_pmax} 内。")
        except Exception as exc:
            flash(str(exc), "error")
            return redirect(url_for("admin_nodes"))
        connection.execute("INSERT INTO node_assignments(node_id, user_id, port_start, port_end, created_at) VALUES (?,?,?,?,?) ON CONFLICT(node_id, user_id) DO UPDATE SET port_start=excluded.port_start, port_end=excluded.port_end", (node_id, user_id, port_start, port_end, now()))
        add_audit("node_assign", str(node_id), f"user_id={user_id}; ports={port_start}-{port_end}")
        connection.commit()
        flash("节点分配已保存。", "success")
        return redirect(url_for("admin_nodes"))

    @app.post("/admin/nodes/<int:node_id>/assign/<int:assignment_id>/delete")
    @admin_required
    def admin_node_unassign(node_id: int, assignment_id: int) -> Any:
        require_csrf()
        connection = get_db()
        connection.execute("DELETE FROM node_assignments WHERE id = ? AND node_id = ?", (assignment_id, node_id))
        add_audit("node_unassign", str(node_id), f"assignment_id={assignment_id}")
        connection.commit()
        flash("已取消该用户的节点分配。", "success")
        return redirect(url_for("admin_nodes"))

    @app.post("/admin/nodes/<int:node_id>/test")
    @admin_required
    def admin_node_test(node_id: int) -> Any:
        require_csrf()
        connection = get_db()
        row = connection.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if row is None:
            abort(404)
        ok = False
        age = None
        try:
            last = str(row["last_seen"] or "")
            ts = parse_utc(last) if last else None
            if ts is not None:
                age = int((datetime.now(timezone.utc) - ts).total_seconds())
                ok = age is not None and age < NODE_ONLINE_SECONDS
        except Exception:
            ok = False
        add_audit("node_test", row["name"], f"id={node_id}; ok={ok}; age={age}")
        connection.commit()
        if ok:
            flash(f"连通性正常：{row['name']} 最近心跳 {age} 秒前，Agent 在线。", "success")
        else:
            flash(f"连通性失败：{row['name']} 最近心跳 {'未知' if age is None else str(age) + ' 秒前'}，Agent 不在线。", "error")
        return redirect(url_for("admin_nodes"))

    @app.get("/agent/uninstall.sh")
    def agent_uninstall_script() -> Any:
        script = (
            "#!/usr/bin/env bash\n"
            "set -e\n"
            "systemctl disable --now mochi-agent 2>/dev/null || true\n"
            "command -v rc-service >/dev/null 2>&1 && rc-service mochi-agent stop 2>/dev/null || true\n"
            "rm -f /etc/systemd/system/mochi-agent.service /etc/init.d/mochi-agent /usr/local/sbin/mochi-agent.py\n"
            "rm -rf /etc/mochi-agent\n"
            "rm -f /etc/nftables.d/port-forward.conf\n"
            "rmdir /etc/nftables.d 2>/dev/null || true\n"
            "rm -f /etc/sysctl.d/99-mochi-agent-forward.conf\n"
            "if [ -f /run/mochi-agent.pid ]; then kill \"$(cat /run/mochi-agent.pid)\" 2>/dev/null || true; rm -f /run/mochi-agent.pid; fi\n"
            "for _p in $(pgrep -f '^([^ ]*/)?python3 /usr/local/sbin/mochi-agent.py$' 2>/dev/null || true); do kill \"$_p\" 2>/dev/null || true; done\n"
            "pkill -x mochi-agent 2>/dev/null || true\n"
            "command -v rc-update >/dev/null 2>&1 && rc-update del mochi-agent >/dev/null 2>&1 || true\n"
            "command -v update-rc.d >/dev/null 2>&1 && update-rc.d -f mochi-agent remove >/dev/null 2>&1 || true\n"
            "rm -f /var/log/mochi-agent.log /tmp/mochi-agent.sh /tmp/mochi-agent-update.sh /tmp/mochi-agent-install.log\n"
            "systemctl daemon-reload 2>/dev/null || true\n"
            "systemctl reset-failed mochi-agent 2>/dev/null || true\n"
            "nft delete table ip port_forward 2>/dev/null || true\n"
            "echo 'mochi-agent removed: service, process, script, config, forwarding rules and nft table cleaned; python3/nftables dependencies retained'\n"
        )
        response = app.response_class(script, mimetype="text/x-shellscript")
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.post("/admin/nodes/reorder")
    @admin_required
    def admin_nodes_reorder() -> Any:
        require_csrf()
        payload = request.get_json(silent=True) or {}
        raw_order = payload.get("order")
        if not isinstance(raw_order, list):
            return jsonify({"ok": False, "error": "排序列表格式无效。"}), 400
        order: list[int] = []
        for item in raw_order:
            if isinstance(item, bool):
                return jsonify({"ok": False, "error": "排序列表包含无效节点 ID。"}), 400
            try:
                nid = int(item)
            except (TypeError, ValueError):
                return jsonify({"ok": False, "error": "排序列表包含无效节点 ID。"}), 400
            if nid in order:
                return jsonify({"ok": False, "error": "排序列表包含重复节点。"}), 400
            order.append(nid)
        connection = get_db()
        existing = [int(r["id"]) for r in connection.execute("SELECT id FROM nodes ORDER BY sort_order ASC, id ASC").fetchall()]
        if set(order) != set(existing):
            return jsonify({"ok": False, "error": "排序列表必须包含全部现有节点，且不能包含未知节点。"}), 400
        for idx, nid in enumerate(order, start=1):
            connection.execute("UPDATE nodes SET sort_order = ? WHERE id = ?", (idx, nid))
        add_audit("node_reorder", "nodes", "order=" + ",".join(str(x) for x in order))
        connection.commit()
        return jsonify({"ok": True, "order": order})

    @app.post("/admin/nodes")
    @admin_required
    def admin_nodes_create() -> Any:
        require_csrf()
        name = (request.form.get("name") or "").strip()[:40]
        region = (request.form.get("region") or "").strip()[:60]
        if not name:
            flash("请填写节点名称。", "error")
            return redirect(url_for("admin_nodes"))
        token = secrets.token_urlsafe(32)
        connection = get_db()
        expires_at = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime(UTC_TIME_FORMAT)
        next_sort = int(connection.execute("SELECT COALESCE(MAX(sort_order), 0) + 1 FROM nodes").fetchone()[0])
        connection.execute(
            "INSERT INTO nodes (name, region, token_hash, status, created_at, token_expires_at, sort_order) VALUES (?, ?, ?, 'pending', ?, ?, ?)",
            (name, region, hashlib.sha256(token.encode()).hexdigest(), now(), expires_at, next_sort),
        )
        add_audit("node_create", name, f"region={region}")
        connection.commit()
        base_url = request.host_url.rstrip("/")
        command = (
            f"(command -v curl >/dev/null 2>&1 && curl -fsSL {base_url}/agent/install.sh -o /tmp/mochi-agent.sh || "
            f"wget -qO /tmp/mochi-agent.sh {base_url}/agent/install.sh) && "
            f"(command -v sudo >/dev/null 2>&1 && sudo bash /tmp/mochi-agent.sh --panel {base_url} --token {token} || "
            f"bash /tmp/mochi-agent.sh --panel {base_url} --token {token})"
        )
        new_id = int(connection.execute("SELECT id FROM nodes WHERE token_hash = ?", (hashlib.sha256(token.encode()).hexdigest(),)).fetchone()[0])
        session["new_node_command"] = command
        session["new_node_name"] = name
        session["new_node_id"] = new_id
        session["new_node_expires_at"] = expires_at
        flash(f"节点「{name}」已创建，安装命令已生成（仅显示这一次，请立即复制）。", "success")
        return redirect(url_for("admin_nodes"))

    @app.post("/admin/nodes/<int:node_id>/delete")
    @admin_required
    def admin_node_delete(node_id: int) -> Any:
        require_csrf()
        connection = get_db()
        row = connection.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if row is not None:
            if str(request.form.get("confirm_delete") or "") != "1":
                flash("删除节点需要先勾选确认项。", "error")
                return redirect(url_for("admin_nodes"))
            if (request.form.get("confirm_name") or "").strip() != str(row["name"]).strip():
                flash("确认失败：请输入节点的完整名称后再删除。", "error")
                return redirect(url_for("admin_nodes"))
            try:
                _ts = parse_utc(str(row["last_seen"] or "")) if row["last_seen"] else None
                if node_online(row["last_seen"]):
                    flash("该节点 Agent 仍在线：请先在目标机器执行卸载命令，并用「测试连通性」确认失败后再删除。", "error")
                    return redirect(url_for("admin_nodes"))
            except Exception:
                pass
            ports = [int(x["listen_port"]) for x in connection.execute("SELECT listen_port FROM forward_rules WHERE node_id = ?", (node_id,)).fetchall()]
            for port in ports:
                connection.execute("DELETE FROM rule_totals WHERE listen_port = ?", (port,))
            connection.execute("DELETE FROM node_rule_stats WHERE node_id = ?", (node_id,))
            connection.execute("DELETE FROM node_rule_daily WHERE node_id = ?", (node_id,))
            connection.execute("DELETE FROM node_traffic_totals WHERE node_id = ?", (node_id,))
            connection.execute("DELETE FROM node_assignments WHERE node_id = ?", (node_id,))
            connection.execute("DELETE FROM forward_rules WHERE node_id = ?", (node_id,))
            connection.execute("DELETE FROM node_agent_updates WHERE node_id = ?", (node_id,))
            connection.execute("DELETE FROM nodes WHERE id = ?", (node_id,))
            add_audit("node_delete", row["name"], f"id={node_id}; removed_rules={len(ports)}")
            connection.commit()
            if session.get("new_node_id") == node_id:
                for _k in ("new_node_command", "new_node_name", "new_node_id", "new_node_expires_at"):
                    session.pop(_k, None)
            flash(f"节点已删除，其下 {len(ports)} 条转发规则已一并清除。", "success")
        return redirect(url_for("admin_nodes"))

    @app.get("/admin/nodes/<int:node_id>/agent-check")
    @admin_required
    def admin_node_agent_check(node_id: int) -> Any:
        connection = get_db()
        row = connection.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if row is None:
            abort(404)
        now_dt = datetime.now(timezone.utc)
        current = str(row["agent_version"] or "")
        online = False
        try:
            if row["last_seen"]:
                online = node_online(row["last_seen"], now_dt)
        except Exception:
            online = False
        update_needed = agent_version_tuple(current) < agent_version_tuple(AGENT_VERSION)
        if not update_needed and current:
            connection.execute(
                "UPDATE node_agent_updates SET status='completed', completed_at=? WHERE node_id=? AND status IN ('pending','sent')",
                (now(), node_id),
            )
            connection.commit()
        req = connection.execute("SELECT * FROM node_agent_updates WHERE node_id = ?", (node_id,)).fetchone()
        status = str(req["status"]) if req is not None else ("completed" if current and not update_needed else "idle")
        remote_supported = bool(current and agent_version_tuple(current) >= AGENT_REMOTE_UPDATE_MIN)
        updating = bool(update_needed and req is not None and status in ("pending", "sent"))
        elapsed = 0
        if req is not None and req["requested_at"]:
            try:
                elapsed = max(0, int((now_dt - parse_utc(str(req["requested_at"]))).total_seconds()))
            except Exception:
                elapsed = 0
        return jsonify({
            "node_id": node_id,
            "current": current or "未知",
            "latest": AGENT_VERSION,
            "update_available": bool(update_needed),
            "remote_supported": remote_supported,
            "online": online,
            "updating": updating,
            "status": status,
            "elapsed": elapsed,
            "requested_at": str(req["requested_at"]) if req is not None else "",
        })

    @app.post("/admin/nodes/<int:node_id>/agent-update")
    @admin_required
    def admin_node_agent_update(node_id: int) -> Any:
        require_csrf()
        connection = get_db()
        row = connection.execute("SELECT * FROM nodes WHERE id = ?", (node_id,)).fetchone()
        if row is None:
            abort(404)
        now_dt = datetime.now(timezone.utc)
        online = False
        try:
            if row["last_seen"]:
                online = node_online(row["last_seen"], now_dt)
        except Exception:
            online = False
        if not online:
            return jsonify({"ok": False, "error": "节点当前离线，无法下发 Agent 更新。请先让节点上线，或在节点上重新执行一键安装命令。"}), 409
        current = str(row["agent_version"] or "")
        if agent_version_tuple(current) >= agent_version_tuple(AGENT_VERSION):
            return jsonify({"ok": True, "message": "Agent 已是最新版本，无需更新。", "status": "completed", "current": current or "未知", "latest": AGENT_VERSION})
        if agent_version_tuple(current) < AGENT_REMOTE_UPDATE_MIN:
            return jsonify({
                "ok": False,
                "error": "该节点 Agent 版本过旧（" + (current or "未知") + "），不支持远程自动更新。请在节点上重新执行一键安装命令升级到 " + AGENT_VERSION + "，之后即可使用面板一键更新。",
                "status": "unsupported",
                "current": current or "未知",
                "latest": AGENT_VERSION,
            }), 409
        connection.execute(
            "INSERT INTO node_agent_updates(node_id, target_version, status, requested_at, requested_by) VALUES (?, ?, 'pending', ?, ?) "
            "ON CONFLICT(node_id) DO UPDATE SET target_version=excluded.target_version, status='pending', requested_at=excluded.requested_at, requested_by=excluded.requested_by, sent_at='', completed_at=''",
            (node_id, AGENT_VERSION, now(), int(current_user()["id"])),
        )
        add_audit("node_agent_update", row["name"], f"id={node_id}; target={AGENT_VERSION}; current={current}")
        connection.commit()
        return jsonify({"ok": True, "message": "已下发 Agent 更新指令，节点将自动下载安装包并更新到最新版本。", "status": "pending", "current": current or "未知", "latest": AGENT_VERSION})

    @app.get("/agent/install.sh")
    def agent_install_script() -> Any:
        response = app.response_class(AGENT_INSTALL_SCRIPT, mimetype="text/x-shellscript")
        response.headers["Cache-Control"] = "no-store"
        return response

    def _require_internal_agent_request() -> None:
        # Node-facing endpoints are reachable only from loopback (ws_agent
        # HTTP bridge) or from the private Unix domain socket (no IP address,
        # filesystem permissions 0700). Requests that carry proxy forwarding
        # headers came through Caddy from the public Internet and are refused.
        if (
            request.headers.get("X-Forwarded-For")
            or request.headers.get("Forwarded")
            or request.headers.get("X-Real-IP")
            or request.remote_addr not in (None, "", "127.0.0.1", "::1")
        ):
            abort(404)

    @app.post("/api/agent/heartbeat")
    def agent_heartbeat() -> Any:
        _require_internal_agent_request()
        node = _agent_node()
        if node is None:
            abort(401)
        payload = request.get_json(silent=True) or {}
        info = payload.get("info") if isinstance(payload.get("info"), dict) else {}
        clean_info = {
            "cpus": info.get("cpus") if isinstance(info.get("cpus"), int) else None,
            "load": str(info.get("load", ""))[:16],
            "mem": str(info.get("mem", ""))[:16],
            "kernel": str(info.get("kernel", ""))[:60],
        }
        connection = get_db()
        reported_version = str(payload.get("agent_version", ""))[:40]
        connection.execute(
            "UPDATE nodes SET status='online', hostname=?, address=?, agent_version=?, info=?, last_seen=?, token_expires_at=NULL WHERE id=?",
            (
                str(payload.get("hostname", ""))[:120],
                str(payload.get("address", ""))[:120],
                reported_version,
                json.dumps(clean_info),
                now(),
                int(node["id"]),
            ),
        )
        for _upd in connection.execute(
            "SELECT target_version FROM node_agent_updates WHERE node_id = ? AND status IN ('pending','sent')",
            (int(node["id"]),),
        ).fetchall():
            if agent_version_tuple(reported_version) >= agent_version_tuple(_upd["target_version"]):
                connection.execute(
                    "UPDATE node_agent_updates SET status='completed', completed_at=? WHERE node_id=? AND status IN ('pending','sent')",
                    (now(), int(node["id"])),
                )
                break
        connection.commit()
        return jsonify({"ok": True, "node": int(node["id"]), "ts": now()})

    @app.get("/api/agent/rules")
    def agent_rules() -> Any:
        _require_internal_agent_request()
        node = _agent_node()
        if node is None:
            abort(401)
        rows = get_db().execute(
            "SELECT listen_port, destination_ip, destination_port, protocol, inbound_limit_mbps, outbound_limit_mbps, owner_id "
            "FROM forward_rules WHERE node_id = ? AND paused_reason = '' ORDER BY listen_port",
            (int(node["id"]),),
        ).fetchall()
        nft_script = ""
        nft_error = ""
        try:
            import ipaddress
            address = str(node["address"] or "").strip()
            ipaddress.IPv4Address(address)
            renderer = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
            renderer.local_ipv4 = lambda: address
            rule_objects = [
                ForwardRule(
                    id=None,
                    listen_port=int(row["listen_port"]),
                    destination_ip=resolve_ipv4_cached(str(row["destination_ip"])),
                    destination_port=int(row["destination_port"]),
                    protocol=str(row["protocol"] or "both"),
                    owner_id=row["owner_id"],
                    inbound_limit_mbps=int(row["inbound_limit_mbps"] or 0),
                    outbound_limit_mbps=int(row["outbound_limit_mbps"] or 0),
                )
                for row in rows
            ]
            nft_script = renderer._render_config(rule_objects)
        except Exception as exc:
            nft_error = str(exc)
        update_row = get_db().execute(
            "SELECT target_version, requested_at FROM node_agent_updates WHERE node_id = ? AND status IN ('pending','sent')",
            (int(node["id"]),),
        ).fetchone()
        agent_update = None
        if update_row is not None and agent_version_tuple(update_row["target_version"]) > agent_version_tuple(node["agent_version"]):
            agent_update = {"version": str(update_row["target_version"]), "requested_at": str(update_row["requested_at"] or "")}
        return jsonify({
            "node": int(node["id"]),
            "rules": [dict(row) for row in rows],
            "nft": nft_script,
            "nft_error": nft_error,
            "nft_sha256": hashlib.sha256(nft_script.encode()).hexdigest() if nft_script else "",
            "agent_update": agent_update,
            "ts": now(),
        })

    @app.post("/api/agent/report")
    def agent_report() -> Any:
        _require_internal_agent_request()
        node = _agent_node()
        if node is None:
            abort(401)
        payload = request.get_json(silent=True) or {}
        node_id = int(node["id"])
        multiplier = float(node["multiplier"] or 1)
        connection = get_db()
        ts = now()
        now_dt = datetime.now(timezone.utc)
        system = payload.get("system") if isinstance(payload.get("system"), dict) else {}
        clean_system = {k: system.get(k) for k in ("cpu_pct", "mem_pct", "disk_pct", "disk_used", "disk_total", "load", "uptime", "net_rx_bps", "net_tx_bps", "mem_used", "mem_total", "cpus", "tcp_conns", "udp_conns")}
        connection.execute("UPDATE nodes SET metrics = ? WHERE id = ?", (json.dumps(clean_system), node_id))
        rules_by_port = {int(r["listen_port"]): r for r in connection.execute("SELECT * FROM forward_rules WHERE node_id = ?", (node_id,)).fetchall()}
        day = now_dt.astimezone(PANEL_TIMEZONE).strftime("%Y-%m-%d")
        _today_start, _today_end = local_day_utc_bounds(now_dt)
        _fresh_cut, _online_cut = live_cutoff_strings(now_dt)
        incoming = payload.get("rules") if isinstance(payload.get("rules"), dict) else {}
        for port_text, item in incoming.items():
            try:
                port = int(port_text)
            except Exception:
                continue
            rule = rules_by_port.get(port)
            if rule is None or not isinstance(item, dict):
                continue
            raw_out = max(0, int(item.get("out") or 0)); raw_in = max(0, int(item.get("in") or 0))
            prev = connection.execute("SELECT * FROM node_rule_stats WHERE node_id=? AND listen_port=?", (node_id, port)).fetchone()
            d_out = d_in = 0
            out_bps = in_bps = 0.0
            if prev is not None:
                d_out = raw_out - int(prev["raw_out"]) if raw_out >= int(prev["raw_out"]) else raw_out
                d_in = raw_in - int(prev["raw_in"]) if raw_in >= int(prev["raw_in"]) else raw_in
                try:
                    prev_dt = parse_utc(prev["updated_at"])
                    dt = max(0.5, (now_dt - prev_dt).total_seconds()) if prev_dt else 0
                except Exception:
                    dt = 0
                if dt:
                    out_bps = round(d_out / dt, 1); in_bps = round(d_in / dt, 1)
            latency = item.get("latency_ms")
            try:
                latency = round(float(latency), 1) if latency is not None else None
            except Exception:
                latency = None
            tcp = max(0, int(item.get("tcp") or 0)); udp = max(0, int(item.get("udp") or 0))
            connection.execute(
                "INSERT INTO node_rule_stats(node_id, listen_port, raw_out, raw_in, latency_ms, conn_tcp, conn_udp, out_bps, in_bps, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(node_id, listen_port) DO UPDATE SET raw_out=excluded.raw_out, raw_in=excluded.raw_in, latency_ms=excluded.latency_ms, conn_tcp=excluded.conn_tcp, conn_udp=excluded.conn_udp, out_bps=excluded.out_bps, in_bps=excluded.in_bps, updated_at=excluded.updated_at",
                (node_id, port, raw_out, raw_in, latency, tcp, udp, out_bps, in_bps, ts),
            )
            if d_out or d_in:
                owner_id = int(rule["owner_id"])
                bill_in = int(round(d_in * multiplier)); bill_out = int(round(d_out * multiplier))
                connection.execute(
                    "INSERT INTO node_traffic_totals(node_id, inbound_bytes, outbound_bytes, updated_at) VALUES (?,?,?,?) "
                    "ON CONFLICT(node_id) DO UPDATE SET inbound_bytes = inbound_bytes + excluded.inbound_bytes, outbound_bytes = outbound_bytes + excluded.outbound_bytes, updated_at = excluded.updated_at",
                    (node_id, bill_in, bill_out, ts),
                )
                exists = connection.execute("SELECT 1 FROM rule_totals WHERE listen_port=? AND owner_id=?", (port, owner_id)).fetchone()
                if exists:
                    connection.execute("UPDATE rule_totals SET inbound_bytes=inbound_bytes+?, outbound_bytes=outbound_bytes+?, updated_at=? WHERE listen_port=? AND owner_id=?", (bill_in, bill_out, ts, port, owner_id))
                else:
                    connection.execute("INSERT INTO rule_totals(listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at) VALUES (?,?,?,?,?)", (port, owner_id, bill_in, bill_out, ts))
                connection.execute("INSERT INTO node_rule_daily(node_id, listen_port, day, bytes) VALUES (?,?,?,?) ON CONFLICT(node_id, listen_port, day) DO UPDATE SET bytes = bytes + excluded.bytes", (node_id, port, day, int(round((d_out + d_in) * multiplier))))
                if d_in or d_out or bill_in or bill_out:
                    _bucket = now_dt.replace(minute=(now_dt.minute // 5) * 5, second=0, microsecond=0).strftime(UTC_TIME_FORMAT)
                    connection.execute(
                        """INSERT INTO traffic_buckets
                           (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes, raw_inbound_bytes, raw_outbound_bytes)
                           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                           ON CONFLICT(rule_id, owner_id, bucket_at) DO UPDATE SET
                           inbound_bytes=inbound_bytes+excluded.inbound_bytes,
                           outbound_bytes=outbound_bytes+excluded.outbound_bytes,
                           rx_bytes=rx_bytes+excluded.rx_bytes,
                           tx_bytes=tx_bytes+excluded.tx_bytes,
                           raw_inbound_bytes=raw_inbound_bytes+excluded.raw_inbound_bytes,
                           raw_outbound_bytes=raw_outbound_bytes+excluded.raw_outbound_bytes""",
                        (int(rule["id"]), owner_id, _bucket, bill_in, bill_out, bill_in, bill_out, d_in, d_out),
                    )
        connection.commit()
        return jsonify({"ok": True, "ts": ts})

    @app.route("/login", methods=["GET", "POST"])
    def login() -> str | Any:
        if current_user():
            return redirect(url_for("overview"))
        if request.method == "POST":
            require_csrf()
            address = request.remote_addr or "unknown"
            retry_after = _rate_limit_remaining(address)
            if retry_after:
                retry_minutes = max(1, (retry_after + 59) // 60)
                flash(f"登录尝试过于频繁，请约 {retry_minutes} 分钟后再试。", "error")
                return render_template("login.html", **page_context())
            identifier = request.form.get("identifier", "").strip()
            matches = get_db().execute(
                "SELECT * FROM users WHERE username = ? COLLATE NOCASE OR email = ? COLLATE NOCASE LIMIT 2",
                (identifier, identifier),
            ).fetchall()
            user = matches[0] if len(matches) == 1 else None
            if user is None or not user["active"] or not check_password_hash(user["password_hash"], request.form.get("password", "")):
                _record_failed_login(address)
                add_audit("login_failed", identifier or "(empty)", "登录失败", actor_id=None)
                get_db().commit()
                flash("用户名/邮箱或密码错误。", "error")
                return render_template("login.html", **page_context())
            _clear_failed_logins(address)
            remember = request.form.get("remember", "") in ("1", "on", "true", "yes")
            session.clear()
            session["user_id"] = user["id"]
            session["session_version"] = int(user["session_version"])
            session["csrf_token"] = secrets.token_urlsafe(32)
            session.permanent = remember  # unchecked: browser-session cookie; checked: 7-day persistent cookie
            add_audit("login", user["identity_id"], f"username={user['username']}; 登录成功; remember={'1' if remember else '0'}", actor_id=user["id"])
            get_db().commit()
            return redirect(url_for("overview"))
        return render_template("login.html", **page_context())

    @app.post("/logout")
    @login_required
    def logout() -> Any:
        require_csrf()
        user = current_user()
        add_audit("logout", user["identity_id"], f"username={user['username']}; 退出登录")
        get_db().commit()
        session.clear()
        return redirect(url_for("login"))

    @app.post("/rules")
    @login_required
    def add_rule() -> Any:
        require_csrf()
        user = current_user()
        manager = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
        try:
            _oid_raw = (request.form.get("owner_id") or "").strip()
            owner_id = parse_bounded_int(_oid_raw, "规则所有者", 1, 2 ** 63 - 1) if (user["role"] == "admin" and _oid_raw) else user["id"]
            owner = get_db().execute("SELECT * FROM users WHERE id = ?", (owner_id,)).fetchone()
            if owner is None or not owner["active"]:
                raise NftOperationError("请选择一个有效的启用用户作为规则所有者。")
            node_id = parse_bounded_int(request.form.get("node_id") or "0", "入口节点", 1, 2 ** 63 - 1)
            if node_id and get_db().execute("SELECT 1 FROM nodes WHERE id = ?", (node_id,)).fetchone() is None:
                raise NftOperationError("入口节点不存在。")
            listen_port = manager.validate_port(request.form.get("listen_port", ""))
            _rng = get_db().execute("SELECT port_start, port_end FROM node_assignments WHERE node_id=? AND user_id=?", (node_id, owner_id)).fetchone()
            if _rng is not None:
                _lo, _hi = int(_rng["port_start"]), int(_rng["port_end"])
            else:
                raise NftOperationError("该节点未给你的账户分配端口，请联系管理员。")
            if not _lo <= listen_port <= _hi:
                raise NftOperationError(f"监听端口必须在管理员分配的 {_lo}–{_hi} 范围内。")
            rule_count = get_db().execute("SELECT COUNT(*) FROM forward_rules WHERE owner_id = ?", (owner_id,)).fetchone()[0]
            if int(owner["max_rules"]) > 0 and rule_count >= int(owner["max_rules"]):
                raise NftOperationError(f"该用户最多可创建 {owner['max_rules']} 条转发规则。")
            if user["role"] == "admin":
                inbound_limit = parse_bounded_int(request.form.get("inbound_limit_mbps", "0"), "下行带宽限制", 0, 100000)
                outbound_limit = parse_bounded_int(request.form.get("outbound_limit_mbps", "0"), "上行带宽限制", 0, 100000)
                uses_owner_defaults = 0
            else:
                inbound_limit = int(owner["default_inbound_mbps"])
                outbound_limit = int(owner["default_outbound_mbps"])
                uses_owner_defaults = 1
            note = validate_rule_note(request.form.get("note", ""))
            protocol = request.form.get("protocol", "both")
            if protocol not in ("tcp", "udp", "both"):
                protocol = "both"
            new_rule = ForwardRule(
                id=None,
                listen_port=listen_port,
                destination_ip=validate_destination_host(request.form.get("destination_ip", "")),
                destination_port=manager.validate_port(request.form.get("destination_port", "")),
                owner_id=owner_id,
                inbound_limit_mbps=inbound_limit,
                outbound_limit_mbps=outbound_limit,
                protocol=protocol,
            )
            force_conflict = user["role"] == "admin" and request.form.get("force_conflict") == "1"
            if int(node_id or 0) == 0 and manager.listening_port_in_use(new_rule.listen_port) and not force_conflict:
                raise NftOperationError("该端口已被本机服务监听。仅管理员确认风险后可以继续添加。")
            with ApplyLock(Path(app.config["DATA_DIR"])):
                connection = get_db()
                existing = connection.execute("SELECT * FROM forward_rules ORDER BY listen_port").fetchall()
                if any(item["listen_port"] == new_rule.listen_port for item in existing):
                    raise NftOperationError(f"监听端口 {new_rule.listen_port} 已有转发规则。")
                if existing:
                    TrafficMonitor(manager).sample(connection, existing)
                owner = connection.execute("SELECT * FROM users WHERE id = ?", (owner_id,)).fetchone()
                owner_usage = monthly_usage(connection, owner)
                owner_bonus = package_bytes(connection, owner)
                initial_pause = desired_pause_reason(owner, owner_usage, bonus_bytes=owner_bonus)
                if request.form.get("enabled") != "1":
                    initial_pause = initial_pause or "manual"
                candidates = [row_to_rule(item) for item in existing if not item["paused_reason"] and int(item["node_id"] or 0) == 0]
                if not initial_pause:
                    candidates.append(new_rule)
                if any(int(item["node_id"] or 0) == 0 for item in existing):
                    manager.apply_rules(candidates)
                cursor = connection.execute(
                    "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps, outbound_limit_mbps, uses_owner_defaults, paused_reason, note, protocol, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (new_rule.listen_port, new_rule.destination_ip, new_rule.destination_port, owner_id, node_id, inbound_limit, outbound_limit, uses_owner_defaults, initial_pause, note, protocol, now()),
                )
                reset_counter_baselines(
                    connection,
                    connection.execute(
                        "SELECT id FROM forward_rules WHERE paused_reason='' ORDER BY listen_port"
                    ).fetchall(),
                )
                warnings = manager.firewall_open(new_rule) if (not initial_pause and int(node_id or 0) == 0) else []
                if not initial_pause and int(node_id or 0) == 0:
                    queue_firewall_retry(
                        connection,
                        "open",
                        new_rule,
                        warnings,
                        rule_id=int(cursor.lastrowid),
                    )
                add_audit("rule_create", str(cursor.lastrowid), f"{new_rule.listen_port} → {new_rule.destination_ip}:{new_rule.destination_port}; owner={owner['username']}; note={note or '(empty)'}; paused={initial_pause or 'no'}; {'; '.join(warnings)}")
                connection.commit()
            if initial_pause:
                flash(f"端口转发已保存，但该用户{pause_label(initial_pause)}，规则暂不加载。", "success")
            else:
                flash("端口转发已添加并加载。" + (" " + " ".join(warnings) if warnings else ""), "success")
        except (ValueError, NftOperationError) as exc:
            flash(str(exc), "error")
        return redirect(_rules_return_target())

    @app.post("/rules/<int:rule_id>/edit")
    @login_required
    def edit_rule(rule_id: int) -> Any:
        require_csrf()
        user = current_user()
        manager = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
        try:
            with ApplyLock(Path(app.config["DATA_DIR"])):
                connection = get_db()
                current = connection.execute("SELECT * FROM forward_rules WHERE id=?", (rule_id,)).fetchone()
                if current is None:
                    raise NftOperationError("这条规则不存在或已被删除。")
                if user["role"] != "admin" and int(current["owner_id"]) != int(user["id"]):
                    abort(403)

                _oid_raw = (request.form.get("owner_id") or "").strip()
                owner_id = parse_bounded_int(_oid_raw, "规则所有者", 1, 2 ** 63 - 1) if (user["role"] == "admin" and _oid_raw) else int(user["id"])
                node_id = parse_bounded_int(request.form.get("node_id") or "0", "入口节点", 1, 2 ** 63 - 1)
                if node_id and connection.execute("SELECT 1 FROM nodes WHERE id = ?", (node_id,)).fetchone() is None:
                    raise NftOperationError("入口节点不存在。")
                owner = connection.execute("SELECT * FROM users WHERE id=?", (owner_id,)).fetchone()
                if owner is None or not owner["active"]:
                    raise NftOperationError("请选择一个有效的启用用户作为规则所有者。")
                listen_port = manager.validate_port(request.form.get("listen_port", ""))
                _rng = connection.execute("SELECT port_start, port_end FROM node_assignments WHERE node_id=? AND user_id=?", (node_id, owner_id)).fetchone()
                if _rng is not None:
                    _lo, _hi = int(_rng["port_start"]), int(_rng["port_end"])
                else:
                    raise NftOperationError("该节点未给你的账户分配端口，请联系管理员。")
                if not _lo <= listen_port <= _hi:
                    raise NftOperationError(f"监听端口必须在管理员分配的 {_lo}–{_hi} 范围内。")
                owner_rule_count = connection.execute(
                    "SELECT COUNT(*) FROM forward_rules WHERE owner_id=? AND id<>?", (owner_id, rule_id)
                ).fetchone()[0]
                if int(owner["max_rules"]) > 0 and owner_rule_count >= int(owner["max_rules"]):
                    raise NftOperationError(f"该用户最多可创建 {owner['max_rules']} 条转发规则。")
                if connection.execute("SELECT 1 FROM forward_rules WHERE listen_port=? AND id<>?", (listen_port, rule_id)).fetchone():
                    raise NftOperationError(f"监听端口 {listen_port} 已有转发规则。")
                if listen_port != int(current["listen_port"]) and manager.listening_port_in_use(listen_port):
                    if user["role"] != "admin" or request.form.get("force_conflict") != "1":
                        raise NftOperationError("该端口已被本机服务监听。仅管理员确认风险后可以继续修改。")

                if user["role"] == "admin":
                    inbound_limit = parse_bounded_int(request.form.get("inbound_limit_mbps", "0"), "下行带宽限制", 0, 100000)
                    outbound_limit = parse_bounded_int(request.form.get("outbound_limit_mbps", "0"), "上行带宽限制", 0, 100000)
                    uses_owner_defaults = 0
                else:
                    uses_owner_defaults = int(current["uses_owner_defaults"])
                    if uses_owner_defaults:
                        inbound_limit = int(owner["default_inbound_mbps"])
                        outbound_limit = int(owner["default_outbound_mbps"])
                    else:
                        inbound_limit = int(current["inbound_limit_mbps"])
                        outbound_limit = int(current["outbound_limit_mbps"])
                note = validate_rule_note(request.form.get("note", ""))
                protocol = request.form.get("protocol", "both")
                if protocol not in ("tcp", "udp", "both"):
                    protocol = "both"
                updated = ForwardRule(
                    id=rule_id,
                    listen_port=listen_port,
                    destination_ip=validate_destination_host(request.form.get("destination_ip", "")),
                    destination_port=manager.validate_port(request.form.get("destination_port", "")),
                    owner_id=owner_id,
                    inbound_limit_mbps=inbound_limit,
                    outbound_limit_mbps=outbound_limit,
                )
                all_rows = connection.execute("SELECT * FROM forward_rules ORDER BY listen_port").fetchall()
                if all_rows:
                    TrafficMonitor(manager).sample(connection, all_rows)
                pause_reason = desired_pause_reason(owner, monthly_usage(connection, owner))
                if request.form.get("enabled") != "1":
                    pause_reason = "manual"
                candidates = [row_to_rule(row) for row in all_rows if int(row["id"]) != rule_id and not row["paused_reason"] and int(row["node_id"] or 0) == 0]
                if not pause_reason:
                    candidates.append(updated)
                if any(int(item["node_id"] or 0) == 0 for item in all_rows):
                    manager.apply_rules(candidates)
                reset_counter_baselines(connection, candidates)

                previous = row_to_rule(current)
                was_active = not bool(current["paused_reason"])
                will_be_active = not bool(pause_reason)
                firewall_target_changed = (
                    previous.listen_port != updated.listen_port
                    or (previous.destination_ip, previous.destination_port) != (updated.destination_ip, updated.destination_port)
                )
                connection.execute(
                    """UPDATE forward_rules SET listen_port=?, destination_ip=?, destination_port=?, owner_id=?, node_id=?,
                       inbound_limit_mbps=?, outbound_limit_mbps=?, uses_owner_defaults=?,
                       paused_reason=?, manual_disabled=?, note=?, protocol=? WHERE id=?""",
                    (listen_port, updated.destination_ip, updated.destination_port, owner_id, node_id,
                     inbound_limit, outbound_limit, uses_owner_defaults, pause_reason, 1 if pause_reason == "manual" else 0, note, protocol, rule_id),
                )
                if int(owner_id) != int(current["owner_id"]):
                    # Lifetime totals belong to (listen_port, owner_id): a port that
                    # changes hands starts from zero for the new owner.  A destination
                    # change with the same owner keeps accumulating.
                    connection.execute(
                        "DELETE FROM rule_totals WHERE listen_port IN (?, ?)",
                        (int(current["listen_port"]), listen_port),
                    )
                warnings: list[str] = []
                if will_be_active and (not was_active or firewall_target_changed) and int(node_id or 0) == 0:
                    operation_warnings = manager.firewall_open(updated)
                    warnings.extend(operation_warnings)
                    queue_firewall_retry(
                        connection,
                        "open",
                        updated,
                        operation_warnings,
                        rule_id=rule_id,
                    )
                should_close_previous = (
                    (was_active and (not will_be_active or firewall_target_changed))
                    or (not was_active and firewall_target_changed)
                )
                if should_close_previous and int(current["node_id"] or 0) == 0:
                    old_destination_used = any(
                        (rule.destination_ip, rule.destination_port)
                        == (previous.destination_ip, previous.destination_port)
                        for rule in candidates
                    )
                    remove_old_listen_port = (
                        not will_be_active or previous.listen_port != updated.listen_port
                    )
                    operation_warnings = manager.firewall_close(
                        previous,
                        old_destination_used,
                        remove_listen_port=remove_old_listen_port,
                    )
                    warnings.extend(operation_warnings)
                    queue_firewall_retry(
                        connection,
                        "close",
                        previous,
                        operation_warnings,
                        rule_id=rule_id,
                        remove_listen_port=remove_old_listen_port,
                    )
                if int(current["node_id"] or 0) != 0 and (int(current["node_id"] or 0) != int(node_id or 0) or int(current["listen_port"]) != int(listen_port)):
                    connection.execute("DELETE FROM node_rule_stats WHERE node_id = ? AND listen_port = ?", (int(current["node_id"]), int(current["listen_port"])))
                if pause_reason:
                    connection.execute(
                        "UPDATE node_rule_stats SET conn_tcp=0, conn_udp=0, out_bps=0, in_bps=0, latency_ms=NULL WHERE node_id = ? AND listen_port = ?",
                        (int(node_id or 0), int(listen_port)),
                    )
                add_audit(
                    "rule_update", str(rule_id),
                    f"{previous.listen_port} → {previous.destination_ip}:{previous.destination_port}; "
                    f"updated={updated.listen_port} → {updated.destination_ip}:{updated.destination_port}; "
                    f"owner={owner['username']}; note={note or '(empty)'}; paused={pause_reason or 'no'}; {'; '.join(warnings)}",
                )
                connection.commit()
            flash("转发规则已修改并重新加载。" + (" " + " ".join(warnings) if warnings else ""), "success")
        except (ValueError, NftOperationError) as exc:
            flash(str(exc), "error")
        return redirect(_rules_return_target())

    @app.post("/rules/<int:rule_id>/delete")
    @login_required
    def delete_rule(rule_id: int) -> Any:
        require_csrf()
        if request.form.get("confirm_delete") != "1":
            abort(400)
        user = current_user()
        manager = NftManager(app.config["FORWARD_CONFIG"], app.config["MAIN_CONFIG"], app.config["SYSCTL_CONFIG"])
        try:
            with ApplyLock(Path(app.config["DATA_DIR"])):
                connection = get_db()
                row = connection.execute("SELECT * FROM forward_rules WHERE id = ?", (rule_id,)).fetchone()
                if row is None:
                    raise NftOperationError("这条规则不存在或已被删除。")
                if user["role"] != "admin" and row["owner_id"] != user["id"]:
                    abort(403)
                removed = row_to_rule(row)
                all_rules = connection.execute("SELECT * FROM forward_rules ORDER BY listen_port").fetchall()
                if all_rules:
                    TrafficMonitor(manager).sample(connection, all_rules)
                remaining = [row_to_rule(item) for item in all_rules if item["id"] != rule_id and not item["paused_reason"] and int(item["node_id"] or 0) == 0]
                if any(int(item["node_id"] or 0) == 0 for item in all_rules):
                    manager.apply_rules(remaining)
                reset_counter_baselines(connection, remaining)
                shared_destination = any(
                    item.destination_ip == removed.destination_ip and item.destination_port == removed.destination_port
                    for item in remaining
                )
                connection.execute("DELETE FROM forward_rules WHERE id = ?", (rule_id,))
                connection.execute(
                    "DELETE FROM rule_totals WHERE listen_port = ? AND owner_id = ?",
                    (removed.listen_port, removed.owner_id),
                )
                if int(row["node_id"] or 0) != 0:
                    connection.execute("DELETE FROM node_rule_stats WHERE node_id = ? AND listen_port = ?", (int(row["node_id"]), int(row["listen_port"])))
                    connection.execute("DELETE FROM node_rule_daily WHERE node_id = ? AND listen_port = ?", (int(row["node_id"]), int(row["listen_port"])))
                warnings: list[str] = []
                if int(row["node_id"] or 0) == 0:
                    warnings = manager.firewall_close(removed, shared_destination)
                    queue_firewall_retry(
                        connection,
                        "close",
                        removed,
                        warnings,
                        rule_id=rule_id,
                    )
                add_audit("rule_delete", str(rule_id), f"{removed.listen_port} → {removed.destination_ip}:{removed.destination_port}; {'; '.join(warnings)}")
                connection.commit()
            flash("端口转发已删除。" + (" " + " ".join(warnings) if warnings else ""), "success")
        except NftOperationError as exc:
            flash(str(exc), "error")
        return redirect(_rules_return_target())

    @app.post("/rules/<int:rule_id>/toggle")
    @login_required
    def toggle_rule(rule_id: int) -> Any:
        require_csrf()
        user = current_user()
        connection = get_db()
        row = connection.execute("SELECT * FROM forward_rules WHERE id = ?", (rule_id,)).fetchone()
        if row is None:
            flash("这条规则不存在或已被删除。", "error")
            return redirect(_rules_return_target())
        if user["role"] != "admin" and int(row["owner_id"]) != int(user["id"]):
            abort(403)
        current = str(row["paused_reason"] or "")
        owner = connection.execute("SELECT * FROM users WHERE id = ?", (int(row["owner_id"]),)).fetchone()
        if current == "":
            new_pause = "manual"
            action, message, level = "rule_disabled", "规则已停用，节点将在 1 秒内移除该转发。", "success"
        elif current == "manual":
            try:
                new_pause = desired_pause_reason(owner, monthly_usage(connection, owner), bonus_bytes=package_bytes(connection, owner)) if owner is not None else ""
            except Exception:
                new_pause = ""
            if new_pause:
                action, message, level = "rule_enabled", f"规则已启用，但当前受账户策略限制：{pause_label(new_pause)}", "error"
            else:
                action, message, level = "rule_enabled", "规则已启用，节点将在 1 秒内恢复该转发。", "success"
        else:
            flash(f"该规则当前受账户策略限制（{pause_label(current)}），无法手动启用。", "error")
            return redirect(_rules_return_target())
        connection.execute(
            "UPDATE forward_rules SET paused_reason = ?, manual_disabled = ? WHERE id = ?",
            (new_pause, 1 if new_pause == "manual" else 0, rule_id),
        )
        if int(row["node_id"] or 0) != 0 and new_pause:
            connection.execute(
                "UPDATE node_rule_stats SET conn_tcp=0, conn_udp=0, out_bps=0, in_bps=0, latency_ms=NULL WHERE node_id = ? AND listen_port = ?",
                (int(row["node_id"]), int(row["listen_port"])),
            )
        add_audit(action, str(rule_id), f"{row['listen_port']} → {row['destination_ip']}:{row['destination_port']}; paused_reason={new_pause or 'none'}")
        connection.commit()
        if int(row["node_id"] or 0) == 0:
            try:
                reconcile_rule_state(app, force_apply=True)
            except NftOperationError as exc:
                connection.execute("UPDATE forward_rules SET paused_reason = ?, manual_disabled = ? WHERE id = ?", (current, int(row["manual_disabled"] or 0), rule_id))
                connection.commit()
                flash(str(exc), "error")
                return redirect(_rules_return_target())
        flash(message, level)
        return redirect(_rules_return_target())

    @app.get("/api/admin/users_live")
    @admin_required
    def admin_users_live() -> Any:
        connection = get_db()
        out = {}
        for u in connection.execute("SELECT * FROM users ORDER BY id").fetchall():
            _ub = int(monthly_usage(connection, u))
            out[str(int(u["id"]))] = {"usage": human_bytes(_ub), "usage_bytes": _ub}
        return jsonify({"users": out, "ts": now()})

    @app.get("/users")
    @admin_required
    def users() -> str:
        connection = get_db()
        records = []
        for account in connection.execute("SELECT * FROM users ORDER BY role DESC, username").fetchall():
            item = dict(account)
            item["monthly_bytes"] = monthly_usage(connection, account)
            bonus, packages = package_breakdown(connection, account, item["monthly_bytes"])
            item["packages"] = packages
            item["package_total"] = bonus
            item["package_total_label"] = human_bytes(bonus) if bonus else ""
            item["quota_with_bonus"] = int(account["monthly_quota_bytes"]) + bonus if int(account["monthly_quota_bytes"]) else 0
            item["cycle_ends"] = monthly_cycle_end(account).strftime(UTC_TIME_FORMAT)
            item["effective_state"] = (
                desired_pause_reason(account, item["monthly_bytes"], bonus_bytes=bonus)
                or ("" if account["active"] else "disabled")
            )
            records.append(item)
        return render_template("users.html", **page_context(users=records))

    @app.post("/users")
    @admin_required
    def create_user() -> Any:
        require_csrf()
        try:
            username = validate_username(request.form.get("username", ""))
            email = validate_email(request.form.get("email", ""))
            password = validate_password(request.form.get("password", ""))
            role = request.form.get("role", "user")
            if role not in {"admin", "user"}:
                raise ValueError("无效角色。")
            connection = get_db()
            if account_identifier_conflicts(connection, username, email):
                raise ValueError("用户名或邮箱与现有账户标识冲突。")
            identity_id = new_identity_id()
            cursor = connection.execute(
                "INSERT INTO users (identity_id, username, email, password_hash, role, active, created_at) VALUES (?, ?, ?, ?, ?, 1, ?)",
                (identity_id, username, email, generate_password_hash(password), role, now()),
            )
            add_audit("user_create", identity_id, f"username={username}; email={email}; role={role}; internal_id={cursor.lastrowid}")
            connection.commit()
            flash("账户已创建。", "success")
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("用户名或邮箱已存在。" if isinstance(exc, sqlite3.IntegrityError) else str(exc), "error")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/toggle")
    @admin_required
    def toggle_user(user_id: int) -> Any:
        require_csrf()
        actor = current_user()
        connection = get_db()
        target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if target is None:
            flash("账户不存在。", "error")
        elif target["id"] == actor["id"]:
            flash("不能停用自己的账户。", "error")
        elif target["active"] and target["role"] == "admin" and connection.execute("SELECT COUNT(*) FROM users WHERE active = 1 AND role = 'admin'").fetchone()[0] <= 1:
            flash("至少需要保留一个启用的管理员。", "error")
        else:
            next_state = 0 if target["active"] else 1
            expected_session_version = int(target["session_version"]) + 1
            with ApplyLock(Path(app.config["DATA_DIR"])):
                connection.execute(
                    "UPDATE users SET active = ?, session_version = session_version + 1 WHERE id = ?",
                    (next_state, user_id),
                )
                add_audit("user_toggle", target["identity_id"], f"username={target['username']}; active={next_state}; internal_id={user_id}")
                connection.commit()
            try:
                reconcile_rule_state(app, force_apply=True)
            except Exception as exc:
                with ApplyLock(Path(app.config["DATA_DIR"])):
                    restored = connection.execute(
                        """UPDATE users
                           SET active=?, session_version=session_version+1
                           WHERE id=? AND active=? AND session_version=?""",
                        (target["active"], user_id, next_state, expected_session_version),
                    ).rowcount
                    if restored:
                        add_audit(
                            "user_toggle_rollback",
                            target["identity_id"],
                            f"username={target['username']}; restore_active={target['active']}; error={exc}",
                        )
                    connection.commit()
                try:
                    reconcile_rule_state(app, force_apply=True)
                except Exception:
                    app.logger.exception("Failed to restore forwarding state after rolling back an account toggle")
                if not isinstance(exc, NftOperationError):
                    app.logger.exception("Unexpected account toggle reconciliation failure")
                flash("账户状态更新失败，已恢复原状态；请检查 nftables 与防火墙。", "error")
            else:
                flash("账户状态和转发规则已更新。", "success")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/policy")
    @admin_required
    def update_user_policy(user_id: int) -> Any:
        require_csrf()
        try:
            max_rules = parse_bounded_int(request.form.get("max_rules"), "规则上限", 0, 10000)
            max_connections = parse_bounded_int(request.form.get("max_connections", "0") or "0", "最大连接数", 0, 1000000)
            get_db().execute("UPDATE users SET max_connections = ? WHERE id = ?", (max_connections, user_id))
            port_min = NftManager.validate_port(request.form.get("port_min", "1024"))
            port_max = NftManager.validate_port(request.form.get("port_max", "65535"))
            inbound = parse_bounded_int(request.form.get("default_inbound_mbps"), "默认下行带宽限制", 0, 100000)
            outbound = parse_bounded_int(request.form.get("default_outbound_mbps"), "默认上行带宽限制", 0, 100000)
            quota_gib = parse_bounded_float(request.form.get("monthly_quota_gib"), "月流量额度", 0, 1048576)
            used_traffic_raw = request.form.get("used_traffic_gib")
            expires_at = validate_expiry(request.form.get("expires_at", ""))
            reset_day, reset_minute = validate_reset_schedule(request.form.get("monthly_reset_day", "1"), request.form.get("monthly_reset_time", "00:00"))
            entry_address = validate_entry_address(request.form.get("entry_address", ""))
            if port_min > port_max:
                raise ValueError("端口范围起始值不能大于结束值。")
            quota_bytes = int(quota_gib * 1024 ** 3)
            connection = get_db()
            with ApplyLock(Path(app.config["DATA_DIR"])):
                all_rules = connection.execute(
                    "SELECT * FROM forward_rules ORDER BY listen_port"
                ).fetchall()
                if all_rules:
                    manager = NftManager(
                        app.config["FORWARD_CONFIG"],
                        app.config["MAIN_CONFIG"],
                        app.config["SYSCTL_CONFIG"],
                    )
                    TrafficMonitor(manager).sample(connection, all_rules)
                calibration_time = datetime.now(timezone.utc)
                target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
                if target is None:
                    raise ValueError("账户不存在。")
                current_usage_bytes = monthly_usage(connection, target, calibration_time)
                if used_traffic_raw is None:
                    desired_usage_bytes = current_usage_bytes
                else:
                    used_traffic_gib = parse_bounded_float(
                        used_traffic_raw,
                        "本周期已用流量",
                        0,
                        1048576,
                    )
                    desired_usage_bytes = int(used_traffic_gib * 1024 ** 3)

                prospective_policy = dict(target)
                prospective_policy["monthly_reset_day"] = reset_day
                prospective_policy["monthly_reset_minute"] = reset_minute
                usage_cycle_start = monthly_cycle_start(
                    prospective_policy,
                    calibration_time,
                ).strftime(UTC_TIME_FORMAT)
                measured_usage_bytes = measured_monthly_usage(
                    connection,
                    prospective_policy,
                    calibration_time,
                )
                usage_offset_bytes = desired_usage_bytes - measured_usage_bytes

                previous_policy = dict(target)
                applied_policy_version = int(previous_policy["policy_version"]) + 1
                connection.execute(
                    "UPDATE users SET max_rules=?, port_min=?, port_max=?, default_inbound_mbps=?, "
                    "default_outbound_mbps=?, monthly_quota_bytes=?, expires_at=?, monthly_reset_day=?, "
                    "monthly_reset_minute=?, entry_address=?, usage_offset_bytes=?, "
                    "usage_offset_cycle_start=?, policy_version=policy_version+1 WHERE id=?",
                    (
                        max_rules,
                        port_min,
                        port_max,
                        inbound,
                        outbound,
                        quota_bytes,
                        expires_at,
                        reset_day,
                        reset_minute,
                        entry_address,
                        usage_offset_bytes,
                        usage_cycle_start,
                        user_id,
                    ),
                )
                connection.execute(
                    "UPDATE forward_rules SET inbound_limit_mbps=?, outbound_limit_mbps=? "
                    "WHERE owner_id=? AND uses_owner_defaults=1",
                    (inbound, outbound, user_id),
                )
                connection.commit()
            try:
                reconcile_rule_state(app, force_apply=True)
            except Exception as exc:
                with ApplyLock(Path(app.config["DATA_DIR"])):
                    restored = connection.execute(
                        "UPDATE users SET max_rules=?, port_min=?, port_max=?, default_inbound_mbps=?, "
                        "default_outbound_mbps=?, monthly_quota_bytes=?, expires_at=?, monthly_reset_day=?, "
                        "monthly_reset_minute=?, entry_address=?, usage_offset_bytes=?, "
                        "usage_offset_cycle_start=?, policy_version=policy_version+1 "
                        "WHERE id=? AND policy_version=?",
                        (
                            previous_policy["max_rules"],
                            previous_policy["port_min"],
                            previous_policy["port_max"],
                            previous_policy["default_inbound_mbps"],
                            previous_policy["default_outbound_mbps"],
                            previous_policy["monthly_quota_bytes"],
                            previous_policy["expires_at"],
                            previous_policy["monthly_reset_day"],
                            previous_policy["monthly_reset_minute"],
                            previous_policy["entry_address"],
                            previous_policy["usage_offset_bytes"],
                            previous_policy["usage_offset_cycle_start"],
                            user_id,
                            applied_policy_version,
                        ),
                    ).rowcount
                    if restored:
                        # Only rules that still belong to this account and
                        # still opt into its defaults may be rolled back.
                        # This also covers rules created during the apply
                        # window without overwriting concurrently customised
                        # or transferred rules.
                        connection.execute(
                            """UPDATE forward_rules
                               SET inbound_limit_mbps=?, outbound_limit_mbps=?
                               WHERE owner_id=? AND uses_owner_defaults=1""",
                            (
                                previous_policy["default_inbound_mbps"],
                                previous_policy["default_outbound_mbps"],
                                user_id,
                            ),
                        )
                    connection.commit()
                try:
                    reconcile_rule_state(app, force_apply=True)
                except Exception:
                    app.logger.exception("Failed to restore nftables after rolling back a user policy update")
                if not isinstance(exc, NftOperationError):
                    app.logger.exception("Unexpected user policy reconciliation failure")
                if restored:
                    raise NftOperationError(f"用户策略未能应用，已恢复原策略：{exc}") from exc
                raise NftOperationError(
                    "用户策略未能应用；检测到较新的并发修改，已保留较新策略。"
                ) from exc
            add_audit(
                "user_policy",
                target["identity_id"],
                f"username={target['username']}; rules={max_rules}; ports={port_min}-{port_max}; "
                f"in={inbound}; out={outbound}; monthly_quota_bytes={quota_bytes}; "
                f"used_traffic_bytes={desired_usage_bytes}; expires_at={expires_at or 'never'}; "
                f"monthly_reset={reset_day}/{reset_minute}; entry_address={entry_address or '(unset)'}",
            )
            connection.commit()
            flash("用户转发策略已更新，到期和额度状态已重新核算。", "success")
        except (ValueError, NftOperationError) as exc:
            flash(str(exc), "error")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/password")
    @admin_required
    def reset_password(user_id: int) -> Any:
        require_csrf()
        try:
            password = validate_password(request.form.get("password", ""))
            if request.form.get("confirm_password") is not None:
                confirmation = request.form.get("confirm_password", "")
                if confirmation != password:
                    raise ValueError("两次输入的新密码不一致。")
            connection = get_db()
            target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if target is None:
                raise ValueError("账户不存在。")
            connection.execute(
                "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
                (generate_password_hash(password), user_id),
            )
            add_audit("password_reset", target["identity_id"], f"username={target['username']}; 管理员重置密码")
            connection.commit()
            flash("密码已重置。", "success")
        except ValueError as exc:
            flash(str(exc), "error")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/profile")
    @admin_required
    def edit_user_profile(user_id: int) -> Any:
        require_csrf()
        try:
            username = validate_username(request.form.get("username", ""))
            email = validate_email(request.form.get("email", ""))
            connection = get_db()
            target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if target is None:
                raise ValueError("账户不存在。")
            if account_identifier_conflicts(connection, username, email, excluded_id=user_id):
                raise ValueError("用户名或邮箱与现有账户标识冲突。")
            connection.execute("UPDATE users SET username = ?, email = ? WHERE id = ?", (username, email, user_id))
            add_audit(
                "user_profile",
                target["identity_id"],
                f"from={target['username']}/{target['email'] or '(unset)'}; "
                f"to={username}/{email or '(unset)'}; internal_id={user_id}",
            )
            connection.commit()
            flash("账户资料已更新。", "success")
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash("用户名或邮箱已存在。" if isinstance(exc, sqlite3.IntegrityError) else str(exc), "error")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/delete")
    @admin_required
    def delete_user(user_id: int) -> Any:
        require_csrf()
        actor = current_user()
        connection = get_db()
        target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if target is None:
            flash("账户不存在。", "error")
        elif int(target["id"]) == int(actor["id"]):
            flash("不能删除自己的账户。", "error")
        elif target["role"] == "admin" and connection.execute(
            "SELECT COUNT(*) FROM users WHERE role = 'admin' AND active = 1 AND id != ?",
            (user_id,),
        ).fetchone()[0] == 0:
            flash("至少需要保留一个启用的管理员。", "error")
        else:
            owned = connection.execute(
                "SELECT COUNT(*) FROM forward_rules WHERE owner_id = ?", (user_id,)
            ).fetchone()[0]
            if owned:
                flash(f"该账户仍拥有 {owned} 条转发规则，请先删除或转移后再删除账户。", "error")
            else:
                with ApplyLock(Path(app.config["DATA_DIR"])):
                    # Audit history is kept; only the actor link is dropped so the
                    # foreign key does not block removing the account.
                    connection.execute("UPDATE audit_events SET actor_id = NULL WHERE actor_id = ?", (user_id,))
                    connection.execute("DELETE FROM users WHERE id = ?", (user_id,))
                    add_audit("user_delete", target["identity_id"], f"username={target['username']}; internal_id={user_id}")
                    connection.commit()
                flash("账户及其历史流量记录已删除。", "success")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/packages")
    @admin_required
    def add_traffic_package(user_id: int) -> Any:
        require_csrf()
        try:
            size_gib = parse_bounded_float(request.form.get("size_gib"), "流量包大小", 0.01, 1048576)
            note = validate_rule_note(request.form.get("note", ""), "流量包备注")
            connection = get_db()
            target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if target is None:
                raise ValueError("账户不存在。")
            if not int(target["monthly_quota_bytes"]):
                raise ValueError("该账户的月流量额度是不限量，添加流量包没有意义。")
            cycle_start = monthly_cycle_start(target).strftime(UTC_TIME_FORMAT)
            expires_at = monthly_cycle_end(target).strftime(UTC_TIME_FORMAT)
            size_bytes = int(round(size_gib * 1024 ** 3))
            if size_bytes < 1:
                raise ValueError("流量包大小不能小于 1 字节。")
            with ApplyLock(Path(app.config["DATA_DIR"])):
                connection.execute(
                    "INSERT INTO traffic_packages (owner_id, bytes, cycle_start, expires_at, note, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (user_id, size_bytes, cycle_start, expires_at, note, now()),
                )
                add_audit(
                    "package_add",
                    target["identity_id"],
                    f"username={target['username']}; size_bytes={size_bytes}; "
                    f"cycle_start={cycle_start}; expires_at={expires_at}; note={note or '(empty)'}",
                )
                connection.commit()
            try:
                reconcile_rule_state(app, force_apply=False)
            except Exception:
                app.logger.exception("Package change could not be applied immediately")
            flash(
                f"已为 {target['username']} 添加 {human_bytes(size_bytes)} 流量包，"
                "本计费周期结束时自动失效。",
                "success",
            )
        except (ValueError, sqlite3.IntegrityError) as exc:
            flash(str(exc), "error")
        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/packages/<int:package_id>/delete")
    @admin_required
    def delete_traffic_package(user_id: int, package_id: int) -> Any:
        require_csrf()
        connection = get_db()
        row = connection.execute(
            "SELECT * FROM traffic_packages WHERE id = ? AND owner_id = ?", (package_id, user_id)
        ).fetchone()
        if row is None:
            flash("流量包不存在或不属于该账户。", "error")
        else:
            target = connection.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            with ApplyLock(Path(app.config["DATA_DIR"])):
                connection.execute("DELETE FROM traffic_packages WHERE id = ?", (package_id,))
                add_audit(
                    "package_delete",
                    target["identity_id"] if target else str(user_id),
                    f"package_id={package_id}; bytes={row['bytes']}",
                )
                connection.commit()
            try:
                reconcile_rule_state(app, force_apply=False)
            except Exception:
                app.logger.exception("Package removal could not be applied immediately")
            flash("流量包已删除。", "success")
        return redirect(url_for("users"))

    def visible_rules(connection: sqlite3.Connection, user: sqlite3.Row, all_rules: bool = False) -> list[sqlite3.Row]:
        sql = "SELECT r.*, u.username AS owner_name, u.identity_id AS owner_identity_id, u.expires_at AS owner_expires_at, u.monthly_reset_day AS owner_reset_day, u.monthly_reset_minute AS owner_reset_minute FROM forward_rules r JOIN users u ON u.id=r.owner_id"
        if all_rules:
            return connection.execute(sql + " ORDER BY r.listen_port").fetchall()
        return connection.execute(sql + " WHERE r.owner_id=? ORDER BY r.listen_port", (user["id"],)).fetchall()

    @app.get("/api/nodes_live")
    @login_required
    def nodes_live_api() -> Any:
        connection = get_db()
        out = {}
        now_dt = datetime.now(timezone.utc)
        _fresh_cut, _online_cut = live_cutoff_strings(now_dt)
        for row in connection.execute("SELECT id, multiplier, last_seen, metrics FROM nodes ORDER BY sort_order ASC, id ASC").fetchall():
            nid = int(row["id"])
            online = node_online(row["last_seen"], now_dt)
            st = connection.execute(
                "SELECT COALESCE(SUM(s.conn_tcp + s.conn_udp),0) AS c, COALESCE(SUM(s.out_bps),0) AS up, COALESCE(SUM(s.in_bps),0) AS down, MIN(s.latency_ms) AS lat "
                "FROM node_rule_stats s JOIN forward_rules r ON r.node_id = s.node_id AND r.listen_port = s.listen_port JOIN nodes nd ON nd.id = s.node_id "
                "WHERE s.node_id = ? AND r.paused_reason = '' AND s.updated_at >= ? AND nd.last_seen >= ?",
                (nid, _fresh_cut, _online_cut),
            ).fetchone()
            tt = connection.execute("SELECT COALESCE(inbound_bytes,0), COALESCE(outbound_bytes,0) FROM node_traffic_totals WHERE node_id = ?", (nid,)).fetchone()
            down_total = int(tt[0]) if tt else 0; up_total = int(tt[1]) if tt else 0
            metrics = {}
            if online:
                try:
                    metrics = json.loads(row["metrics"] or "{}")
                except Exception:
                    metrics = {}
            out[str(nid)] = {"conn": int(st["c"] or 0), "up": float(st["up"] or 0), "down": float(st["down"] or 0), "lat": st["lat"],
                             "up_total": up_total, "down_total": down_total, "total": up_total + down_total,
                             "cpu": metrics.get("cpu_pct"), "mem": metrics.get("mem_pct"), "disk": metrics.get("disk_pct"), "load": metrics.get("load"),
                             "online": online, "mult": float(row["multiplier"] or 1),
                             "throughput": (float(metrics.get("net_tx_bps") or 0) + float(metrics.get("net_rx_bps") or 0)) if online else 0.0}
        return jsonify({"nodes": out, "ts": now()})

    @app.get("/api/overview")
    @login_required
    def overview_api() -> Any:
        user = current_user()
        connection = get_db()
        _scope_all = str(user["role"]) == "admin" and request.args.get("scope") == "all"
        agent_tcp = agent_udp = 0
        agent_rx = agent_tx = 0.0
        today_total = 0
        _fresh_cut, _online_cut = live_cutoff_strings()
        _agent_live: dict[tuple[int, int], sqlite3.Row] = {}
        try:
            for _x in connection.execute(
                "SELECT s.node_id, s.listen_port, s.latency_ms, s.conn_tcp, s.conn_udp, s.in_bps, s.out_bps " + NODE_LIVE_JOIN,
                (_fresh_cut, _online_cut),
            ).fetchall():
                _agent_live[(int(_x["node_id"]), int(_x["listen_port"]))] = _x
            own_rows = connection.execute("SELECT node_id, listen_port FROM forward_rules").fetchall() if _scope_all else connection.execute("SELECT node_id, listen_port FROM forward_rules WHERE owner_id = ?", (user["id"],)).fetchall()
            for r in own_rows:
                st = _agent_live.get((int(r["node_id"]), int(r["listen_port"])))
                if st:
                    agent_tcp += int(st["conn_tcp"]); agent_udp += int(st["conn_udp"])
                    agent_rx += float(st["in_bps"]); agent_tx += float(st["out_bps"])
            day = datetime.now(timezone.utc).astimezone(PANEL_TIMEZONE).strftime("%Y-%m-%d")
            _today_start, _today_end = local_day_utc_bounds()
            if _scope_all:
                brow = connection.execute("SELECT SUM(t.inbound_bytes + t.outbound_bytes) AS s FROM traffic_buckets t WHERE t.bucket_at >= ? AND t.bucket_at < ?", (_today_start, _today_end)).fetchone()
            else:
                brow = connection.execute("SELECT SUM(t.inbound_bytes + t.outbound_bytes) AS s FROM traffic_buckets t WHERE t.owner_id=? AND t.bucket_at >= ? AND t.bucket_at < ?", (user["id"], _today_start, _today_end)).fetchone()
            if brow and brow["s"]:
                today_total += int(brow["s"])
        except Exception:
            pass
        rules = visible_rules(connection, user, _scope_all)
        live = {
            int(row["rule_id"]): {
                "inbound_bps": float(row["inbound_bps"]),
                "outbound_bps": float(row["outbound_bps"]),
                "rx_bps": float(row["rx_bps"]),
                "tx_bps": float(row["tx_bps"]),
            }
            for row in connection.execute(
                "SELECT rule_id, inbound_bps, outbound_bps, rx_bps, tx_bps "
                "FROM rule_counter_state"
            ).fetchall()
        }
        connection_snapshot = cached_connection_snapshot()
        connections = connection_snapshot["ports"]
        rows = []
        with ThreadPoolExecutor(max_workers=min(16, max(1, len(rules)))) as executor:
            probes = list(
                executor.map(
                    lambda item: cached_probe(item["destination_ip"], int(item["destination_port"]))
                    if not item["paused_reason"]
                    else {"reachable": False, "latency_ms": None},
                    rules,
                )
            )
        totals_map = {
            (int(item["listen_port"]), int(item["owner_id"])): (int(item["inbound_bytes"]), int(item["outbound_bytes"]))
            for item in connection.execute("SELECT listen_port, owner_id, inbound_bytes, outbound_bytes FROM rule_totals")
        }
        for rule, reachability in zip(rules, probes):
            rule_total_in, rule_total_out = totals_map.get((int(rule["listen_port"]), int(rule["owner_id"])), (0, 0))
            rows.append({
                "id": rule["id"], "owner": rule["owner_name"], "listen_port": rule["listen_port"],
                "total_inbound_bytes": rule_total_in, "total_outbound_bytes": rule_total_out,
                "destination": f"{rule['destination_ip']}:{rule['destination_port']}",
                "reachable": reachability["reachable"], "latency_ms": reachability["latency_ms"],
                "inbound_bps": live.get(rule["id"], {}).get("inbound_bps", 0),
                "outbound_bps": live.get(rule["id"], {}).get("outbound_bps", 0),
                "rx_bps": live.get(rule["id"], {}).get("rx_bps", 0),
                "tx_bps": live.get(rule["id"], {}).get("tx_bps", 0),
                "connections": 0 if rule["paused_reason"] else connections.get(int(rule["listen_port"]), 0),
                "paused_reason": rule["paused_reason"], "paused_label": pause_label(rule["paused_reason"]),
                "note": rule["note"],
                "inbound_limit_mbps": rule["inbound_limit_mbps"], "outbound_limit_mbps": rule["outbound_limit_mbps"],
            })
        try:
            _agent_lat = {k: v["latency_ms"] for k, v in _agent_live.items()}
            _agent_conn = {k: int(v["conn_tcp"] or 0) + int(v["conn_udp"] or 0) for k, v in _agent_live.items()}
        except Exception:
            _agent_lat = {}
            _agent_conn = {}
        for _row, _rule in zip(rows, rules):
            _row["paused"] = bool(_rule["paused_reason"])
            _row["paused_reason"] = str(_rule["paused_reason"] or "")
            _row["paused_label"] = pause_label(_rule["paused_reason"])
            _key = (int(_rule["node_id"] or 0), int(_rule["listen_port"]))
            if int(_rule["node_id"] or 0) != 0:
                if _key in _agent_lat:
                    _row["latency_ms"] = _agent_lat[_key]
                    _row["reachable"] = _agent_lat[_key] is not None
                else:
                    _row["latency_ms"] = None
                    _row["reachable"] = False
                _row["connections"] = 0 if _rule["paused_reason"] else int(_agent_conn.get(_key, 0))
        if _scope_all:
            try:
                monthly_bytes = sum(monthly_usage(connection, _u) for _u in connection.execute("SELECT * FROM users ORDER BY id").fetchall())
            except Exception:
                monthly_bytes = monthly_usage(connection, user)
        else:
            monthly_bytes = monthly_usage(connection, user)
        monthly_bonus, monthly_packages = package_breakdown(connection, user, monthly_bytes)
        monthly_quota = int(user["monthly_quota_bytes"])
        if monthly_quota:
            monthly_quota += monthly_bonus
        current_hour = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
        previous_hour = current_hour - timedelta(hours=1)
        previous_params: list[Any] = [previous_hour.strftime(UTC_TIME_FORMAT), current_hour.strftime(UTC_TIME_FORMAT)]
        previous_owner_filter = ""
        if not _scope_all:
            previous_owner_filter = " AND owner_id=?"
            previous_params.append(user["id"])
        previous_usage = connection.execute(
            "SELECT COALESCE(SUM(inbound_bytes),0), COALESCE(SUM(outbound_bytes),0), "
            "COALESCE(SUM(rx_bytes),0), COALESCE(SUM(tx_bytes),0) "
            "FROM traffic_buckets WHERE bucket_at>=? AND bucket_at<?" + previous_owner_filter,
            previous_params,
        ).fetchone()
        _snap = user_overview_snapshot(connection, user)
        return jsonify({"rules": rows, "totals": {
            "inbound_bps": sum(float(row["inbound_bps"]) for row in rows),
            "outbound_bps": sum(float(row["outbound_bps"]) for row in rows),
            "rx_bps": sum(float(row["rx_bps"]) for row in rows),
            "tx_bps": sum(float(row["tx_bps"]) for row in rows),
            "connections": sum(int(row["connections"]) for row in rows),
            "agent_tcp_connections": agent_tcp,
            "agent_udp_connections": agent_udp,
            "agent_rx_bps": agent_rx,
            "agent_tx_bps": agent_tx,
            "today_bytes": today_total,
            "tcp_connections": sum(int(connection_snapshot["tcp_ports"].get(int(rule["listen_port"]), 0)) for rule in rules) + agent_tcp,
            "udp_connections": sum(int(connection_snapshot["udp_ports"].get(int(rule["listen_port"]), 0)) for rule in rules) + agent_udp,
            "rule_count": len(rows),
            "total_used_bytes": sum(int(row["total_inbound_bytes"]) + int(row["total_outbound_bytes"]) for row in rows),
            "previous_hour_inbound_bytes": int(previous_usage[0]),
            "previous_hour_outbound_bytes": int(previous_usage[1]),
            "previous_hour_rx_bytes": int(previous_usage[2]),
            "previous_hour_tx_bytes": int(previous_usage[3]),
            "monthly_bytes": monthly_bytes,
            "monthly_quota_bytes": monthly_quota,
            "monthly_bonus_bytes": monthly_bonus,
            "monthly_packages": _snap["packages"],
            "expires_at": format_expiry(user["expires_at"]),
            "monthly_reset": format_reset_schedule(int(user["monthly_reset_day"]), int(user["monthly_reset_minute"])),
            "available_bytes": _snap["available_bytes"], "available_label": _snap["available_label"],
            "lifetime_bytes": _snap["lifetime_bytes"], "lifetime_label": _snap["lifetime_label"],
            "remaining_bytes": _snap["remaining_bytes"], "remaining_label": _snap["remaining_label"],
            "cycle_total_bytes": _snap["cycle_total_bytes"], "cycle_total_label": _snap["cycle_total_label"],
            "used_percent": _snap["used_percent"], "used_percent_text": _snap["used_percent_text"],
            "package_count": _snap["package_count"], "max_rules": _snap["max_rules"],
            "rule_left": _snap["rule_left"], "rule_percent": _snap["rule_percent"],
            "ov_rule_count": _snap["rule_count"], "user_expires_label": _snap["user_expires_label"],
            "days_left": _snap["days_left"], "monthly_packages": _snap["packages"], "other_packages": _snap["other_packages"],
        }, "sampled_at": now()})

    @app.get("/admin/analytics/<kind>")
    @admin_required
    def admin_analytics(kind: str) -> str:
        if kind not in {"bandwidth", "traffic", "connections"}:
            abort(404)
        return render_template("analytics.html", **page_context(kind=kind, scope_all=True))

    @app.get("/analytics/<kind>")
    @login_required
    def analytics(kind: str) -> str:
        if kind not in {"bandwidth", "traffic", "connections"}:
            abort(404)
        return render_template("analytics.html", **page_context(kind=kind))

    @app.get("/api/history")
    @login_required
    def history_api() -> Any:
        user = current_user()
        kind = request.args.get("kind", "traffic")
        allowed_ranges = {"bandwidth": {1, 7, 30, 60}, "traffic": {1, 7, 30, 60}}
        if kind not in allowed_ranges:
            abort(400)
        try:
            days = int(request.args.get("days", "1"))
        except ValueError:
            days = 1
        if days not in allowed_ranges[kind]:
            abort(400)
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        cutoff_text = cutoff.strftime(UTC_TIME_FORMAT)
        params: list[Any] = [cutoff_text]
        owner_filter = ""
        if not (str(user["role"]) == "admin" and request.args.get("scope") == "all"):
            owner_filter = " AND t.owner_id=?"
            params.append(user["id"])
        period_sql = (
            "substr(t.bucket_at,1,16)" if kind == "bandwidth" and days == 1 else
            "substr(t.bucket_at,1,13) || ':00'" if days <= 7 else
            "substr(t.bucket_at,1,10)"
        )
        if kind == "bandwidth":
            _raw_fallback = "t.raw_inbound_bytes = 0 AND t.raw_outbound_bytes = 0 AND (t.inbound_bytes <> 0 OR t.outbound_bytes <> 0)"
            inbound_expr = "SUM(CASE WHEN " + _raw_fallback + " THEN t.inbound_bytes ELSE t.raw_inbound_bytes END)"
            outbound_expr = "SUM(CASE WHEN " + _raw_fallback + " THEN t.outbound_bytes ELSE t.raw_outbound_bytes END)"
        else:
            inbound_expr = "SUM(t.inbound_bytes)"
            outbound_expr = "SUM(t.outbound_bytes)"
        rows = get_db().execute(
            f"""SELECT {period_sql} AS period, {inbound_expr} AS inbound,
                       {outbound_expr} AS outbound,
                       {inbound_expr} AS rx, {outbound_expr} AS tx
                FROM traffic_buckets t WHERE t.bucket_at>=?""" + owner_filter + " GROUP BY period ORDER BY period",
            params,
        ).fetchall()
        interval_seconds = 300 if kind == "bandwidth" and days == 1 else 3600 if days <= 7 else 86400
        return jsonify({"kind": kind, "days": days, "interval_seconds": interval_seconds, "points": [dict(row) for row in rows]})

    @app.route("/profile", methods=["GET", "POST"])
    @login_required
    def profile() -> str | Any:
        if request.method == "POST":
            require_csrf()
            user = current_user()
            try:
                username = validate_username(request.form.get("username", ""))
                email = validate_email(request.form.get("email", ""))
                avatar = request.files.get("avatar")
                avatar_filename = user["avatar_filename"]
                new_avatar_path: Path | None = None
                old_avatar_path: Path | None = None
                if avatar and avatar.filename:
                    payload = avatar.read(MAX_AVATAR_BYTES + 1)
                    if len(payload) > MAX_AVATAR_BYTES:
                        raise ValueError("头像文件必须小于 5 MiB。")
                    extension = image_extension(payload)
                    upload_dir = Path(app.config["UPLOAD_DIR"])
                    upload_dir.mkdir(parents=True, exist_ok=True)
                    os.chmod(upload_dir, 0o700)
                    avatar_filename = f"{user['id']}-{secrets.token_hex(12)}.{extension}"
                    new_avatar_path = upload_dir / avatar_filename
                    new_avatar_path.write_bytes(payload)
                    os.chmod(new_avatar_path, 0o600)
                    if user["avatar_filename"]:
                        old_avatar_path = upload_dir / user["avatar_filename"]
                connection = get_db()
                try:
                    if account_identifier_conflicts(connection, username, email, int(user["id"])):
                        raise ValueError("用户名或邮箱与现有账户标识冲突。")
                    connection.execute("UPDATE users SET username=?, email=?, avatar_filename=? WHERE id=?", (username, email, avatar_filename, user["id"]))
                    add_audit("profile_update", user["identity_id"], f"username={user['username']}->{username}; email={user['email'] or ''}->{email}; avatar={bool(avatar_filename)}")
                    connection.commit()
                except Exception:
                    connection.rollback()
                    if new_avatar_path:
                        new_avatar_path.unlink(missing_ok=True)
                    raise
                if old_avatar_path:
                    old_avatar_path.unlink(missing_ok=True)
                flash("个人资料已更新。", "success")
            except (ValueError, sqlite3.IntegrityError) as exc:
                flash("用户名或邮箱已被使用。" if isinstance(exc, sqlite3.IntegrityError) else str(exc), "error")
            return redirect(url_for("profile"))
        return render_template("profile.html", **page_context())

    @app.post("/profile/password")
    @login_required
    def profile_password() -> Any:
        require_csrf()
        user = current_user()
        record = get_db().execute("SELECT password_hash FROM users WHERE id = ?", (user["id"],)).fetchone()
        if not check_password_hash(record["password_hash"], request.form.get("current_password", "")):
            flash("当前密码不正确。", "error")
        else:
            try:
                password = validate_password(request.form.get("new_password", ""))
                connection = get_db()
                connection.execute(
                    "UPDATE users SET password_hash = ?, session_version = session_version + 1 WHERE id = ?",
                    (generate_password_hash(password), user["id"]),
                )
                add_audit("password_change", user["identity_id"], f"username={user['username']}; 用户修改自己的密码")
                connection.commit()
                session["session_version"] = int(user["session_version"]) + 1
                flash("密码已更新。", "success")
            except ValueError as exc:
                flash(str(exc), "error")
        return redirect(url_for("profile"))

    @app.get("/uploads/avatars/<path:filename>")
    @login_required
    def avatar_upload(filename: str) -> Any:
        return send_from_directory(app.config["UPLOAD_DIR"], filename, conditional=True)

    return app


def row_to_rule(row: sqlite3.Row) -> ForwardRule:
    return ForwardRule(
        id=int(row["id"]),
        listen_port=int(row["listen_port"]),
        destination_ip=str(row["destination_ip"]),
        destination_port=int(row["destination_port"]),
        owner_id=int(row["owner_id"]),
        inbound_limit_mbps=int(row["inbound_limit_mbps"]),
        outbound_limit_mbps=int(row["outbound_limit_mbps"]),
        protocol=(str(row["protocol"]) if "protocol" in row.keys() else "both"),
    )


app = create_app()
