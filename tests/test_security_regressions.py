import hashlib
import json
import os
import re
import sqlite3
import struct
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

# The bootstrap administrator is a test fixture, so pin it instead of using
# setdefault: an ambient PANEL_ADMIN_PASSWORD (CI injects one) would otherwise
# change the password every login below uses.
os.environ["PANEL_ADMIN_USERNAME"] = "admin"
os.environ["PANEL_ADMIN_PASSWORD"] = "PreviewOnly!2026"
os.environ.setdefault("PANEL_SECRET_KEY", "test-secret")
# Importing app runs the module-level create_app(), which would otherwise
# start the 2-second policy scheduler threads for the whole test process.
os.environ.setdefault("PANEL_POLICY_SCHEDULER", "0")
os.environ.setdefault("PANEL_DATA_DIR", tempfile.mkdtemp(prefix="security-import-"))

from app import (
    AGENT_VERSION,
    create_app,
    desired_pause_reason,
    desired_rule_pause_reason,
    human_bytes,
    measured_monthly_usage,
    monthly_cycle_end,
    monthly_cycle_start,
    monthly_usage,
    now,
    package_breakdown,
    reconcile_rule_state,
    validate_rule_note,
)
from monitoring import TrafficMonitor
from nft_manager import NftOperationError
from werkzeug.security import generate_password_hash


def csrf_token(response):
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.get_data(as_text=True))
    if not match:
        raise AssertionError("missing CSRF token")
    return match.group(1)


class SecurityRegressionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        data_dir = Path(self.tmp.name) / "data"
        self.web = create_app({
            "TESTING": True,
            "DATA_DIR": str(data_dir),
            "DATABASE": str(data_dir / "panel.db"),
            "FORWARD_CONFIG": str(Path(self.tmp.name) / "port-forward.conf"),
            "MAIN_CONFIG": str(Path(self.tmp.name) / "nftables.conf"),
            "SYSCTL_CONFIG": str(Path(self.tmp.name) / "sysctl.conf"),
        })
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            connection.execute(
                "INSERT INTO users(identity_id, username, email, password_hash, role, active, created_at) VALUES (?, ?, ?, ?, 'user', 1, ?)",
                ("A1B2C3D4", "member", "member@example.com", generate_password_hash("MemberPass!2026"), "2026-01-01 00:00:00 UTC"),
            )
            connection.commit()
        finally:
            connection.close()

    def login(self, client, identifier, password):
        token = csrf_token(client.get("/login"))
        return client.post("/login", data={"csrf_token": token, "identifier": identifier, "password": password})

    def test_password_change_revokes_other_sessions(self):
        first = self.web.test_client()
        second = self.web.test_client()
        self.assertEqual(self.login(first, "member", "MemberPass!2026").status_code, 302)
        self.assertEqual(self.login(second, "member", "MemberPass!2026").status_code, 302)
        token = csrf_token(first.get("/profile"))
        response = first.post("/profile/password", data={
            "csrf_token": token,
            "current_password": "MemberPass!2026",
            "new_password": "MemberPass!2027",
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(first.get("/profile").status_code, 200)
        self.assertEqual(second.get("/profile").status_code, 302)

    def test_disabled_account_is_a_pause_reason(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            user = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            connection.execute("UPDATE users SET active=0 WHERE id=?", (user["id"],))
            connection.commit()
            user = connection.execute("SELECT * FROM users WHERE id=?", (user["id"],)).fetchone()
            self.assertEqual(desired_pause_reason(user, 0), "disabled")
        finally:
            connection.close()

    def test_ambiguous_historical_identifier_is_rejected(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            connection.execute(
                "INSERT INTO users(identity_id, username, email, password_hash, role, active, created_at) VALUES (?, ?, ?, ?, 'user', 1, ?)",
                ("B5C6D7E8", "member@example.com", "legacy@example.com", generate_password_hash("LegacyPass!2026"), "2026-01-01 00:00:00 UTC"),
            )
            connection.commit()
        finally:
            connection.close()
        client = self.web.test_client()
        response = self.login(client, "member@example.com", "MemberPass!2026")
        self.assertEqual(response.status_code, 200)
        self.assertIn("用户名/邮箱或密码错误", response.get_data(as_text=True))
        self.assertEqual(client.get("/profile").status_code, 302)

    def test_security_headers_are_present(self):
        response = self.web.test_client().get("/login", base_url="https://panel.example.test")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("object-src 'none'", response.headers["Content-Security-Policy"])
        self.assertIn("max-age=31536000", response.headers["Strict-Transport-Security"])
        self.assertIn("camera=()", response.headers["Permissions-Policy"])

    def test_health_endpoint_is_unauthenticated_and_reports_ok(self):
        response = self.web.test_client().get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json(), {"status": "ok"})

    def test_toggle_reconciles_rules_immediately(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        with patch("app.reconcile_rule_state") as reconcile:
            response = admin.post(f"/users/{member_id}/toggle", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        reconcile.assert_called_once_with(self.web, force_apply=True)

    def test_toggle_rolls_back_account_state_when_rule_reload_fails(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        from nft_manager import NftOperationError
        with patch(
            "app.reconcile_rule_state",
            side_effect=[NftOperationError("reload failed"), None],
        ):
            response = admin.post(f"/users/{member_id}/toggle", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute("SELECT active FROM users WHERE id=?", (member_id,)).fetchone()[0],
                1,
            )
        finally:
            connection.close()

    def test_rule_note_validation(self):
        self.assertEqual(validate_rule_note("  香港入口  "), "香港入口")
        self.assertEqual(validate_rule_note("🇨🇳 中国入口 🚀"), "🇨🇳 中国入口 🚀")
        with self.assertRaises(ValueError):
            validate_rule_note("x" * 81)
        with self.assertRaises(ValueError):
            validate_rule_note("第一行" + chr(10) + "第二行")

    def test_rule_note_column_is_initialized(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            columns = {row[1] for row in connection.execute("PRAGMA table_info(forward_rules)")}
            self.assertIn("note", columns)
        finally:
            connection.close()

    def test_rule_delete_requires_explicit_confirmation(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        token = csrf_token(admin.get("/"))
        response = admin.post("/rules/999/delete", data={"csrf_token": token})
        self.assertEqual(response.status_code, 400)

    def test_deleting_rule_keeps_monthly_traffic_history(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10115, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.execute(
                """INSERT INTO traffic_buckets
                   (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                   VALUES (?, ?, ?, 1024, 2048)""",
                (rule_id, member_id, now()),
            )
            connection.commit()
        finally:
            connection.close()

        token = csrf_token(admin.get("/"))
        with (
            patch("app.NftManager.apply_rules"),
            patch("app.NftManager.firewall_close", return_value=[]),
            patch("app.TrafficMonitor.sample", return_value={}),
        ):
            response = admin.post(
                f"/rules/{rule_id}/delete",
                data={"csrf_token": token, "confirm_delete": "1"},
            )
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT inbound_bytes, outbound_bytes FROM traffic_buckets WHERE rule_id=?",
                    (rule_id,),
                ).fetchone(),
                (1024, 2048),
            )
        finally:
            connection.close()

    def test_startup_migrates_legacy_cascading_traffic_history(self):
        data_dir = Path(self.tmp.name) / "legacy-data"
        config = {
            "TESTING": True,
            "DATA_DIR": str(data_dir),
            "DATABASE": str(data_dir / "panel.db"),
            "FORWARD_CONFIG": str(Path(self.tmp.name) / "legacy-forward.conf"),
            "MAIN_CONFIG": str(Path(self.tmp.name) / "legacy-nftables.conf"),
            "SYSCTL_CONFIG": str(Path(self.tmp.name) / "legacy-sysctl.conf"),
        }
        create_app(config)
        connection = sqlite3.connect(config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10117, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (admin_id,),
            )
            rule_id = cursor.lastrowid
            connection.execute(
                """INSERT INTO traffic_buckets
                   (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                   VALUES (?, ?, ?, 10, 20)""",
                (rule_id, admin_id, now()),
            )
            connection.commit()
            connection.execute("PRAGMA foreign_keys=OFF")
            connection.executescript(
                """
                ALTER TABLE traffic_buckets RENAME TO traffic_buckets_current;
                CREATE TABLE traffic_buckets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id INTEGER NOT NULL REFERENCES forward_rules(id) ON DELETE CASCADE,
                    owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    bucket_at TEXT NOT NULL,
                    inbound_bytes INTEGER NOT NULL DEFAULT 0,
                    outbound_bytes INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(rule_id, bucket_at)
                );
                INSERT INTO traffic_buckets
                    (id, rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                SELECT id, rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes
                FROM traffic_buckets_current;
                DROP TABLE traffic_buckets_current;
                """
            )
            connection.commit()
        finally:
            connection.close()

        create_app(config)
        connection = sqlite3.connect(config["DATABASE"])
        try:
            self.assertFalse(
                any(
                    row[2] == "forward_rules"
                    for row in connection.execute("PRAGMA foreign_key_list(traffic_buckets)")
                )
            )
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute("DELETE FROM forward_rules WHERE id=?", (rule_id,))
            connection.commit()
            self.assertEqual(
                connection.execute(
                    "SELECT inbound_bytes, outbound_bytes FROM traffic_buckets WHERE rule_id=?",
                    (rule_id,),
                ).fetchone(),
                (10, 20),
            )
        finally:
            connection.close()

    def test_owner_transfer_within_same_bucket_does_not_reassign_old_traffic(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    paused_reason, created_at)
                   VALUES (10118, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.commit()
            member_rule = connection.execute(
                "SELECT * FROM forward_rules WHERE id=?",
                (rule_id,),
            ).fetchone()

            manager = MagicMock()
            manager.traffic_counters.side_effect = [
                {10118: {"inbound": 100, "outbound": 200}},
                {10118: {"inbound": 300, "outbound": 500}},
                {10118: {"inbound": 450, "outbound": 750}},
            ]
            monitor = TrafficMonitor(manager)
            first = datetime(2026, 7, 27, 12, 1, tzinfo=timezone.utc)
            with patch("monitoring.utc_now", return_value=first):
                monitor.sample(connection, [member_rule])
            with patch("monitoring.utc_now", return_value=first + timedelta(minutes=1)):
                monitor.sample(connection, [member_rule])

            connection.execute(
                "UPDATE forward_rules SET owner_id=? WHERE id=?",
                (admin_id, rule_id),
            )
            connection.commit()
            admin_rule = connection.execute(
                "SELECT * FROM forward_rules WHERE id=?",
                (rule_id,),
            ).fetchone()
            with patch("monitoring.utc_now", return_value=first + timedelta(minutes=2)):
                monitor.sample(connection, [admin_rule])

            history = connection.execute(
                """SELECT owner_id, inbound_bytes, outbound_bytes
                   FROM traffic_buckets WHERE rule_id=? ORDER BY owner_id""",
                (rule_id,),
            ).fetchall()
            self.assertEqual(
                [tuple(row) for row in history],
                sorted([
                    (member_id, 200, 300),
                    (admin_id, 150, 250),
                ]),
            )
        finally:
            connection.close()

    def test_subsecond_sample_accumulates_bytes_and_advances_counter_baseline(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        first = datetime(2026, 7, 27, 12, 1, tzinfo=timezone.utc)
        sampled = first + timedelta(milliseconds=500)
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    paused_reason, created_at)
                   VALUES (10119, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.execute(
                """INSERT INTO rule_counter_state
                   (rule_id, inbound_bytes, outbound_bytes, sampled_at,
                    inbound_bps, outbound_bps)
                   VALUES (?, 1000, 2000, ?, 321.5, 654.5)""",
                (rule_id, first.strftime("%Y-%m-%d %H:%M:%S.%f UTC")),
            )
            connection.commit()
            rule = connection.execute(
                "SELECT * FROM forward_rules WHERE id=?",
                (rule_id,),
            ).fetchone()

            manager = MagicMock()
            manager.traffic_counters.return_value = {
                10119: {"inbound": 1100, "outbound": 2200}
            }
            with patch("monitoring.utc_now", return_value=sampled):
                result = TrafficMonitor(manager).sample(connection, [rule])

            self.assertEqual(
                result[rule_id],
                {
                    "inbound_bps": 321.5,
                    "outbound_bps": 654.5,
                    "rx_bps": 0.0,
                    "tx_bps": 0.0,
                },
            )
            state = connection.execute(
                """SELECT inbound_bytes, outbound_bytes, sampled_at,
                          inbound_bps, outbound_bps
                   FROM rule_counter_state WHERE rule_id=?""",
                (rule_id,),
            ).fetchone()
            self.assertEqual(
                tuple(state),
                (
                    1100,
                    2200,
                    sampled.strftime("%Y-%m-%d %H:%M:%S.%f UTC"),
                    321.5,
                    654.5,
                ),
            )
            bucket = connection.execute(
                """SELECT owner_id, inbound_bytes, outbound_bytes
                   FROM traffic_buckets WHERE rule_id=?""",
                (rule_id,),
            ).fetchone()
            self.assertEqual(tuple(bucket), (member_id, 100, 200))
        finally:
            connection.close()

    def test_startup_migrates_legacy_traffic_unique_key_to_owner_dimension(self):
        # Keep this fixture inside the 60-day retention window: init_schema now
        # prunes older buckets at startup, so an old literal would be gone before
        # the migration assertions could look at it.
        stamp = now()
        data_dir = Path(self.tmp.name) / "legacy-owner-buckets"
        config = {
            "TESTING": True,
            "DATA_DIR": str(data_dir),
            "DATABASE": str(data_dir / "panel.db"),
            "FORWARD_CONFIG": str(Path(self.tmp.name) / "owner-forward.conf"),
            "MAIN_CONFIG": str(Path(self.tmp.name) / "owner-nftables.conf"),
            "SYSCTL_CONFIG": str(Path(self.tmp.name) / "owner-sysctl.conf"),
        }
        create_app(config)
        connection = sqlite3.connect(config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            connection.execute(
                """INSERT INTO users
                   (identity_id, username, email, password_hash, role, active, created_at)
                   VALUES ('F1E2D3C4', 'legacy-member', 'legacy-member@example.com', ?, 'user', 1, ?)""",
                (generate_password_hash("LegacyMember!2026"), now()),
            )
            member_id = connection.execute(
                "SELECT id FROM users WHERE username='legacy-member'"
            ).fetchone()[0]
            connection.execute("DROP TABLE traffic_buckets")
            connection.execute(
                """CREATE TABLE traffic_buckets (
                       id INTEGER PRIMARY KEY AUTOINCREMENT,
                       rule_id INTEGER NOT NULL,
                       owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                       bucket_at TEXT NOT NULL,
                       inbound_bytes INTEGER NOT NULL DEFAULT 0,
                       outbound_bytes INTEGER NOT NULL DEFAULT 0,
                       UNIQUE(rule_id, bucket_at)
                   )"""
            )
            connection.execute(
                """INSERT INTO traffic_buckets
                   (id, rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                   VALUES (7, 99, ?, ?, 123, 456)""",
                (admin_id, stamp),
            )
            connection.commit()
        finally:
            connection.close()

        create_app(config)
        connection = sqlite3.connect(config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute(
                    """SELECT rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes
                       FROM traffic_buckets"""
                ).fetchone(),
                (99, admin_id, stamp, 123, 456),
            )
            unique_keys = {
                tuple(
                    column[2]
                    for column in connection.execute(
                        f"PRAGMA index_info('{index_row[1]}')"
                    ).fetchall()
                )
                for index_row in connection.execute("PRAGMA index_list(traffic_buckets)").fetchall()
                if index_row[2]
            }
            self.assertIn(("rule_id", "owner_id", "bucket_at"), unique_keys)
            self.assertNotIn(("rule_id", "bucket_at"), unique_keys)
            connection.execute(
                """INSERT INTO traffic_buckets
                   (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                   VALUES (99, ?, ?, 10, 20)""",
                (member_id, stamp),
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    """INSERT INTO traffic_buckets
                       (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                       VALUES (99, ?, ?, 1, 2)""",
                    (member_id, stamp),
                )
            self.assertEqual(
                connection.execute("PRAGMA integrity_check").fetchone()[0],
                "ok",
            )
            self.assertFalse(
                any(
                    row[2] == "forward_rules"
                    for row in connection.execute("PRAGMA foreign_key_list(traffic_buckets)")
                )
            )
        finally:
            connection.close()

    def test_invalid_policy_numbers_do_not_return_500(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        for quota in ("nan", "inf", "1e9999"):
            response = admin.post(f"/users/{member_id}/policy", data={
                "csrf_token": token, "max_rules": "10", "port_min": "1024", "port_max": "65535",
                "default_inbound_mbps": "0", "default_outbound_mbps": "0",
                "monthly_quota_gib": quota, "monthly_reset_day": "1", "monthly_reset_time": "00:00",
                "entry_address": "",
            })
            self.assertEqual(response.status_code, 302)

    def test_policy_database_is_restored_when_nft_reload_fails(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            before = connection.execute("SELECT max_rules, default_inbound_mbps FROM users WHERE id=?", (member_id,)).fetchone()
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        from nft_manager import NftOperationError
        with patch("app.reconcile_rule_state", side_effect=[NftOperationError("reload failed"), None]):
            response = admin.post(f"/users/{member_id}/policy", data={
                "csrf_token": token, "max_rules": "99", "port_min": "1024", "port_max": "65535",
                "default_inbound_mbps": "100", "default_outbound_mbps": "50",
                "monthly_quota_gib": "20", "monthly_reset_day": "1", "monthly_reset_time": "00:00",
                "entry_address": "203.0.113.10",
            })
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            after = connection.execute("SELECT max_rules, default_inbound_mbps FROM users WHERE id=?", (member_id,)).fetchone()
            self.assertEqual(after, before)
        finally:
            connection.close()

    def test_policy_rollback_preserves_concurrent_rule_changes_and_updates_new_defaults(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                """UPDATE users SET default_inbound_mbps=5, default_outbound_mbps=6
                   WHERE id=?""",
                (member_id,),
            )
            transferred_id = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    inbound_limit_mbps, outbound_limit_mbps, uses_owner_defaults,
                    paused_reason, created_at)
                   VALUES (10123, '8.8.8.8', 443, ?, 5, 6, 1, '', ?)""",
                (member_id, now()),
            ).lastrowid
            customized_id = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    inbound_limit_mbps, outbound_limit_mbps, uses_owner_defaults,
                    paused_reason, created_at)
                   VALUES (10124, '8.8.4.4', 443, ?, 5, 6, 1, '', ?)""",
                (member_id, now()),
            ).lastrowid
            connection.commit()
        finally:
            connection.close()

        reconcile_calls = 0

        def fail_after_concurrent_rule_changes(*_args, **_kwargs):
            nonlocal reconcile_calls
            reconcile_calls += 1
            if reconcile_calls > 1:
                return False
            concurrent = sqlite3.connect(self.web.config["DATABASE"])
            try:
                concurrent.execute(
                    """UPDATE forward_rules
                       SET owner_id=?, inbound_limit_mbps=701, outbound_limit_mbps=702
                       WHERE id=?""",
                    (admin_id, transferred_id),
                )
                concurrent.execute(
                    """UPDATE forward_rules
                       SET uses_owner_defaults=0,
                           inbound_limit_mbps=801, outbound_limit_mbps=802
                       WHERE id=?""",
                    (customized_id,),
                )
                concurrent.execute(
                    """INSERT INTO forward_rules
                       (listen_port, destination_ip, destination_port, owner_id,
                        inbound_limit_mbps, outbound_limit_mbps, uses_owner_defaults,
                        paused_reason, created_at)
                       VALUES (10125, '1.1.1.1', 443, ?, 100, 50, 1, '', ?)""",
                    (member_id, now()),
                )
                concurrent.commit()
            finally:
                concurrent.close()
            raise NftOperationError("reload failed")

        token = csrf_token(admin.get("/users"))
        with (
            patch("app.TrafficMonitor.sample", return_value={}),
            patch(
                "app.reconcile_rule_state",
                side_effect=fail_after_concurrent_rule_changes,
            ),
        ):
            response = admin.post(f"/users/{member_id}/policy", data={
                "csrf_token": token,
                "max_rules": "10",
                "port_min": "1024",
                "port_max": "65535",
                "default_inbound_mbps": "100",
                "default_outbound_mbps": "50",
                "monthly_quota_gib": "0",
                "monthly_reset_day": "1",
                "monthly_reset_time": "00:00",
                "entry_address": "",
            })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(reconcile_calls, 2)

        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute(
                    """SELECT owner_id, inbound_limit_mbps, outbound_limit_mbps
                       FROM forward_rules WHERE id=?""",
                    (transferred_id,),
                ).fetchone(),
                (admin_id, 701, 702),
            )
            self.assertEqual(
                connection.execute(
                    """SELECT uses_owner_defaults, inbound_limit_mbps, outbound_limit_mbps
                       FROM forward_rules WHERE id=?""",
                    (customized_id,),
                ).fetchone(),
                (0, 801, 802),
            )
            self.assertEqual(
                connection.execute(
                    """SELECT inbound_limit_mbps, outbound_limit_mbps
                       FROM forward_rules WHERE listen_port=10125"""
                ).fetchone(),
                (5, 6),
            )
            self.assertEqual(
                connection.execute(
                    """SELECT default_inbound_mbps, default_outbound_mbps
                       FROM users WHERE id=?""",
                    (member_id,),
                ).fetchone(),
                (5, 6),
            )
        finally:
            connection.close()

    def test_admin_can_set_used_traffic_and_overview_reports_it(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10116, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))

        def settle_pending_traffic(connection, _rules):
            connection.execute(
                """INSERT INTO traffic_buckets
                   (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                   VALUES (?, ?, ?, ?, 0)""",
                (rule_id, member_id, now(), int(0.5 * 1024 ** 3)),
            )
            connection.commit()
            return {}

        with (
            patch("app.TrafficMonitor.sample", side_effect=settle_pending_traffic),
            patch("app.reconcile_rule_state"),
        ):
            response = admin.post(f"/users/{member_id}/policy", data={
                "csrf_token": token,
                "max_rules": "10",
                "port_min": "1024",
                "port_max": "65535",
                "default_inbound_mbps": "0",
                "default_outbound_mbps": "0",
                "monthly_quota_gib": "100",
                "used_traffic_gib": "6.75",
                "monthly_reset_day": "1",
                "monthly_reset_time": "00:00",
                "entry_address": "",
            })
        self.assertEqual(response.status_code, 302)

        member = self.web.test_client()
        self.assertEqual(self.login(member, "member", "MemberPass!2026").status_code, 302)
        with patch(
            "app.cached_connection_snapshot",
            return_value={"ports": {}, "tcp_ports": {}, "udp_ports": {}},
        ):
            overview = member.get("/api/overview")
        self.assertEqual(overview.status_code, 200)
        self.assertEqual(overview.get_json()["totals"]["monthly_bytes"], int(6.75 * 1024 ** 3))

    def test_policy_default_limits_only_update_rules_using_owner_defaults(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.executemany(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    inbound_limit_mbps, outbound_limit_mbps, uses_owner_defaults,
                    paused_reason, created_at)
                   VALUES (?, '8.8.8.8', 443, ?, ?, ?, ?, '', '2026-01-01 00:00:00 UTC')""",
                [
                    (10120, member_id, 10, 20, 1),
                    (10121, member_id, 30, 40, 0),
                ],
            )
            connection.commit()
        finally:
            connection.close()

        token = csrf_token(admin.get("/users"))
        with (
            patch("app.TrafficMonitor.sample", return_value={}),
            patch("app.reconcile_rule_state"),
        ):
            response = admin.post(f"/users/{member_id}/policy", data={
                "csrf_token": token,
                "max_rules": "10",
                "port_min": "1024",
                "port_max": "65535",
                "default_inbound_mbps": "100",
                "default_outbound_mbps": "50",
                "monthly_quota_gib": "0",
                "monthly_reset_day": "1",
                "monthly_reset_time": "00:00",
                "entry_address": "",
            })
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            limits = connection.execute(
                "SELECT listen_port, inbound_limit_mbps, outbound_limit_mbps "
                "FROM forward_rules ORDER BY listen_port"
            ).fetchall()
            self.assertEqual(limits, [(10120, 100, 50), (10121, 30, 40)])
        finally:
            connection.close()

    def test_shrinking_port_range_marks_existing_rule_out_of_range(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    paused_reason, created_at)
                   VALUES (12000, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member["id"],),
            )
            connection.commit()
            rule = connection.execute("SELECT * FROM forward_rules WHERE id=?", (cursor.lastrowid,)).fetchone()
            shrunken_policy = dict(member)
            shrunken_policy["port_min"] = 1024
            shrunken_policy["port_max"] = 11000
            self.assertEqual(desired_rule_pause_reason(rule, shrunken_policy, 0), "port_range")
        finally:
            connection.close()

    def test_first_sample_after_nft_apply_counts_from_new_baseline(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        sampled_at = datetime.now(timezone.utc).replace(microsecond=0)
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id,
                    paused_reason, created_at)
                   VALUES (10122, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.execute(
                """INSERT INTO rule_counter_state
                   (rule_id, inbound_bytes, outbound_bytes, sampled_at, inbound_bps, outbound_bps)
                   VALUES (?, 1000, 2000, ?, 0, 0)""",
                (
                    rule_id,
                    (sampled_at - timedelta(seconds=2)).strftime(
                        "%Y-%m-%d %H:%M:%S.%f UTC"
                    ),
                ),
            )
            connection.commit()
        finally:
            connection.close()

        pre_apply = {10122: {"inbound": 1500, "outbound": 2700}}
        post_apply_baseline = {10122: {"inbound": 0, "outbound": 0}}
        with (
            patch("monitoring.utc_now", return_value=sampled_at),
            patch(
                "app.NftManager.traffic_counters",
                side_effect=[pre_apply, post_apply_baseline],
            ),
            patch("app.NftManager.apply_rules"),
            patch("app.NftManager.firewall_open", return_value=[]),
        ):
            reconcile_rule_state(self.web, at=sampled_at, force_apply=True)

        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            rule = connection.execute(
                "SELECT * FROM forward_rules WHERE id=?",
                (rule_id,),
            ).fetchone()
            later_manager = MagicMock()
            later_manager.traffic_counters.return_value = {
                10122: {"inbound": 100, "outbound": 200}
            }
            with patch(
                "monitoring.utc_now",
                return_value=sampled_at + timedelta(seconds=2),
            ):
                TrafficMonitor(later_manager).sample(connection, [rule])
            totals = connection.execute(
                """SELECT COALESCE(SUM(inbound_bytes), 0),
                          COALESCE(SUM(outbound_bytes), 0)
                   FROM traffic_buckets WHERE rule_id=?""",
                (rule_id,),
            ).fetchone()
            self.assertEqual(tuple(totals), (600, 900))
        finally:
            connection.close()

    def test_reconcile_calculates_quota_with_owner_id_and_closes_firewall(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute("UPDATE users SET monthly_quota_bytes=100 WHERE id=?", (member_id,))
            for port in (10140, 10141):
                connection.execute(
                    """INSERT INTO forward_rules
                       (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                       VALUES (?, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                    (port, admin_id),
                )
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10142, '1.1.1.1', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            self.assertNotEqual(rule_id, member_id)
            connection.execute(
                """INSERT INTO traffic_buckets
                   (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes)
                   VALUES (?, ?, ?, 150, 0)""",
                (rule_id, member_id, now()),
            )
            connection.commit()
        finally:
            connection.close()

        with (
            patch("app.TrafficMonitor.sample", return_value={}),
            patch("app.NftManager") as manager_class,
        ):
            manager = manager_class.return_value
            manager.firewall_open.return_value = []
            manager.firewall_close.return_value = []
            self.assertTrue(reconcile_rule_state(self.web))

        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            reason = connection.execute(
                "SELECT paused_reason FROM forward_rules WHERE id=?",
                (rule_id,),
            ).fetchone()[0]
            self.assertEqual(reason, "quota")
        finally:
            connection.close()
        manager.firewall_close.assert_called_once()
        self.assertEqual(manager.firewall_close.call_args.args[0].id, rule_id)

    def test_reconcile_closes_existing_rule_after_port_range_shrinks(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute("UPDATE users SET port_min=1024, port_max=11000 WHERE id=?", (member_id,))
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (12000, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.commit()
        finally:
            connection.close()

        with (
            patch("app.TrafficMonitor.sample", return_value={}),
            patch("app.NftManager") as manager_class,
        ):
            manager = manager_class.return_value
            manager.firewall_open.return_value = []
            manager.firewall_close.return_value = []
            self.assertTrue(reconcile_rule_state(self.web))

        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            reason = connection.execute(
                "SELECT paused_reason FROM forward_rules WHERE id=?",
                (rule_id,),
            ).fetchone()[0]
            self.assertEqual(reason, "port_range")
        finally:
            connection.close()
        manager.firewall_close.assert_called_once()
        self.assertEqual(manager.firewall_close.call_args.args[0].id, rule_id)

    def test_reconcile_retries_firewall_without_reloading_nft_table(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10143, '8.8.8.8', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            )
            rule_id = cursor.lastrowid
            connection.execute(
                """INSERT INTO firewall_retry_jobs
                   (operation, rule_id, listen_port, destination_ip, destination_port,
                    remove_listen_port, attempts, last_error, created_at)
                   VALUES ('open', ?, 10143, '8.8.8.8', 443, 1, 1, 'failed',
                           '2026-01-01 00:00:00 UTC')""",
                (rule_id,),
            )
            connection.commit()
        finally:
            connection.close()

        with (
            patch("app.TrafficMonitor.sample", return_value={}),
            patch("app.NftManager") as manager_class,
        ):
            manager = manager_class.return_value
            manager.firewall_open.return_value = []
            self.assertTrue(reconcile_rule_state(self.web))
            manager.apply_rules.assert_not_called()

        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM firewall_retry_jobs").fetchone()[0],
                0,
            )
        finally:
            connection.close()

    def test_admin_overview_uses_own_monthly_quota(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            connection.execute("UPDATE users SET monthly_quota_bytes=? WHERE username='admin'", (100 * 1024 ** 3,))
            connection.commit()
        finally:
            connection.close()
        with patch(
            "app.cached_connection_snapshot",
            return_value={"ports": {}, "tcp_ports": {}, "udp_ports": {}},
        ):
            response = admin.get("/api/overview")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["totals"]["monthly_quota_bytes"], 100 * 1024 ** 3)

    def test_history_uses_requested_archive_interval(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        for kind, days, seconds in (("bandwidth", 1, 300), ("bandwidth", 7, 3600), ("bandwidth", 30, 86400), ("traffic", 1, 3600)):
            response = admin.get(f"/api/history?kind={kind}&days={days}")
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.get_json()["interval_seconds"], seconds)
        r60 = admin.get("/api/history?kind=bandwidth&days=60")
        self.assertEqual(r60.status_code, 200)
        self.assertEqual(r60.get_json()["interval_seconds"], 86400)

    def test_history_scope_all_uses_all_owners_and_5min_bandwidth_scale(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            bucket = datetime.now(timezone.utc).replace(minute=(datetime.now(timezone.utc).minute // 5) * 5, second=0, microsecond=0)
            bucket_at = bucket.strftime("%Y-%m-%d %H:%M:%S UTC")
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) VALUES (0, ?, ?, 100, 20, 100, 20)",
                (admin_id, bucket_at),
            )
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) VALUES (0, ?, ?, 40, 10, 40, 10)",
                (member_id, bucket_at),
            )
            connection.commit()
        finally:
            connection.close()
        personal = admin.get("/api/history?kind=bandwidth&days=1").get_json()
        all_site = admin.get("/api/history?kind=bandwidth&days=1&scope=all").get_json()
        self.assertEqual(personal["interval_seconds"], 300)
        self.assertEqual(all_site["interval_seconds"], 300)
        self.assertTrue(all_site["points"])
        for point in all_site["points"]:
            self.assertEqual(len(point["period"]), 16)
            self.assertEqual(int(point["period"][14:16]) % 5, 0)
        personal_in = sum(int(p["inbound"] or 0) for p in personal["points"])
        all_in = sum(int(p["inbound"] or 0) for p in all_site["points"])
        self.assertEqual(all_in - personal_in, 40)
        traffic_all = admin.get("/api/history?kind=traffic&days=1&scope=all").get_json()
        self.assertEqual(traffic_all["interval_seconds"], 3600)

    def test_admin_overview_live_is_all_site_and_ranks_top_conn_dynamically(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            stamp = now()
            connection.execute("INSERT INTO nodes (id, name, token_hash, status, last_seen, created_at) VALUES (1, 'n1', 'hash-live', 'online', ?, ?)", (stamp, stamp))
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at) VALUES (20001, '8.8.8.8', 443, ?, 1, 0, 0, '', ?)",
                (admin_id, stamp),
            )
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at) VALUES (20002, '1.1.1.1', 443, ?, 1, 0, 0, '', ?)",
                (member_id, stamp),
            )
            connection.execute("INSERT INTO node_rule_stats (node_id, listen_port, raw_out, raw_in, latency_ms, conn_tcp, conn_udp, out_bps, in_bps, updated_at) VALUES (1, 20001, 0, 0, 1.0, 2, 0, 0, 0, ?)", (stamp,))
            connection.execute("INSERT INTO node_rule_stats (node_id, listen_port, raw_out, raw_in, latency_ms, conn_tcp, conn_udp, out_bps, in_bps, updated_at) VALUES (1, 20002, 0, 0, 1.0, 7, 1, 0, 0, ?)", (stamp,))
            connection.execute("INSERT INTO rule_totals (listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at) VALUES (20001, ?, 100, 50, ?)", (admin_id, stamp))
            connection.execute("INSERT INTO rule_totals (listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at) VALUES (20002, ?, 40, 10, ?)", (member_id, stamp))
            bucket_at = datetime.now(timezone.utc).replace(minute=(datetime.now(timezone.utc).minute // 5) * 5, second=0, microsecond=0).strftime("%Y-%m-%d %H:%M:%S UTC")
            connection.execute("INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) VALUES (1, ?, ?, 30, 20, 30, 20)", (admin_id, bucket_at))
            connection.execute("INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) VALUES (2, ?, ?, 5, 5, 5, 5)", (member_id, bucket_at))
            connection.commit()
        finally:
            connection.close()
        response = admin.get("/api/admin/overview_live")
        self.assertEqual(response.status_code, 200)
        data = response.get_json()
        for key in ("win24", "win7d", "win30d"):
            self.assertIn(key, data["summary"])
        self.assertEqual(data["top_conn"][0]["listen_port"], 20002)
        self.assertEqual(data["top_conn"][0]["username"], "member")
        self.assertIn(["admin", 150], data["share"])
        self.assertIn(["member", 50], data["share"])
        self.assertEqual(data["users"][str(member_id)]["total"], "50 B")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            connection.execute("UPDATE node_rule_stats SET conn_tcp=20, conn_udp=0 WHERE node_id=1 AND listen_port=20001")
            connection.commit()
        finally:
            connection.close()
        second = admin.get("/api/admin/overview_live").get_json()
        self.assertEqual(second["top_conn"][0]["listen_port"], 20001)
        self.assertEqual(second["top_conn"][0]["conn_tcp"], 20)
        template = admin.get("/admin/overview?tab=traffic").get_data(as_text=True)
        self.assertIn('data-asum="win24"', template)
        self.assertIn('data-asum="win30d"', template)
        template_conn = admin.get("/admin/overview?tab=connections").get_data(as_text=True)
        self.assertIn("data-admin-top-conn", template_conn)
        script = (Path(__file__).resolve().parent.parent / "static" / "js" / "app.js").read_text(encoding="utf-8")
        self.assertIn("new URL(historyPanel.dataset.historyUrl, window.location.origin)", script)
        self.assertNotIn("historyPanel.dataset.historyUrl}?kind=", script)

    def test_admin_analytics_pages_render_all_site_kind_and_live_hooks(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        traffic = admin.get("/admin/analytics/traffic").get_data(as_text=True)
        self.assertIn('data-history-url="/api/history?scope=all"', traffic)
        self.assertIn('data-chart-kind="traffic"', traffic)
        self.assertIn('data-overview-url="/api/overview?scope=all"', traffic)
        self.assertIn('data-metric="previous-hour-rx"', traffic)
        bandwidth = admin.get("/admin/analytics/bandwidth").get_data(as_text=True)
        self.assertIn('data-chart-kind="bandwidth"', bandwidth)
        self.assertIn('data-range-value="live"', bandwidth)
        self.assertIn('data-metric="rx"', bandwidth)
        connections = admin.get("/admin/analytics/connections").get_data(as_text=True)
        self.assertIn('data-metric="tcp-connections"', connections)
        self.assertIn("data-connection-list", connections)
        personal = admin.get("/analytics/traffic").get_data(as_text=True)
        self.assertIn('data-chart-kind="traffic"', personal)
        self.assertIn('data-history-url="/api/history"', personal)

    def test_multi_node_multiplier_billing_vs_raw_bandwidth_history(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            stamp = now()
            token_a = "node-mult-a"
            token_b = "node-mult-b"
            connection.execute(
                "INSERT INTO nodes (id, name, token_hash, status, created_at, last_seen, multiplier) VALUES (1, 'n1', ?, 'online', ?, ?, 1.0)",
                (hashlib.sha256(token_a.encode()).hexdigest(), stamp, stamp),
            )
            connection.execute(
                "INSERT INTO nodes (id, name, token_hash, status, created_at, last_seen, multiplier) VALUES (2, 'n2', ?, 'online', ?, ?, 0.5)",
                (hashlib.sha256(token_b.encode()).hexdigest(), stamp, stamp),
            )
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at) VALUES (30001, '8.8.8.8', 443, ?, 1, 0, 0, '', ?)",
                (admin_id, stamp),
            )
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at) VALUES (30002, '8.8.8.8', 443, ?, 2, 0, 0, '', ?)",
                (admin_id, stamp),
            )
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at) VALUES (30003, '1.1.1.1', 443, ?, 2, 0, 0, '', ?)",
                (member_id, stamp),
            )
            connection.commit()
        finally:
            connection.close()

        def report(token, rules):
            response = admin.post("/api/agent/report", headers={"X-Node-Token": token}, json={"system": {}, "rules": rules})
            self.assertEqual(response.status_code, 200, response.get_data(as_text=True))

        # Baseline counters (no delta yet).
        report(token_a, {"30001": {"out": 1000, "in": 2000, "tcp": 2, "udp": 0, "latency_ms": 1.2}})
        report(token_b, {
            "30002": {"out": 500, "in": 900, "tcp": 1, "udp": 0, "latency_ms": 1.0},
            "30003": {"out": 800, "in": 700, "tcp": 0, "udp": 1, "latency_ms": 1.0},
        })
        # Second report produces raw deltas: n1(rule 30001): out 400 / in 600 (x1.0)
        # n2(rule 30002, admin): out 100 / in 300 (x0.5 -> 50 / 150);
        # n2(rule 30003, member): out 200 / in 100 (x0.5 -> 100 / 50).
        report(token_a, {"30001": {"out": 1400, "in": 2600, "tcp": 2, "udp": 0, "latency_ms": 1.2}})
        report(token_b, {
            "30002": {"out": 600, "in": 1200, "tcp": 1, "udp": 0, "latency_ms": 1.0},
            "30003": {"out": 1000, "in": 800, "tcp": 0, "udp": 1, "latency_ms": 1.0},
        })

        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            buckets = {}
            for row in connection.execute(
                "SELECT r.listen_port, SUM(t.inbound_bytes), SUM(t.outbound_bytes), SUM(t.raw_inbound_bytes), SUM(t.raw_outbound_bytes) "
                "FROM traffic_buckets t JOIN forward_rules r ON r.id = t.rule_id GROUP BY r.listen_port"
            ).fetchall():
                buckets[int(row[0])] = [int(row[1]), int(row[2]), int(row[3]), int(row[4])]
            self.assertEqual(buckets[30001], [600, 400, 600, 400])
            self.assertEqual(buckets[30002], [150, 50, 300, 100])
            self.assertEqual(buckets[30003], [50, 100, 100, 200])
            totals = {int(r[0]): (int(r[1]), int(r[2])) for r in connection.execute("SELECT listen_port, inbound_bytes, outbound_bytes FROM rule_totals").fetchall()}
            self.assertEqual(totals[30001], (600, 400))
            self.assertEqual(totals[30002], (150, 50))
            self.assertEqual(totals[30003], (50, 100))
            node_totals = {int(r[0]): (int(r[1]), int(r[2])) for r in connection.execute("SELECT node_id, inbound_bytes, outbound_bytes FROM node_traffic_totals").fetchall()}
            self.assertEqual(node_totals[1], (600, 400))
            self.assertEqual(node_totals[2], (200, 150))
        finally:
            connection.close()

        # Traffic statistics: billed (multiplier applied), personal and all-site, summed over nodes.
        personal_traffic = admin.get("/api/history?kind=traffic&days=1").get_json()["points"]
        self.assertEqual(sum(int(p["inbound"] or 0) for p in personal_traffic), 750)
        self.assertEqual(sum(int(p["outbound"] or 0) for p in personal_traffic), 450)
        all_traffic = admin.get("/api/history?kind=traffic&days=1&scope=all").get_json()["points"]
        self.assertEqual(sum(int(p["inbound"] or 0) for p in all_traffic), 800)
        self.assertEqual(sum(int(p["outbound"] or 0) for p in all_traffic), 550)

        # Bandwidth records: raw bytes without multiplier, personal and all-site, summed over nodes.
        personal_bw = admin.get("/api/history?kind=bandwidth&days=1").get_json()["points"]
        self.assertEqual(sum(int(p["inbound"] or 0) for p in personal_bw), 900)
        self.assertEqual(sum(int(p["outbound"] or 0) for p in personal_bw), 500)
        all_bw = admin.get("/api/history?kind=bandwidth&days=1&scope=all").get_json()["points"]
        self.assertEqual(sum(int(p["inbound"] or 0) for p in all_bw), 1000)
        self.assertEqual(sum(int(p["outbound"] or 0) for p in all_bw), 700)
        self.assertEqual(all_bw[-1]["rx"], 1000)
        self.assertEqual(all_bw[-1]["tx"], 700)

        with patch(
            "app.cached_connection_snapshot",
            return_value={"ports": {}, "tcp_ports": {}, "udp_ports": {}},
        ), patch("app.cached_probe", return_value={"reachable": True, "latency_ms": 1.0}):
            personal = admin.get("/api/overview").get_json()["totals"]
            all_site = admin.get("/api/overview?scope=all").get_json()["totals"]
        self.assertEqual(personal["monthly_bytes"], 1200)
        self.assertEqual(personal["today_bytes"], 1200)
        self.assertEqual(personal["lifetime_bytes"], 1200)
        self.assertEqual(all_site["monthly_bytes"], 1350)
        self.assertEqual(all_site["today_bytes"], 1350)
        self.assertEqual(all_site["total_used_bytes"], 1350)
        self.assertGreater(all_site["agent_rx_bps"], 0)
        self.assertGreater(all_site["agent_tx_bps"], 0)

        live = admin.get("/api/admin/overview_live").get_json()
        self.assertEqual(live["summary"]["total"], human_bytes(1350))
        self.assertEqual(live["summary"]["today"], human_bytes(1350))
        self.assertEqual(live["summary"]["win24"], human_bytes(1350))
        self.assertIn(["admin", 1200], live["share"])
        self.assertIn(["member", 150], live["share"])
        nodes_live = admin.get("/api/nodes_live").get_json()["nodes"]
        self.assertEqual(nodes_live["2"]["down_total"], 200)
        self.assertEqual(nodes_live["2"]["up_total"], 150)
        self.assertGreater(nodes_live["2"]["down"], 0)
        self.assertGreater(nodes_live["2"]["up"], 0)

    def test_agent_installer_auto_installs_dependencies_and_uninstall_keeps_them(self):
        client = self.web.test_client()
        installer = client.get("/agent/install.sh").get_data(as_text=True)
        for needle in (
            "apt-get", "dnf", "yum", "apk", "pacman", "zypper", "nftables",
            "python3-websockets", "python3-pip", "list tables", "ip_forward",
            f'AGENT_VERSION = "{AGENT_VERSION}"', "agent-v1.0.4", "pick_python",
            "Python 3.8+", "platform.json", "os-release", "openrc", "sysv",
            "/etc/init.d/mochi-agent", "_cgroup_metrics", "_conntrack_counts",
            "_schedule_agent_update", 'msg.get("type") == "agent_update"',
            "run_in_executor", "SO_LINGER", 'struct.pack("ii", 1, 0)',
        ):
            self.assertIn(needle, installer)
        self.assertNotIn("asyncio.to_thread", installer)
        uninstall = client.get("/agent/uninstall.sh").get_data(as_text=True)
        for needle in ("port-forward.conf", "99-mochi-agent-forward.conf", "nft delete table ip port_forward", "retained", "pkill -x mochi-agent", "/etc/init.d/mochi-agent", "rc-update del"):
            self.assertIn(needle, uninstall)
        for forbidden in ("apt-get remove", "apt-get purge", "dnf remove", "yum remove", "apk del", "pacman -R"):
            self.assertNotIn(forbidden, uninstall)
        ws_text = (Path(__file__).resolve().parent.parent / "ws_agent.py").read_text(encoding="utf-8")
        self.assertIn('"agent_update"', ws_text)
        self.assertIn("last_update_key", ws_text)
        self.assertIn("_UnixHTTPConnection", ws_text)
        self.assertIn("INTERNAL_SOCKET", ws_text)
        self.assertIn("socket.AF_UNIX", ws_text)
        self.assertIn("_call_tcp", ws_text)

    def test_agent_update_check_trigger_and_heartbeat_completion(self):
        admin = self.web.test_client()
        member_client = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        self.login(member_client, "member", "MemberPass!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            stamp = now()
            token = "agent-update-token"
            connection.execute(
                "INSERT INTO nodes (id, name, token_hash, status, created_at, last_seen, agent_version) VALUES (1, 'node-current', ?, 'online', ?, ?, 'agent-v1.0.3')",
                (hashlib.sha256(token.encode()).hexdigest(), stamp, stamp),
            )
            connection.execute(
                "INSERT INTO nodes (id, name, token_hash, status, created_at, last_seen, agent_version) VALUES (2, 'node-offline', ?, 'offline', ?, '', 'agent-v1.0.2')",
                (hashlib.sha256(b"offline-token").hexdigest(), stamp),
            )
            connection.execute(
                "INSERT INTO nodes (id, name, token_hash, status, created_at, last_seen, agent_version) VALUES (3, 'node-legacy', ?, 'online', ?, ?, 'agent-v1.0.2')",
                (hashlib.sha256(b"legacy-token").hexdigest(), stamp, stamp),
            )
            connection.commit()
        finally:
            connection.close()
        self.assertEqual(member_client.get("/admin/nodes/1/agent-check").status_code, 403)
        self.assertEqual(member_client.post("/admin/nodes/1/agent-update").status_code, 403)
        with patch("app.AGENT_VERSION", "agent-v1.0.4"):
            check = admin.get("/admin/nodes/1/agent-check").get_json()
            self.assertEqual(check["current"], "agent-v1.0.3")
            self.assertEqual(check["latest"], "agent-v1.0.4")
            self.assertTrue(check["update_available"])
            self.assertTrue(check["remote_supported"])
            self.assertTrue(check["online"])
            self.assertFalse(check["updating"])
            self.assertEqual(check["status"], "idle")
            self.assertEqual(admin.post("/admin/nodes/1/agent-update").status_code, 400)
            csrf = csrf_token(admin.get("/admin/nodes"))
            updated = admin.post("/admin/nodes/1/agent-update", headers={"X-CSRF-Token": csrf})
            self.assertEqual(updated.status_code, 200)
            body = updated.get_json()
            self.assertTrue(body["ok"])
            self.assertEqual(body["status"], "pending")
            self.assertEqual(body["latest"], "agent-v1.0.4")
            check2 = admin.get("/admin/nodes/1/agent-check").get_json()
            self.assertTrue(check2["updating"])
            self.assertEqual(check2["status"], "pending")
            rules = admin.get("/api/agent/rules", headers={"X-Node-Token": token}).get_json()
            self.assertEqual(rules["agent_update"]["version"], "agent-v1.0.4")
            self.assertIn("requested_at", rules["agent_update"])
            old_hb = admin.post("/api/agent/heartbeat", headers={"X-Node-Token": token}, json={"hostname": "h", "address": "10.0.0.1", "agent_version": "agent-v1.0.3", "info": {}})
            self.assertEqual(old_hb.status_code, 200)
            self.assertTrue(admin.get("/admin/nodes/1/agent-check").get_json()["updating"])
            new_hb = admin.post("/api/agent/heartbeat", headers={"X-Node-Token": token}, json={"hostname": "h", "address": "10.0.0.1", "agent_version": "agent-v1.0.4", "info": {}})
            self.assertEqual(new_hb.status_code, 200)
            check3 = admin.get("/admin/nodes/1/agent-check").get_json()
            self.assertFalse(check3["update_available"])
            self.assertFalse(check3["updating"])
            self.assertEqual(check3["current"], "agent-v1.0.4")
            self.assertEqual(check3["status"], "completed")
            self.assertIsNone(admin.get("/api/agent/rules", headers={"X-Node-Token": token}).get_json()["agent_update"])
            # Offline node rejects trigger with 409.
            offline = admin.post("/admin/nodes/2/agent-update", headers={"X-CSRF-Token": csrf})
            self.assertEqual(offline.status_code, 409)
            self.assertFalse(offline.get_json()["ok"])
            offline_check = admin.get("/admin/nodes/2/agent-check").get_json()
            self.assertFalse(offline_check["online"])
            self.assertFalse(offline_check["remote_supported"])
            # Legacy Agent (< v1.0.3) lacks the agent_update handler: reject remote update with guidance.
            legacy_check = admin.get("/admin/nodes/3/agent-check").get_json()
            self.assertFalse(legacy_check["remote_supported"])
            self.assertTrue(legacy_check["online"])
            legacy = admin.post("/admin/nodes/3/agent-update", headers={"X-CSRF-Token": csrf})
            self.assertEqual(legacy.status_code, 409)
            self.assertIn("不支持远程自动更新", legacy.get_json()["error"])
        # Template hooks: Agent update button between detail & edit; dialogs & escaped uninstall copy attribute.
        html = admin.get("/admin/nodes").get_data(as_text=True)
        idx_detail = html.index('title="查看详情"')
        idx_agent = html.index('title="Agent更新"')
        idx_edit = html.index('title="编辑节点"')
        self.assertLess(idx_detail, idx_agent)
        self.assertLess(idx_agent, idx_edit)
        self.assertIn('id="node-agent-update-1"', html)
        self.assertIn("data-au-confirm", html)
        self.assertIn('data-au-latest>' + AGENT_VERSION + '<', html)
        self.assertIn('id="agent-uninstall-cmd">sudo bash -c', html)
        self.assertIn("mochi-agent-removed-deps-retained", html)
        self.assertIn("kill &#34;$(cat /run/mochi-agent.pid)&#34;", html)

    def test_rule_mutations_stay_on_current_page_with_safe_next(self):
        admin = self.web.test_client()
        member = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        self.login(member, "member", "MemberPass!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute("INSERT INTO nodes (id, name, token_hash, status, created_at) VALUES (1, 'test-node', 'hash-redirect', 'online', '2026-01-01 00:00:00 UTC')")
            for uid in (admin_id, member_id):
                connection.execute("INSERT INTO node_assignments (node_id, user_id, port_start, port_end, created_at) VALUES (1, ?, 10000, 10999, '2026-01-01 00:00:00 UTC')", (uid,))
            rule_id = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, node_id,
                    inbound_limit_mbps, outbound_limit_mbps, paused_reason, manual_disabled, created_at)
                   VALUES (10140, '8.8.8.8', 443, ?, 1, 0, 0, 'manual', 1, '2026-01-01 00:00:00 UTC')""",
                (member_id,),
            ).lastrowid
            connection.commit()
        finally:
            connection.close()
        mtok = csrf_token(member.get("/rules"))
        base_edit = {
            "csrf_token": mtok, "node_id": "1", "listen_port": "10140", "destination_ip": "1.1.1.1",
            "destination_port": "8443", "protocol": "both", "note": "edit", "enabled": "1",
        }
        patches = (
            patch("app.NftManager.apply_rules"),
            patch("app.NftManager.listening_port_in_use", return_value=False),
            patch("app.NftManager.firewall_open", return_value=[]),
            patch("app.NftManager.firewall_close", return_value=[]),
            patch("app.TrafficMonitor.sample", return_value={}),
        )
        with patches[0], patches[1], patches[2], patches[3], patches[4]:
            page = member.get("/rules").get_data(as_text=True)
            self.assertIn('name="next"', page)
            self.assertIn('value="/rules"', page)
            resp = member.post(f"/rules/{rule_id}/edit", data=dict(base_edit, next="/rules?node=1"))
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/rules?node=1")
            for evil, expected in (
                ("https://evil.example/phish", "/rules"),
                ("//evil.example/x", "/rules"),
                ("/admin/rules", "/rules"),
                ("/rules\r\nSet-Cookie: evil=1", "/rules"),
            ):
                resp = member.post(f"/rules/{rule_id}/edit", data=dict(base_edit, next=evil))
                self.assertEqual(resp.status_code, 302)
                self.assertEqual(resp.headers["Location"], expected, evil)
            # Referer fallback is used only when it is same-host.
            resp = member.post(f"/rules/{rule_id}/edit", data=dict(base_edit), headers={"Referer": "https://evil.example/rules"})
            self.assertEqual(resp.headers["Location"], "/rules")
            resp = member.post(f"/rules/{rule_id}/edit", data=dict(base_edit), headers={"Referer": "http://localhost/rules?node=9"})
            self.assertEqual(resp.headers["Location"], "/rules?node=9")
            # Toggle / create / delete all stay on the originating page.
            resp = member.post(f"/rules/{rule_id}/toggle", data={"csrf_token": mtok, "next": "/rules?node=1"})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/rules?node=1")
            resp = member.post("/rules", data={
                "csrf_token": mtok, "node_id": "1", "listen_port": "10141", "destination_ip": "9.9.9.9",
                "destination_port": "443", "protocol": "both", "note": "new", "enabled": "1", "next": "/rules?node=2",
            })
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/rules?node=2")
            resp = member.post(f"/rules/{rule_id}/delete", data={"csrf_token": mtok, "confirm_delete": "1", "next": "/rules?node=3"})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/rules?node=3")
            # Admin rules page stays on /admin/rules when that is the origin.
            atok = csrf_token(admin.get("/admin/rules"))
            admin_page = admin.get("/admin/rules").get_data(as_text=True)
            self.assertIn('name="next"', admin_page)
            resp = admin.post("/rules", data={
                "csrf_token": atok, "owner_id": str(member_id), "node_id": "1", "listen_port": "10142",
                "destination_ip": "9.9.9.8", "destination_port": "443", "protocol": "tcp",
                "note": "admin new", "enabled": "1", "next": "/admin/rules?tab=1",
            })
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/admin/rules?tab=1")
        # All other mutation pages already redirect to their own page.
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            created = connection.execute("SELECT id FROM forward_rules WHERE listen_port=10142").fetchone()
        finally:
            connection.close()
        self.assertIsNotNone(created)
        with patch("app.NftManager.apply_rules"), patch("app.TrafficMonitor.sample", return_value={}):
            resp = admin.post("/admin/nodes", data={"csrf_token": csrf_token(admin.get("/admin/nodes")), "name": "node-stay", "region": ""})
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/admin/nodes")
            resp = admin.post("/users", data={
                "csrf_token": csrf_token(admin.get("/users")), "username": "stayuser", "email": "stay@example.com",
                "password": "StayPass!2026", "identity_id": "STAY0001",
            })
            self.assertEqual(resp.status_code, 302)
            self.assertEqual(resp.headers["Location"], "/users")

    def test_live_observability_only_probes_local_rules(self):
        from app import refresh_live_observability
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            owner_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, node_id,
                    inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at)
                   VALUES (10150, '203.0.113.10', 443, ?, 0, 0, 0, '', '2026-01-01 00:00:00 UTC')""",
                (owner_id,),
            )
            connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, node_id,
                    inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at)
                   VALUES (10151, '203.0.113.20', 8443, ?, 7, 0, 0, '', '2026-01-01 00:00:00 UTC')""",
                (owner_id,),
            )
            connection.commit()
        finally:
            connection.close()
        with (
            patch("app.NftManager.connection_snapshot", return_value={"ports": {}, "tcp_ports": {}, "udp_ports": {}}),
            patch("app.probe_tcp", return_value={"reachable": True, "latency_ms": 1.2}) as probe,
        ):
            refresh_live_observability(self.web)
        self.assertEqual([call.args for call in probe.call_args_list], [("203.0.113.10", 443)])

    def test_ws_agent_unix_socket_call_and_tcp_fallback(self):
        import http.server
        import socket
        import socketserver
        import threading
        import ws_agent

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                payload = json.dumps({
                    "path": self.path,
                    "token": self.headers.get("X-Node-Token"),
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        tmpdir = tempfile.TemporaryDirectory()
        self.addCleanup(tmpdir.cleanup)

        # The real AF_UNIX round-trip runs on platforms that provide AF_UNIX
        # (Linux CI); Windows test hosts exercise the same routing with a mock.
        if hasattr(socket, "AF_UNIX") and hasattr(socketserver, "UnixStreamServer"):
            class UnixServer(socketserver.UnixStreamServer):
                allow_reuse_address = True

            sock_path = os.path.join(tmpdir.name, "internal.sock")
            unix_srv = UnixServer(sock_path, Handler)
            unix_thread = threading.Thread(target=unix_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            unix_thread.start()
            try:
                with patch.object(ws_agent, "INTERNAL_SOCKET", sock_path):
                    result = ws_agent._call("/api/agent/rules", "token-unix", None, "GET")
                self.assertEqual(result, {"path": "/api/agent/rules", "token": "token-unix"})
            finally:
                unix_srv.shutdown()
                unix_srv.server_close()
        else:
            with patch.object(ws_agent, "INTERNAL_SOCKET", "/tmp/fake.sock"), \
                 patch.object(ws_agent.os.path, "exists", return_value=True), \
                 patch.object(ws_agent, "_call_unix", return_value={"via": "unix"}) as unix_call:
                self.assertEqual(ws_agent._call("/api/agent/rules", "token-unix", None, "GET"), {"via": "unix"})
            unix_call.assert_called_once_with("/tmp/fake.sock", "/api/agent/rules", "token-unix", None, "GET")

        tcp_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        tcp_port = tcp_srv.server_address[1]
        tcp_thread = threading.Thread(target=tcp_srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        tcp_thread.start()
        try:
            # Missing socket file -> TCP loopback fallback.
            with patch.object(ws_agent, "INTERNAL_SOCKET", os.path.join(tmpdir.name, "missing.sock")), \
                 patch.object(ws_agent, "PANEL", "http://127.0.0.1:%d" % tcp_port):
                result = ws_agent._call("/api/agent/rules", "token-tcp", None, "GET")
            self.assertEqual(result, {"path": "/api/agent/rules", "token": "token-tcp"})
            # Present socket that fails to connect -> TCP loopback fallback.
            with patch.object(ws_agent, "INTERNAL_SOCKET", os.path.join(tmpdir.name, "broken.sock")), \
                 patch.object(ws_agent.os.path, "exists", return_value=True), \
                 patch.object(ws_agent, "_call_unix", side_effect=OSError("stale socket")), \
                 patch.object(ws_agent, "PANEL", "http://127.0.0.1:%d" % tcp_port):
                result = ws_agent._call("/api/agent/rules", "token-tcp", None, "GET")
            self.assertEqual(result, {"path": "/api/agent/rules", "token": "token-tcp"})
        finally:
            tcp_srv.shutdown()
            tcp_srv.server_close()

    def test_panel_internal_transport_and_probe_changes_are_present(self):
        root = Path(__file__).resolve().parent.parent
        serve = (root / "deploy" / "serve.sh").read_text(encoding="utf-8")
        self.assertIn('--bind "unix:', serve)
        self.assertIn("umask 077", serve)
        self.assertIn("chmod 700", serve)
        self.assertIn('rm -f "$INTERNAL_SOCKET"', serve)
        app_src = (root / "app.py").read_text(encoding="utf-8")
        self.assertIn("SO_LINGER", app_src)
        self.assertIn('struct.pack("ii", 1, 0)', app_src)
        self.assertIn("WHERE paused_reason='' AND node_id = 0 ORDER BY id", app_src)

    def test_internal_agent_api_accepts_unix_socket_and_rejects_proxied_requests(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            token = "unix-socket-token"
            stamp = now()
            connection.execute(
                "INSERT INTO nodes (id, name, token_hash, status, created_at, last_seen, agent_version) VALUES (1, 'node-unix', ?, 'online', ?, ?, 'agent-v1.0.4')",
                (hashlib.sha256(token.encode()).hexdigest(), stamp, stamp),
            )
            connection.commit()
        finally:
            connection.close()
        # Unix-domain-socket requests have no IP address in REMOTE_ADDR.
        ok = admin.get("/api/agent/rules", headers={"X-Node-Token": token}, environ_base={"REMOTE_ADDR": ""})
        self.assertEqual(ok.status_code, 200)
        self.assertIn("nft_sha256", ok.get_json())
        hb = admin.post("/api/agent/heartbeat", headers={"X-Node-Token": token},
                        json={"hostname": "h", "address": "10.0.0.1", "agent_version": "agent-v1.0.4", "info": {}},
                        environ_base={"REMOTE_ADDR": ""})
        self.assertEqual(hb.status_code, 200)
        rep = admin.post("/api/agent/report", headers={"X-Node-Token": token},
                         json={"system": {}, "rules": {}}, environ_base={"REMOTE_ADDR": ""})
        self.assertEqual(rep.status_code, 200)
        # Anything proxied (public via Caddy) or from a non-loopback address is refused.
        proxied = admin.get("/api/agent/rules", headers={"X-Node-Token": token, "X-Forwarded-For": "203.0.113.50"})
        self.assertEqual(proxied.status_code, 404)
        forwarded = admin.get("/api/agent/rules", headers={"X-Node-Token": token, "Forwarded": "for=203.0.113.50"})
        self.assertEqual(forwarded.status_code, 404)
        remote = admin.get("/api/agent/rules", headers={"X-Node-Token": token}, environ_base={"REMOTE_ADDR": "203.0.113.50"})
        self.assertEqual(remote.status_code, 404)
        no_token = admin.get("/api/agent/rules", environ_base={"REMOTE_ADDR": ""})
        self.assertEqual(no_token.status_code, 401)

    def test_node_sort_toolbar_css_aligned_with_node_grid(self):
        root = Path(__file__).resolve().parent.parent
        css = (root / "static" / "css" / "panel.css").read_text(encoding="utf-8")
        # 排序工具栏与节点卡片网格同为 main.shell 的直接子元素；.shell > * 以 max-width:1432px + margin auto 居中。
        # 工具栏自身不能再用 margin 简写把左右外边距重置为 0，否则会贴到内容区左侧与网格错位。
        self.assertIn(".shell > *{max-width:1432px;margin-left:auto;margin-right:auto}", css)
        self.assertIn(".node-sort-toolbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:0 auto 12px;", css)
        self.assertNotIn(".node-sort-toolbar{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;margin:0 0 12px;", css)
        template = (root / "templates" / "admin_nodes.html").read_text(encoding="utf-8")
        toolbar_at = template.index('class="node-sort-toolbar"')
        grid_at = template.index('class="node-grid node-grid--panel admin-node-grid"')
        self.assertLess(toolbar_at, grid_at)
        self.assertEqual(template.count('class="node-sort-toolbar"'), 1)
        self.assertEqual(template.count('class="node-grid node-grid--panel admin-node-grid"'), 1)

    def test_node_custom_order_reorder_api_and_pages(self):
        admin = self.web.test_client()
        member = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        self.login(member, "member", "MemberPass!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            stamp = now()
            for nid, sort_order in ((1, 1), (2, 2), (3, 3)):
                connection.execute(
                    "INSERT INTO nodes (id, name, token_hash, status, created_at, sort_order) VALUES (?, ?, ?, 'online', ?, ?)",
                    (nid, f"node-{nid}", f"hash-order-{nid}", stamp, sort_order),
                )
            connection.commit()
        finally:
            connection.close()

        def ids_in_html(html, attr):
            pattern = re.compile(attr + r'="(\d+)"')
            seen = []
            for m in pattern.finditer(html):
                val = int(m.group(1))
                if val not in seen:
                    seen.append(val)
            return seen

        admin_page = admin.get("/admin/nodes").get_data(as_text=True)
        self.assertEqual(ids_in_html(admin_page, "data-node-id"), [1, 2, 3])
        self.assertIn("data-node-sort-toggle", admin_page)
        self.assertIn("data-node-sort-toolbar", admin_page)
        self.assertIn("data-node-sort-bar", admin_page)
        available = admin.get("/nodes").get_data(as_text=True)
        self.assertEqual(ids_in_html(available, "data-node-id"), [1, 2, 3])

        # Security: non-admin forbidden, missing CSRF rejected.
        self.assertEqual(member.post("/admin/nodes/reorder", json={"order": [3, 1, 2]}).status_code, 403)
        self.assertEqual(admin.post("/admin/nodes/reorder", json={"order": [3, 1, 2]}).status_code, 400)
        csrf = csrf_token(admin.get("/admin/nodes"))
        headers = {"X-CSRF-Token": csrf}
        for bad in ({"order": [3, 1]}, {"order": [3, 1, 2, 99]}, {"order": [3, 3, 1]}, {"order": "bad"}, {"order": [3, True, 2]}, {}):
            resp = admin.post("/admin/nodes/reorder", json=bad, headers=headers)
            self.assertEqual(resp.status_code, 400, (bad, resp.get_data(as_text=True)))
            self.assertFalse(resp.get_json()["ok"])

        resp = admin.post("/admin/nodes/reorder", json={"order": [3, 1, 2]}, headers=headers)
        self.assertEqual(resp.status_code, 200, resp.get_data(as_text=True))
        self.assertEqual(resp.get_json(), {"ok": True, "order": [3, 1, 2]})
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            sort_orders = {int(r[0]): int(r[1]) for r in connection.execute("SELECT id, sort_order FROM nodes").fetchall()}
            self.assertEqual(sort_orders, {3: 1, 1: 2, 2: 3})
            audit = connection.execute("SELECT COUNT(*) FROM audit_events WHERE action='node_reorder'").fetchone()[0]
            self.assertEqual(int(audit), 1)
        finally:
            connection.close()
        admin_page = admin.get("/admin/nodes").get_data(as_text=True)
        self.assertEqual(ids_in_html(admin_page, "data-node-id"), [3, 1, 2])
        self.assertEqual(ids_in_html(admin.get("/nodes").get_data(as_text=True), "data-node-id"), [3, 1, 2])
        overview_page = admin.get("/admin/overview").get_data(as_text=True)
        self.assertEqual(ids_in_html(overview_page, "data-anode"), [3, 1, 2])

        # New node is appended to the end of the custom order.
        created = admin.post("/admin/nodes", data={"csrf_token": csrf, "name": "node-new", "region": ""})
        self.assertEqual(created.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            row = connection.execute("SELECT id, sort_order FROM nodes WHERE name='node-new'").fetchone()
            self.assertIsNotNone(row)
            new_id = int(row[0])
            self.assertEqual(int(row[1]), 4)
        finally:
            connection.close()
        self.assertEqual(ids_in_html(admin.get("/admin/nodes").get_data(as_text=True), "data-node-id"), [3, 1, 2, new_id])
        self.assertEqual(ids_in_html(admin.get("/nodes").get_data(as_text=True), "data-node-id"), [3, 1, 2, new_id])

    def test_admin_can_edit_rule_owner(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute("INSERT INTO nodes (id, name, token_hash, status, created_at) VALUES (1, 'test-node', 'hash-owner', 'online', '2026-01-01 00:00:00 UTC')")
            for uid in (admin_id, member_id):
                connection.execute("INSERT INTO node_assignments (node_id, user_id, port_start, port_end, created_at) VALUES (1, ?, 10000, 10999, '2026-01-01 00:00:00 UTC')", (uid,))
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, node_id, inbound_limit_mbps,
                    outbound_limit_mbps, paused_reason, created_at)
                   VALUES (10110, '8.8.8.8', 443, ?, 1, 0, 0, '', '2026-01-01 00:00:00 UTC')""",
                (admin_id,),
            )
            rule_id = cursor.lastrowid
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/"))
        with (
            patch("app.NftManager.apply_rules"),
            patch("app.NftManager.listening_port_in_use", return_value=False),
            patch("app.NftManager.firewall_open", return_value=[]),
            patch("app.NftManager.firewall_close", return_value=[]) as close_firewall,
        ):
            response = admin.post(f"/rules/{rule_id}/edit", data={
                "csrf_token": token, "node_id": "1", "listen_port": "10111", "destination_ip": "1.1.1.1",
                "destination_port": "8443", "owner_id": str(member_id), "inbound_limit_mbps": "20",
                "outbound_limit_mbps": "10", "note": "香港入口",
            })
        self.assertEqual(response.status_code, 302)
        close_firewall.assert_not_called()
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            row = connection.execute("SELECT listen_port, destination_ip, destination_port, owner_id, note FROM forward_rules WHERE id=?", (rule_id,)).fetchone()
            self.assertEqual(row, (10111, "1.1.1.1", 8443, member_id, "香港入口"))
        finally:
            connection.close()

    def test_editing_only_destination_keeps_shared_listen_firewall_rule(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            connection.execute("INSERT INTO nodes (id, name, token_hash, status, created_at) VALUES (1, 'test-node', 'hash-dest', 'online', '2026-01-01 00:00:00 UTC')")
            connection.execute("INSERT INTO node_assignments (node_id, user_id, port_start, port_end, created_at) VALUES (1, ?, 10000, 10999, '2026-01-01 00:00:00 UTC')", (admin_id,))
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, node_id,
                    inbound_limit_mbps, outbound_limit_mbps, paused_reason, created_at)
                   VALUES (10130, '8.8.8.8', 443, ?, 1, 0, 0, '', '2026-01-01 00:00:00 UTC')""",
                (admin_id,),
            )
            rule_id = cursor.lastrowid
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/"))
        with (
            patch("app.NftManager.apply_rules"),
            patch("app.NftManager.firewall_open", return_value=[]),
            patch("app.NftManager.firewall_close", return_value=[]) as close_firewall,
        ):
            response = admin.post(f"/rules/{rule_id}/edit", data={
                "csrf_token": token, "node_id": "1", "listen_port": "10130", "destination_ip": "1.1.1.1",
                "destination_port": "8443", "owner_id": str(admin_id), "inbound_limit_mbps": "20",
                "outbound_limit_mbps": "10", "note": "仅修改目标",
            })
        self.assertEqual(response.status_code, 302)
        close_firewall.assert_not_called()
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            row = connection.execute("SELECT destination_ip, destination_port FROM forward_rules WHERE id=?", (rule_id,)).fetchone()
            self.assertEqual(tuple(row), ("1.1.1.1", 8443))
        finally:
            connection.close()

    def test_version_api_reports_available_update(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        release = {"tag": "99.0.0", "html_url": "https://example.test/r", "published_at": "", "digest": "sha256:" + "0" * 64}
        with patch("app.latest_release_cached", return_value=release):
            payload = admin.get("/api/version").get_json()
        self.assertRegex(payload["current"], r"^\d+\.\d+\.\d+$")
        self.assertEqual(payload["latest"], "99.0.0")
        self.assertTrue(payload["update_available"])
        self.assertTrue(payload["can_update"])
        self.assertEqual(payload["release_url"], "https://example.test/r")

    def test_version_api_hides_update_button_from_plain_users(self):
        member = self.web.test_client()
        self.login(member, "member", "MemberPass!2026")
        with patch("app.latest_release_cached", return_value={"tag": "99.0.0"}):
            payload = member.get("/api/version").get_json()
        self.assertFalse(payload["can_update"])

    def test_version_api_survives_a_failed_lookup(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        with patch("app.latest_release_cached", return_value={}):
            payload = admin.get("/api/version").get_json()
        self.assertTrue(payload["current"])
        self.assertFalse(payload["latest_known"])
        self.assertFalse(payload["update_available"])

    def test_admin_can_edit_another_account_profile(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        response = admin.post(
            f"/users/{member[0]}/profile",
            data={"csrf_token": token, "username": "renamed", "email": "renamed@example.com"},
        )
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            row = connection.execute(
                "SELECT username, email, identity_id FROM users WHERE id=?", (member[0],)
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(row[0], "renamed")
        self.assertEqual(row[1], "renamed@example.com")
        self.assertEqual(row[2], member[1])

    def test_profile_edit_rejects_duplicate_username(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        admin.post(
            f"/users/{member_id}/profile",
            data={"csrf_token": token, "username": "admin", "email": "other@example.com"},
        )
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            name = connection.execute("SELECT username FROM users WHERE id=?", (member_id,)).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(name, "member")

    def test_delete_account_keeps_audit_rows(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            connection.execute(
                "INSERT INTO audit_events (actor_id, action, target, details, remote_addr, created_at) "
                "VALUES (?, 'member_action', 'x', '', '127.0.0.1', ?)",
                (member[0], now()),
            )
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        response = admin.post(f"/users/{member[0]}/delete", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertIsNone(connection.execute("SELECT id FROM users WHERE id=?", (member[0],)).fetchone())
            kept = connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE action='member_action' AND actor_id IS NULL"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(kept, 1)

    def test_delete_account_refuses_when_rules_remain(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, created_at) "
                "VALUES (10999, '8.8.8.8', 443, ?, '2026-01-01 00:00:00 UTC')",
                (member_id,),
            )
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        admin.post(f"/users/{member_id}/delete", data={"csrf_token": token})
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            still_there = connection.execute("SELECT id FROM users WHERE id=?", (member_id,)).fetchone()
        finally:
            connection.close()
        self.assertIsNotNone(still_there)

    def test_delete_account_refuses_self_and_last_admin(self):
        admin_client = self.web.test_client()
        self.login(admin_client, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
        finally:
            connection.close()
        token = csrf_token(admin_client.get("/users"))
        admin_client.post(f"/users/{admin_id}/delete", data={"csrf_token": token})
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            still_there = connection.execute("SELECT id FROM users WHERE id=?", (admin_id,)).fetchone()
        finally:
            connection.close()
        self.assertIsNotNone(still_there)

    def test_password_reset_requires_matching_confirmation(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            before = member[3]
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        response = admin.post(
            f"/users/{member[0]}/password",
            data={"csrf_token": token, "password": "BrandNewPass!2026", "confirm_password": "DifferentPass!2026"},
        )
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            after = connection.execute("SELECT password_hash FROM users WHERE id=?", (member[0],)).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(after, before)

        response = admin.post(
            f"/users/{member[0]}/password",
            data={"csrf_token": token, "password": "BrandNewPass!2026", "confirm_password": "BrandNewPass!2026"},
        )
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            changed = connection.execute("SELECT password_hash FROM users WHERE id=?", (member[0],)).fetchone()[0]
        finally:
            connection.close()
        self.assertNotEqual(changed, before)

    def test_overview_exposes_rule_note_read_only(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            owner_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, note, created_at) "
                "VALUES (10123, '8.8.8.8', 443, ?, '香港入口', '2026-01-01 00:00:00 UTC')",
                (owner_id,),
            )
            connection.commit()
        finally:
            connection.close()
        with patch("app.cached_connection_snapshot", return_value={"ports": {}, "tcp_ports": {}, "udp_ports": {}}), \
             patch("app.cached_probe", return_value={"reachable": True, "latency_ms": 1.0}):
            payload = admin.get("/api/overview?scope=all").get_json()
        notes = {rule["listen_port"]: rule["note"] for rule in payload["rules"]}
        self.assertEqual(notes.get(10123), "香港入口")

    def test_admin_can_add_traffic_package_for_current_cycle(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            member_id = int(member["id"])
            connection.execute(
                "UPDATE users SET monthly_quota_bytes=? WHERE id=?", (500 * 1024 ** 3, member_id)
            )
            connection.commit()
            member = connection.execute("SELECT * FROM users WHERE id=?", (member_id,)).fetchone()
        finally:
            connection.close()
        token = csrf_token(admin.get("/users"))
        response = admin.post(
            f"/users/{member_id}/packages",
            data={"csrf_token": token, "size_gib": "2", "note": "临时补偿"},
        )
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            package = connection.execute(
                "SELECT * FROM traffic_packages WHERE owner_id=?", (member_id,)
            ).fetchone()
            audit = connection.execute(
                "SELECT COUNT(*) FROM audit_events WHERE action='package_add'"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertIsNotNone(package)
        self.assertEqual(int(package["bytes"]), 2 * 1024 ** 3)
        self.assertEqual(
            package["cycle_start"], monthly_cycle_start(member).strftime("%Y-%m-%d %H:%M:%S UTC")
        )
        self.assertEqual(
            package["expires_at"], monthly_cycle_end(member).strftime("%Y-%m-%d %H:%M:%S UTC")
        )
        self.assertGreaterEqual(audit, 1)

    def test_package_drains_after_base_quota_and_is_exhausted(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            member_id = int(member["id"])
            connection.execute("UPDATE users SET monthly_quota_bytes=100 WHERE id=?", (member_id,))
            connection.commit()
            member = connection.execute("SELECT * FROM users WHERE id=?", (member_id,)).fetchone()
            cycle = monthly_cycle_start(member).strftime("%Y-%m-%d %H:%M:%S UTC")
            expiry = monthly_cycle_end(member).strftime("%Y-%m-%d %H:%M:%S UTC")
            connection.execute(
                "INSERT INTO traffic_packages (owner_id, bytes, cycle_start, expires_at, note, created_at) "
                "VALUES (?, 100, ?, ?, '', ?)",
                (member_id, cycle, expiry, now()),
            )
            connection.commit()

            total, items = package_breakdown(connection, member, 150)
            self.assertEqual(total, 100)
            self.assertEqual(items[0]["used"], 50)
            self.assertFalse(items[0]["exhausted"])
            # 100 base + 100 package covers 150, so the account is not throttled
            self.assertEqual(desired_pause_reason(member, 150, bonus_bytes=total), "")

            total, items = package_breakdown(connection, member, 250)
            self.assertEqual(items[0]["used"], 100)
            self.assertTrue(items[0]["exhausted"])
            self.assertEqual(desired_pause_reason(member, 250, bonus_bytes=total), "quota")

            # next billing cycle: the package is gone, only the plan quota remains
            next_cycle = monthly_cycle_end(member) + timedelta(seconds=1)
            total_next, items_next = package_breakdown(connection, member, 0, next_cycle)
            self.assertEqual(total_next, 0)
            self.assertEqual(items_next, [])
        finally:
            connection.close()

    def test_package_endpoints_are_admin_only_and_deletable(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
        finally:
            connection.close()
        # a plain user cannot hand themselves free quota
        member = self.web.test_client()
        self.login(member, "member", "MemberPass!2026")
        member_token = csrf_token(member.get("/profile"))
        self.assertEqual(
            member.post(f"/users/{member_id}/packages", data={"csrf_token": member_token, "size_gib": "10"}).status_code,
            403,
        )
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        token = csrf_token(admin.get("/users"))
        # an unlimited account has nothing to extend, so the panel refuses
        admin.post(f"/users/{member_id}/packages", data={"csrf_token": token, "size_gib": "1"})
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM traffic_packages WHERE owner_id=?", (member_id,)
                ).fetchone()[0],
                0,
            )
            connection.execute(
                "UPDATE users SET monthly_quota_bytes=? WHERE id=?", (100 * 1024 ** 3, member_id)
            )
            connection.commit()
        finally:
            connection.close()
        admin.post(f"/users/{member_id}/packages", data={"csrf_token": token, "size_gib": "1"})
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            package_id = connection.execute(
                "SELECT id FROM traffic_packages WHERE owner_id=?", (member_id,)
            ).fetchone()[0]
        finally:
            connection.close()
        admin.post(f"/users/{member_id}/packages/{package_id}/delete", data={"csrf_token": token})
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            left = connection.execute(
                "SELECT COUNT(*) FROM traffic_packages WHERE owner_id=?", (member_id,)
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(left, 0)


    def test_update_status_staleness_is_detected(self):
        from app import update_status_is_stale

        self.assertTrue(update_status_is_stale({"phase": "installing", "at": "2020-01-01 00:00:00 UTC"}))
        self.assertFalse(update_status_is_stale({"phase": "installing", "at": now()}))
        # an unparsable stamp must not wedge the updater forever
        self.assertTrue(update_status_is_stale({"phase": "installing"}))

    def test_api_update_refuses_an_older_version(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        token = csrf_token(admin.get("/users"))
        with patch("app.launch_self_update") as launch:
            response = admin.post("/api/update", data={"csrf_token": token, "tag": "v1.0.0"})
        self.assertEqual(response.status_code, 409)
        launch.assert_not_called()

    def test_launch_self_update_blocks_on_a_fresh_status(self):
        import app as app_module
        from app import launch_self_update

        status_path = Path(self.web.config["DATA_DIR"]) / "update.status"
        status_path.write_text(
            '{"phase":"installing","message":"busy","at":"' + now() + '"}', encoding="utf-8"
        )
        with patch.object(app_module.os, "geteuid", lambda: 0, create=True), \
                patch("app.shutil.which", return_value="/usr/bin/systemd-run"), \
                patch("app.subprocess.Popen") as popen:
            started, message = launch_self_update(self.web, "v9.9.9")
        self.assertFalse(started)
        self.assertIn("正在进行", message)
        popen.assert_not_called()

    def test_self_update_script_keeps_ownership_and_avoids_source(self):
        script = Path(__file__).resolve().parent.parent / "deploy" / "self-update.sh"
        text = script.read_text(encoding="utf-8")
        # P1: the archive carries the CI runner's uid, so the script must root-chown
        self.assertIn("chown -R root:root", text)
        # P7: never source shell generated from the release API response
        self.assertNotIn('. "$WORK/meta"', text)
        self.assertIn('case "$URL" in', text)


    def test_startup_prunes_stale_traffic_buckets(self):
        # P13: a deployment with the policy scheduler disabled still prunes at boot
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            owner = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) "
                "VALUES (0, ?, '2020-01-01 00:00:00 UTC', 10, 0, 10, 0)",
                (owner,),
            )
            connection.commit()
        finally:
            connection.close()
        create_app(
            {
                "TESTING": True,
                "DATA_DIR": self.web.config["DATA_DIR"],
                "DATABASE": self.web.config["DATABASE"],
                "FORWARD_CONFIG": self.web.config["FORWARD_CONFIG"],
                "MAIN_CONFIG": self.web.config["MAIN_CONFIG"],
                "SYSCTL_CONFIG": self.web.config["SYSCTL_CONFIG"],
            }
        )
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            left = connection.execute(
                "SELECT COUNT(*) FROM traffic_buckets WHERE bucket_at < '2021-01-01'"
            ).fetchone()[0]
        finally:
            connection.close()
        self.assertEqual(left, 0)


    def test_billing_counts_logical_directions_once(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            owner = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) "
                "VALUES (0, ?, ?, 40, 10, 500, 500)",
                (owner, now()),
            )
            connection.commit()
            row = connection.execute("SELECT * FROM users WHERE id=?", (owner,)).fetchone()
            # inbound (target -> client) + outbound (client -> target), counted once;
            # the NIC-side rx/tx pair must no longer drive the bill.
            self.assertEqual(measured_monthly_usage(connection, row), 50)
            self.assertEqual(monthly_usage(connection, row), 50)
        finally:
            connection.close()

    def test_accounting_switch_keeps_current_cycle_usage_continuous(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            owner = row["id"]
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) "
                "VALUES (0, ?, ?, 40, 10, 50, 50)",
                (owner, now()),
            )
            # roll the one-time migration back so create_app() performs it again
            connection.execute("DELETE FROM schema_migrations WHERE name='logical_direction_history_v1'")
            connection.execute(
                "UPDATE users SET usage_offset_bytes=0, usage_offset_cycle_start='' WHERE id=?",
                (owner,),
            )
            connection.commit()
        finally:
            connection.close()
        create_app(
            {
                "TESTING": True,
                "DATA_DIR": self.web.config["DATA_DIR"],
                "DATABASE": self.web.config["DATABASE"],
                "FORWARD_CONFIG": self.web.config["FORWARD_CONFIG"],
                "MAIN_CONFIG": self.web.config["MAIN_CONFIG"],
                "SYSCTL_CONFIG": self.web.config["SYSCTL_CONFIG"],
            }
        )
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            row = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            # before the switch the panel showed rx+tx = 100 for this cycle
            self.assertEqual(monthly_usage(connection, row), 100)
            self.assertEqual(int(row["usage_offset_bytes"]), 50)
            # the offset is cycle-scoped: once the cycle rolls over, usage is pure logical
            self.assertEqual(monthly_usage(connection, row, monthly_cycle_end(row)), 0)
        finally:
            connection.close()

    def test_analytics_pages_use_downlink_uplink_wording(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        bandwidth = admin.get("/analytics/bandwidth").get_data(as_text=True)
        traffic = admin.get("/analytics/traffic").get_data(as_text=True)
        dashboard = admin.get("/").get_data(as_text=True)
        self.assertIn("实时下行", bandwidth)
        self.assertIn("实时上行", bandwidth)
        self.assertNotIn("RX 入站", bandwidth)
        self.assertNotIn("TX 出站", bandwidth)
        self.assertIn("上一整点下行", traffic)
        self.assertNotIn("RX 入站", traffic)
        self.assertIn("实时下行带宽", dashboard)
        self.assertNotIn("RX 入站", dashboard)
        script = (Path(__file__).resolve().parent.parent / "static" / "js" / "app.js").read_text(encoding="utf-8")
        self.assertIn("rx: firstFiniteNumber(source.inbound, source.inbound_bytes, source.rx)", script)
        self.assertIn("tx: firstFiniteNumber(source.outbound, source.outbound_bytes, source.tx)", script)

    def test_history_api_exposes_logical_columns(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            owner = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes, rx_bytes, tx_bytes) VALUES (0, ?, ?, 40, 10, 500, 500)",
                (owner, now()),
            )
            connection.commit()
        finally:
            connection.close()
        response = admin.get("/api/history?kind=bandwidth&days=1&scope=all")
        self.assertEqual(response.status_code, 200)
        points = response.get_json()["points"]
        self.assertTrue(points)
        totals = {key: sum(int(point[key] or 0) for point in points) for key in ("inbound", "outbound")}
        self.assertEqual(totals, {"inbound": 40, "outbound": 10})

    def test_tcp_probe_measures_the_connect_time_to_the_target_port(self):
        from monitoring import probe_tcp

        class FakeConnection:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        with patch("monitoring.socket.create_connection", return_value=FakeConnection()) as create, patch(
            "monitoring.time.monotonic", side_effect=[1.0, 1.012]
        ):
            result = probe_tcp("203.0.113.9", 443)
        create.assert_called_once_with(("203.0.113.9", 443), timeout=1.5)
        self.assertEqual(result, {"reachable": True, "latency_ms": 12.0})

    def test_tcp_probe_reports_unreachable_when_connect_fails(self):
        from monitoring import probe_tcp

        with patch("monitoring.socket.create_connection", side_effect=OSError("connection refused")):
            self.assertEqual(probe_tcp("203.0.113.9", 443), {"reachable": False, "latency_ms": None})

    def test_rules_table_shows_cumulative_usage_block_and_enable_switch(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            cursor = connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at) "
                "VALUES (10241, '203.0.113.10', 443, ?, '', '2026-01-01 00:00:00 UTC')", (admin_id,))
            connection.execute("INSERT INTO rule_totals (listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at) VALUES (?, ?, ?, ?, ?)",
                               (10241, admin_id, 3 * 1024 ** 3 + 512 * 1024 ** 2, 3 * 1024 ** 3, now()))
            connection.commit()
        finally:
            connection.close()
        html = admin.get("/rules").get_data(as_text=True)
        self.assertIn("usage-total-value", html)
        self.assertIn("connection-count", html)
        self.assertIn("累计用量", html)
        self.assertIn("启用", html)
        self.assertIn(">操作<", html)
        self.assertNotIn("limit-column", html)

    def test_manual_disabled_rule_reports_manual_pause_reason(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        try:
            member = connection.execute("SELECT * FROM users WHERE username='member'").fetchone()
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, manual_disabled, created_at)
                   VALUES (10242, '203.0.113.11', 443, ?, '', 1, '2026-01-01 00:00:00 UTC')""",
                (member["id"],),
            )
            rule = connection.execute("SELECT * FROM forward_rules WHERE id=?", (cursor.lastrowid,)).fetchone()
            self.assertEqual(desired_rule_pause_reason(rule, dict(member), 0), "manual")
        finally:
            connection.close()

    def test_toggle_rule_route_flips_manual_disabled_and_audits(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10243, '203.0.113.12', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (admin_id,),
            )
            rule_id = cursor.lastrowid
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/"))
        with patch("app.reconcile_rule_state"):
            response = admin.post(f"/rules/{rule_id}/toggle", data={"csrf_token": token})
        self.assertEqual(response.status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            self.assertEqual(
                connection.execute("SELECT manual_disabled FROM forward_rules WHERE id=?", (rule_id,)).fetchone()[0],
                1,
            )
            actions = [row[0] for row in connection.execute("SELECT action FROM audit_events ORDER BY id DESC LIMIT 3")]
        finally:
            connection.close()
        self.assertIn("rule_disabled", actions)

    def test_rule_totals_are_backfilled_from_existing_buckets(self):
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            cursor = connection.execute(
                """INSERT INTO forward_rules
                   (listen_port, destination_ip, destination_port, owner_id, paused_reason, created_at)
                   VALUES (10246, '203.0.113.7', 443, ?, '', '2026-01-01 00:00:00 UTC')""",
                (admin_id,),
            )
            rule_id = cursor.lastrowid
            connection.execute(
                "INSERT INTO traffic_buckets (rule_id, owner_id, bucket_at, inbound_bytes, outbound_bytes) VALUES (?, ?, ?, ?, ?)",
                (rule_id, admin_id, now(), 100, 50),
            )
            connection.execute("DELETE FROM schema_migrations WHERE name='rule_totals_backfill_v1'")
            connection.execute("DELETE FROM rule_totals")
            connection.commit()
        finally:
            connection.close()
        create_app(
            {
                "TESTING": True,
                "DATA_DIR": self.web.config["DATA_DIR"],
                "DATABASE": self.web.config["DATABASE"],
                "FORWARD_CONFIG": self.web.config["FORWARD_CONFIG"],
                "MAIN_CONFIG": self.web.config["MAIN_CONFIG"],
                "SYSCTL_CONFIG": self.web.config["SYSCTL_CONFIG"],
            }
        )
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            row = connection.execute(
                "SELECT inbound_bytes, outbound_bytes FROM rule_totals WHERE listen_port=10246 AND owner_id=?",
                (admin_id,),
            ).fetchone()
        finally:
            connection.close()
        self.assertEqual(tuple(row), (100, 50))

    def test_totals_survive_destination_change_and_reset_when_owner_changes(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            admin_id = connection.execute("SELECT id FROM users WHERE username='admin'").fetchone()[0]
            member_id = connection.execute("SELECT id FROM users WHERE username='member'").fetchone()[0]
            connection.execute("INSERT INTO nodes (id, name, token_hash, status, created_at) VALUES (1, 'test-node', 'hash-totals', 'online', '2026-01-01 00:00:00 UTC')")
            for uid in (admin_id, member_id):
                connection.execute("INSERT INTO node_assignments (node_id, user_id, port_start, port_end, created_at) VALUES (1, ?, 10000, 10999, '2026-01-01 00:00:00 UTC')", (uid,))
            cursor = connection.execute(
                "INSERT INTO forward_rules (listen_port, destination_ip, destination_port, owner_id, node_id, paused_reason, created_at) "
                "VALUES (10111, '203.0.113.5', 443, ?, 1, '', '2026-01-01 00:00:00 UTC')", (admin_id,))
            rule_id = cursor.lastrowid
            connection.execute("INSERT INTO rule_totals (listen_port, owner_id, inbound_bytes, outbound_bytes, updated_at) VALUES (?, ?, ?, ?, ?)", (10111, admin_id, 1000, 200, now()))
            connection.commit()
        finally:
            connection.close()
        token = csrf_token(admin.get("/"))
        def submit(owner_id, destination):
            with (patch("app.NftManager.apply_rules"), patch("app.NftManager.listening_port_in_use", return_value=False), patch("app.NftManager.firewall_open", return_value=[]), patch("app.NftManager.firewall_close", return_value=[])):
                return admin.post(f"/rules/{rule_id}/edit", data={"csrf_token": token, "node_id": "1", "listen_port": "10111", "destination_ip": destination, "destination_port": "443", "owner_id": str(owner_id), "inbound_limit_mbps": "0", "outbound_limit_mbps": "0", "note": ""})
        self.assertEqual(submit(admin_id, "203.0.113.6").status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            row = connection.execute("SELECT inbound_bytes, outbound_bytes FROM rule_totals WHERE listen_port=10111 AND owner_id=?", (admin_id,)).fetchone()
            self.assertEqual(tuple(row), (1000, 200))
        finally:
            connection.close()
        self.assertEqual(submit(member_id, "203.0.113.6").status_code, 302)
        connection = sqlite3.connect(self.web.config["DATABASE"])
        try:
            left = connection.execute("SELECT COUNT(*) FROM rule_totals WHERE listen_port=10111 AND owner_id=?", (admin_id,)).fetchone()[0]
            self.assertEqual(left, 0)
            row = connection.execute("SELECT owner_id FROM forward_rules WHERE id=?", (rule_id,)).fetchone()
            self.assertEqual(row[0], member_id)
        finally:
            connection.close()

    def test_sidebar_marks_the_current_page(self):
        admin = self.web.test_client()
        self.login(admin, "admin", "PreviewOnly!2026")
        for url in ("/", "/analytics/bandwidth", "/analytics/traffic", "/users"):
            html = admin.get(url).get_data(as_text=True)
            actives = re.findall(r'<a class="nav-link[^"]*active[^"]*"[^>]*href="([^"]+)"', html)
            self.assertEqual(len(actives), 1, (url, actives))
            self.assertEqual(actives[0].split("?")[0], url)
