"""Tests for CortexStore (SQLite WAL cross-profile persistence)."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from cortex.store import CortexStore


class TestCortexStore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp.name) / "cortex.db"
        self.store_herald = CortexStore(self.db_path)
        self.store_analyst = CortexStore(self.db_path)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cross_profile_visibility_and_watermark(self) -> None:
        w0 = self.store_herald.get_watchers_watermark()
        rec = self.store_analyst.upsert_watcher(
            watcher_id="w_caddy",
            watcher_type="log_tail",
            config={"path": "/var/log/caddy.log", "source": "caddy"},
        )
        self.assertEqual(rec.id, "w_caddy")
        self.assertGreater(self.store_herald.get_watchers_watermark(), w0)
        watchers = self.store_herald.list_watchers()
        self.assertEqual([w.id for w in watchers], ["w_caddy"])

        toggled = self.store_analyst.set_watcher_enabled("w_caddy")
        self.assertIsNotNone(toggled)
        self.assertFalse(toggled.enabled)
        self.assertEqual(self.store_herald.list_watchers(enabled_only=True), [])

        self.assertTrue(self.store_analyst.delete_watcher("w_caddy"))
        self.assertEqual(self.store_herald.list_watchers(), [])

    def test_rules_cooldown_and_event_log_trim(self) -> None:
        r = self.store_analyst.upsert_rule(
            rule_id="r_502",
            name="Caddy 502 spike",
            source="caddy",
            condition="Spike in HTTP 502 errors",
            severity="high",
            cooldown_seconds=60,
        )
        self.assertEqual(r.id, "r_502")
        self.assertEqual(len(self.store_herald.list_rules(source="caddy", enabled_only=True)), 1)

        self.assertTrue(self.store_herald.try_acquire_cooldown("r_502", "caddy", 60, now=1000.0))
        self.assertFalse(self.store_herald.try_acquire_cooldown("r_502", "caddy", 60, now=1030.0))
        self.assertTrue(self.store_herald.try_acquire_cooldown("r_502", "caddy", 60, now=1061.0))

        for i in range(5):
            self.store_herald.record_event(
                source="caddy", rule_id="r_502", decision="log", excerpt=f"line {i}", max_rows=3
            )
        logs = self.store_analyst.query_log(limit=10)
        self.assertEqual(len(logs), 3)
        self.assertEqual(logs[0]["excerpt"], "line 4")

    def test_escalation_dedup_digest_numeric_delta_anchor_and_entity(self) -> None:
        rule_digest = self.store_herald.upsert_rule(
            rule_id="r_dig",
            name="Digest rule",
            source="svc",
            condition="err",
            dedup_window_seconds=1800,
            dedup_mode="digest",
        )
        ok1, sup1 = self.store_herald.check_and_record_escalation_dedup(
            rule=rule_digest, source="svc", digest="abc", numeric_value=None, now=100.0
        )
        self.assertEqual((ok1, sup1), (True, 0))
        ok2, sup2 = self.store_herald.check_and_record_escalation_dedup(
            rule=rule_digest, source="svc", digest="abc", numeric_value=None, now=200.0
        )
        self.assertEqual((ok2, sup2), (False, 1))
        ok3, sup3 = self.store_herald.check_and_record_escalation_dedup(
            rule=rule_digest, source="svc", digest="def", numeric_value=None, now=300.0
        )
        self.assertEqual((ok3, sup3), (True, 1))

        # Numeric delta with anchor comparison (no creeping drift) and entity isolation
        rule_num = self.store_herald.upsert_rule(
            rule_id="r_num",
            name="Mem rule",
            source="docker_mem",
            condition="mem > 80%",
            dedup_window_seconds=1800,
            dedup_mode="numeric_delta",
            dedup_field="output.mem_pct",
            dedup_delta=5.0,
            dedup_key_field="output.container",
        )
        self.assertEqual(
            self.store_herald.check_and_record_escalation_dedup(
                rule=rule_num, source="docker_mem", digest="d1", numeric_value=81.0, entity_key="api", now=1000.0
            ),
            (True, 0),
        )
        # 83.0 is < 5.0 above anchor 81.0 -> suppressed
        self.assertEqual(
            self.store_herald.check_and_record_escalation_dedup(
                rule=rule_num, source="docker_mem", digest="d2", numeric_value=83.0, entity_key="api", now=1100.0
            ),
            (False, 1),
        )
        # 85.5 is still < 5.0 above anchor 81.0 (4.5) -> suppressed (anchor did NOT drift to 83.0)
        self.assertEqual(
            self.store_herald.check_and_record_escalation_dedup(
                rule=rule_num, source="docker_mem", digest="d3", numeric_value=85.5, entity_key="api", now=1200.0
            ),
            (False, 2),
        )
        # Different entity "worker" still escalates immediately
        self.assertEqual(
            self.store_herald.check_and_record_escalation_dedup(
                rule=rule_num, source="docker_mem", digest="d4", numeric_value=82.0, entity_key="worker", now=1250.0
            ),
            (True, 0),
        )
        # 86.0 is >= 5.0 above anchor 81.0 -> escalates and resets anchor to 86.0
        self.assertEqual(
            self.store_herald.check_and_record_escalation_dedup(
                rule=rule_num, source="docker_mem", digest="d5", numeric_value=86.0, entity_key="api", now=1300.0
            ),
            (True, 2),
        )
        # Window expiry re-escalates even when unchanged
        self.assertEqual(
            self.store_herald.check_and_record_escalation_dedup(
                rule=rule_num, source="docker_mem", digest="d5", numeric_value=86.0, entity_key="api", now=3200.0
            ),
            (True, 0),
        )


if __name__ == "__main__":
    unittest.main()
