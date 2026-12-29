"""Testes automatizados para multivendor-config-backup."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import config_backup as cb


class TestMultivendorConfigBackup(unittest.TestCase):
    def test_audit_cisco_clean_config(self) -> None:
        cfg = (Path(__file__).parent / "sample_configs" / "core-cisco-01.cfg").read_text(encoding="utf-8")
        score, findings = cb.audit_config("cisco_ios", cfg)
        self.assertEqual(score, 100)
        self.assertEqual(findings, [])

    def test_audit_huawei_detects_telnet_and_snmp(self) -> None:
        cfg = (Path(__file__).parent / "sample_configs" / "agg-huawei-01.cfg").read_text(encoding="utf-8")
        score, findings = cb.audit_config("huawei_vrp", cfg)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC-001", rule_ids)  # Telnet
        self.assertIn("SEC-002", rule_ids)  # SNMP public
        self.assertEqual(score, 50)

    def test_audit_mikrotik_detects_http_and_missing_ntp(self) -> None:
        cfg = (Path(__file__).parent / "sample_configs" / "edge-mikrotik-01.cfg").read_text(encoding="utf-8")
        score, findings = cb.audit_config("mikrotik_routeros", cfg)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("SEC-003", rule_ids)  # HTTP enabled
        self.assertIn("GOV-001", rule_ids)  # NTP missing
        self.assertEqual(score, 60)

    def test_backup_versioning_and_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            backup_root = tmp / "backups"
            cfg_file = tmp / "rtr.cfg"
            cfg_file.write_text("hostname rtr-01\nntp server 192.0.2.123\nlogging host 192.0.2.200\n", encoding="utf-8")

            device = cb.NetworkDevice(
                name="rtr-01",
                host="192.0.2.1",
                vendor="cisco_ios",
                sample_config="rtr.cfg",
            )

            first = cb.process_device(device, backup_root, tmp, simulate=True, username="", password="")
            self.assertTrue(first.success)
            self.assertFalse(first.drift_detected)

            # Simula alteração de configuração (config drift)
            cfg_file.write_text(
                "hostname rtr-01\nntp server 192.0.2.123\nlogging host 192.0.2.200\nsnmp-server community public RO\n",
                encoding="utf-8",
            )
            second = cb.process_device(device, backup_root, tmp, simulate=True, username="", password="")
            self.assertTrue(second.success)
            self.assertTrue(second.drift_detected)
            self.assertGreater(second.diff_lines_added, 0)
            self.assertTrue(any(f.rule_id == "SEC-002" for f in second.findings))

    def test_cli_simulated_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            exit_code = cb.main(
                [
                    "--simulate",
                    "--backup-dir",
                    str(tmp / "backups"),
                    "--report-dir",
                    str(tmp / "reports"),
                ]
            )
            self.assertEqual(exit_code, 0)
            self.assertTrue((tmp / "reports" / "audit_report.md").exists())
            data = json.loads((tmp / "reports" / "audit_report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(data), 3)


if __name__ == "__main__":
    unittest.main()
