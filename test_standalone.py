"""Standalone unit tests for dd2vm (zero access to parent repository required)."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import dd2vm  # noqa: E402


class TestDD2VMStandalone(unittest.TestCase):
    def test_zero_sovereign_core_dependency(self) -> None:
        self.assertNotIn("sovereign_core", sys.modules)
        source = (HERE / "dd2vm.py").read_text(encoding="utf-8")
        self.assertNotIn("sovereign_core", source)

    def test_compile_cpu_rollup_and_negated_tag(self) -> None:
        res = dd2vm.compile_dd_query(
            "avg(last_5m):avg:system.cpu.user{env:prod,!role:canary} by {host}.rollup(avg, 60) > 85"
        )
        self.assertTrue(res["mapped"])
        self.assertEqual(res["warning"], "")
        self.assertEqual(
            res["metricsql"],
            'avg_over_time((avg by (host) (avg_over_time(system.cpu.user{env="prod",role!="canary"}[60s])))[5m]) > 85',
        )

    def test_compile_trace_error_ratio(self) -> None:
        q = (
            "sum(last_15m):(sum:trace.web.request.errors{env:prod} by {service}.as_count() / "
            "sum:trace.web.request.hits{env:prod} by {service}.as_count()) * 100 >= 2.5"
        )
        res = dd2vm.compile_dd_query(q)
        self.assertTrue(res["mapped"])
        self.assertIn('increase(trace.web.request.errors{env="prod"}[1m])', res["metricsql"])
        self.assertIn("sum_over_time((", res["metricsql"])
        self.assertTrue(res["metricsql"].endswith(">= 2.5"))

    def test_compile_p99_latency_and_rate(self) -> None:
        p99 = dd2vm.compile_dd_query("avg(last_5m):p99:http.latency{env:prod,service:checkout} by {region} > 1.2")
        self.assertTrue(p99["mapped"])
        self.assertEqual(
            p99["metricsql"],
            'avg_over_time((quantile by (region) (0.99, http.latency{env="prod",service="checkout"}))[5m]) > 1.2',
        )

        rate_q = dd2vm.compile_dd_query(
            "avg(last_10m):sum:http.requests{env:prod,region IN (us-east-1,us-west-2)} by {service}.as_rate() > 5000"
        )
        self.assertTrue(rate_q["mapped"])
        self.assertIn('region=~"us-east-1|us-west-2"', rate_q["metricsql"])
        self.assertIn("rate(http.requests{", rate_q["metricsql"])

        per_sec = dd2vm.compile_dd_query("ewma_5(per_second(sum:kafka.consumer.messages{env:prod} by {topic}))")
        self.assertTrue(per_sec["mapped"])
        self.assertIn("smooth_exponential(rate(", per_sec["metricsql"])

    def test_red_flag_quarantine_zero_silent_drops(self) -> None:
        anom = dd2vm.compile_dd_query(
            "avg(last_1h):anomalies(avg:system.cpu.user{env:prod} by {host}, 'agile', 2) >= 1"
        )
        self.assertFalse(anom["mapped"])
        self.assertIn("anomalies", anom["unmapped_functions"])
        self.assertIn("UNMAPPED FUNCTION", anom["warning"])

        fcst = dd2vm.compile_dd_query("forecast(avg:system.disk.in_use{env:prod}, 'linear', 1)")
        self.assertFalse(fcst["mapped"])
        self.assertIn("forecast", fcst["unmapped_functions"])

        bad = dd2vm.compile_dd_query("avg:system.cpu.user{env:prod")
        self.assertFalse(bad["mapped"])
        self.assertIn("PARSE_ERROR", bad["warning"])

    def test_translate_sample_monitors_fixture(self) -> None:
        sample = HERE / "examples" / "sample_datadog_monitors.json"
        self.assertTrue(sample.is_file())
        report = dd2vm.translate_monitors_and_dashboards(sample)
        cov = report["coverage"]
        self.assertEqual(cov["total_monitors"], 7)
        self.assertEqual(cov["mapped_monitors"], 5)
        self.assertEqual(cov["unmapped_monitors"], 2)
        self.assertIn("DD_100401_", report["vmalert_yaml"])
        self.assertIn("DD_100403_", report["vmalert_yaml"])
        self.assertIn("[RED FLAG] UNMAPPED DATADOG MONITORS", report["vmalert_yaml"])
        self.assertIn("anomalies", report["vmalert_yaml"])
        self.assertIn("log alert", report["vmalert_yaml"])

    def test_shadow_config_enforces_non_blocking_safety_gates(self) -> None:
        bundle = dd2vm.build_shadow_bundle(vpc_host="10.0.42.10")
        self.assertTrue(bundle["safety_gate"]["passed"])
        self.assertIn('"is_reliable":false', bundle["oneline_env"])
        self.assertIn('"is_reliable":false', bundle["vector_yaml"])
        self.assertIn("when_full: drop_newest", bundle["vector_yaml"])
        self.assertGreaterEqual(bundle["vector_yaml"].count("when_full: drop_newest"), 2)
        self.assertIn("/insert/datadog/api/v2/logs", bundle["vector_yaml"])
        self.assertIn("/datadog/api/v1/series", bundle["vector_yaml"])
        self.assertIn("is_reliable: false", bundle["datadog_yaml"])

    def test_cli_subprocess_in_isolated_directory(self) -> None:
        with tempfile.TemporaryDirectory(prefix="dd2vm_cli_test_") as td:
            out_dir = Path(td) / "out"
            env = {"PATH": subprocess.os.environ.get("PATH", ""), "PYTHONPATH": ""}

            p1 = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::ResourceWarning",
                    str(HERE / "dd2vm.py"),
                    "translate",
                    "--monitors",
                    str(HERE / "examples" / "sample_datadog_monitors.json"),
                    "--out-dir",
                    str(out_dir),
                ],
                cwd=td,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            data = json.loads(p1.stdout)
            self.assertEqual(data["coverage"]["mapped_monitors"], 5)
            self.assertEqual(len(data["quarantined_red_flags"]), 2)
            self.assertTrue((out_dir / "vmalert_rules.yml").is_file())
            self.assertTrue((out_dir / "translation_report.json").is_file())

            sh_dir = Path(td) / "shadow"
            p2 = subprocess.run(
                [
                    sys.executable,
                    "-W",
                    "error::ResourceWarning",
                    str(HERE / "dd2vm.py"),
                    "shadow-config",
                    "--vpc-host",
                    "10.0.10.50",
                    "--out-dir",
                    str(sh_dir),
                ],
                cwd=td,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            sh_data = json.loads(p2.stdout)
            self.assertTrue(sh_data["safety_gate"]["passed"])
            self.assertIn('"is_reliable":false', (sh_dir / "shadow_env.sh").read_text(encoding="utf-8"))
            self.assertIn("when_full: drop_newest", (sh_dir / "vector.yaml").read_text(encoding="utf-8"))

    def test_compose_file_safe_defaults(self) -> None:
        compose = (HERE / "docker-compose.shadow.yml").read_text(encoding="utf-8")
        for marker in ("vector:", "victorialogs:", "victoriametrics:", "vmalert:", "127.0.0.1"):
            self.assertIn(marker, compose)


if __name__ == "__main__":
    unittest.main()
