"""
Unit tests for network_security_test.py.

Covers only the testable-without-network surface:
  - load_config() / YAML parsing
  - TestReport / TestResult counting logic
  - Pure IP helpers (_auto_probe_ip, _subnet_prefixlen)
"""

import os
import sys
import time

import pytest

# Add repo root to path so we can import the single-file module.
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import network_security_test as nst

EXAMPLE_CONFIG = os.path.join(
    os.path.dirname(__file__), "..", "network_config.example.yaml"
)


# ─────────────────────────────────────────────────────────────────────────────
# 1. Config loading
# ─────────────────────────────────────────────────────────────────────────────

class TestConfigLoading:
    def test_example_config_loads(self):
        cfg, path = nst.load_config(EXAMPLE_CONFIG)
        assert isinstance(cfg, nst.Config)
        assert os.path.realpath(path) == os.path.realpath(EXAMPLE_CONFIG)

    def test_example_config_has_trunk_interface(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        assert cfg.trunk_interface != ""

    def test_example_config_wan_ip_is_empty_string(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        assert cfg.wan_ip == ""

    def test_example_config_expected_dns_server(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        # The example file has a value set; just assert it's a string.
        assert isinstance(cfg.expected_dns_server, str)

    def test_example_config_has_vlans(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        assert len(cfg.vlans) >= 1

    def test_example_config_vlans_are_vlan_objects(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        for vlan in cfg.vlans.values():
            assert isinstance(vlan, nst.VLAN)
            assert vlan.vlan_id > 0
            assert "/" in vlan.subnet
            assert vlan.gateway != ""

    def test_example_config_has_access_rules(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        assert len(cfg.access_rules) >= 1

    def test_example_config_access_rules_shape(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        for rule in cfg.access_rules:
            src, dst, allowed = rule
            assert isinstance(src, str)
            assert isinstance(dst, str)
            assert isinstance(allowed, bool)

    def test_example_config_management_endpoints(self):
        cfg, _ = nst.load_config(EXAMPLE_CONFIG)
        for ep in cfg.management_endpoints:
            assert "name" in ep
            assert "host" in ep
            assert isinstance(ep["ports"], list)

    def test_minimal_yaml_does_not_crash(self, tmp_path):
        """load_config() must not crash when all optional keys are absent."""
        minimal = tmp_path / "minimal.yaml"
        minimal.write_text("trunk_interface: eth99\n")
        cfg, path = nst.load_config(str(minimal))
        assert cfg.trunk_interface == "eth99"
        assert cfg.vlans == {}
        assert cfg.access_rules == []

    def test_empty_yaml_uses_defaults(self, tmp_path):
        """An empty YAML file yields a Config with built-in defaults."""
        empty = tmp_path / "empty.yaml"
        empty.write_text("{}\n")
        cfg, _ = nst.load_config(str(empty))
        assert isinstance(cfg, nst.Config)
        assert cfg.wan_ip == ""
        assert cfg.ping_count == 2  # default value from dataclass


# ─────────────────────────────────────────────────────────────────────────────
# 2. TestReport / TestResult counting
# ─────────────────────────────────────────────────────────────────────────────

class TestReportModel:
    def _make_report(self):
        report = nst.TestReport()
        report.start_time = time.time()
        return report

    def test_empty_report_has_zero_counts(self):
        r = self._make_report()
        assert r.passed == 0
        assert r.failed == 0
        assert r.skipped == 0
        assert r.errors == 0
        assert r.total == 0

    def test_counts_after_mixed_results(self):
        r = self._make_report()
        r.add(nst.TestResult("a", nst.Status.PASS))
        r.add(nst.TestResult("b", nst.Status.PASS))
        r.add(nst.TestResult("c", nst.Status.FAIL))
        r.add(nst.TestResult("d", nst.Status.SKIP))
        r.add(nst.TestResult("e", nst.Status.ERROR))
        assert r.passed == 2
        assert r.failed == 1
        assert r.skipped == 1
        assert r.errors == 1
        assert r.total == 5

    def test_total_equals_sum_of_all_statuses(self):
        r = self._make_report()
        for status in [nst.Status.PASS, nst.Status.FAIL, nst.Status.SKIP, nst.Status.ERROR]:
            r.add(nst.TestResult("x", status))
        assert r.total == r.passed + r.failed + r.skipped + r.errors

    def test_duration_is_non_negative(self):
        r = self._make_report()
        r.end_time = time.time()
        assert r.duration >= 0.0

    def test_duration_reflects_elapsed_time(self):
        r = self._make_report()
        r.start_time = 1000.0
        r.end_time = 1005.5
        assert r.duration == pytest.approx(5.5)

    def test_tags_stored_on_result(self):
        result = nst.TestResult("check", nst.Status.PASS, tags=["vlan", "dns"])
        assert "vlan" in result.tags
        assert "dns" in result.tags

    def test_result_detail_fields(self):
        result = nst.TestResult(
            "check", nst.Status.FAIL,
            detail="host unreachable",
            expected="reachable",
            actual="timeout",
        )
        assert result.detail == "host unreachable"
        assert result.expected == "reachable"
        assert result.actual == "timeout"


# ─────────────────────────────────────────────────────────────────────────────
# 3. Pure IP helpers
# ─────────────────────────────────────────────────────────────────────────────

def _vlan(subnet: str, gateway: str, probe_ip: str = "") -> nst.VLAN:
    """Minimal VLAN fixture for IP helper tests."""
    return nst.VLAN(
        name="test",
        vlan_id=10,
        subnet=subnet,
        gateway=gateway,
        test_host="",
        probe_ip=probe_ip,
    )


class TestIPHelpers:
    def test_auto_probe_ip_default_offset(self):
        vlan = _vlan("192.168.10.0/24", "192.168.10.1")
        assert nst._auto_probe_ip(vlan) == "192.168.10.200"

    def test_auto_probe_ip_respects_explicit_probe_ip(self):
        vlan = _vlan("192.168.10.0/24", "192.168.10.1", probe_ip="192.168.10.99")
        assert nst._auto_probe_ip(vlan) == "192.168.10.99"

    def test_auto_probe_ip_different_subnet(self):
        vlan = _vlan("10.0.20.0/24", "10.0.20.1")
        assert nst._auto_probe_ip(vlan) == "10.0.20.200"

    def test_auto_probe_ip_slash16(self):
        vlan = _vlan("172.16.0.0/16", "172.16.0.1")
        # network_address + 200 on a /16
        assert nst._auto_probe_ip(vlan) == "172.16.0.200"

    def test_subnet_prefixlen_24(self):
        vlan = _vlan("192.168.10.0/24", "192.168.10.1")
        assert nst._subnet_prefixlen(vlan) == 24

    def test_subnet_prefixlen_16(self):
        vlan = _vlan("10.0.0.0/16", "10.0.0.1")
        assert nst._subnet_prefixlen(vlan) == 16

    def test_subnet_prefixlen_8(self):
        vlan = _vlan("10.0.0.0/8", "10.0.0.1")
        assert nst._subnet_prefixlen(vlan) == 8
