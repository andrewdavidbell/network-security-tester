#!/usr/bin/env python3
"""
Home Network Security Assertion Tester
=======================================
Asserts security properties of a home network: VLAN isolation, firewall
posture, DNS security, service exposure, and more.

MULTI-VLAN PROBING — three strategies, auto-detected by platform:

  macOS (native VLAN interfaces):
    Creates VLAN sub-interfaces on your Mac's NIC using ifconfig, assigns
    each a static IP, and probes from that IP using source-bound ping/nc.
    No Docker needed. Requires a trunk port on your switch.

  Linux (Docker macvlan):
    Spins up ephemeral Alpine containers attached to each VLAN via Docker
    macvlan networks on a trunk NIC. Requires Docker and a trunk port.

  SSH (cross-platform fallback):
    SSH into a host on each VLAN to run probes from that perspective.

  Local (last resort):
    Probes from the runner's own VLAN. Results are flagged as unreliable.

Setup:
  1. Connect your machine to a switch trunk port carrying all VLAN tags.
  2. Find the NIC name:
       macOS:  networksetup -listallhardwareports   (typically en0 or en1)
       Linux:  ip link show
  3. Copy network_config.example.yaml to network_config.yaml and edit it.
  5. Run:
       sudo python3 network_security_test.py --verbose
       sudo python3 network_security_test.py --probe native --verbose   # force macOS native
       sudo python3 network_security_test.py --probe docker --verbose   # force Linux Docker

Usage:
  sudo python3 network_security_test.py                      # auto-detect
  sudo python3 network_security_test.py --probe native       # macOS VLAN interfaces
  sudo python3 network_security_test.py --probe docker       # Linux Docker macvlan
  sudo python3 network_security_test.py --probe ssh          # SSH only
  sudo python3 network_security_test.py --probe local        # local-only
  sudo python3 network_security_test.py --json               # CI output
  sudo python3 network_security_test.py --dry-run            # preview
  sudo python3 network_security_test.py --tags vlan,dns      # run subsets
  sudo python3 network_security_test.py --skip-tags hopping  # skip scapy tests
  sudo python3 network_security_test.py --keep-interfaces    # don't tear down (debug)

Requirements:
  - Python 3.8+
  - Root/sudo
  - macOS: nothing else (ifconfig, ping, nc are built-in)
  - Linux: Docker for macvlan mode; scapy for VLAN-hop tests; nmap for WAN scan

Note: This script is for testing YOUR OWN NETWORK only.
"""

from __future__ import annotations

import argparse
import atexit
import ipaddress
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import textwrap
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


# ═════════════════════════════════════════════════════════════════════════════
# PLATFORM DETECTION
# ═════════════════════════════════════════════════════════════════════════════

IS_MACOS = sys.platform == "darwin"
IS_LINUX = sys.platform.startswith("linux")


# ═════════════════════════════════════════════════════════════════════════════
# CONFIGURATION — loaded from YAML file
# ═════════════════════════════════════════════════════════════════════════════

DEFAULT_CONFIG_PATHS = [
    "network_config.yaml",
    "network_config.yml",
    os.path.expanduser("~/.config/network_security_test/config.yaml"),
    "/etc/network_security_test/config.yaml",
]


@dataclass
class VLAN:
    """Represents a single VLAN / network segment."""
    name: str
    vlan_id: int
    subnet: str
    gateway: str
    test_host: str
    probe_ip: str = ""
    client_isolation: bool = False  # if True, gateway unreachable is expected (e.g. guest)
    ssh_probe_host: str = ""
    ssh_user: str = "pi"
    ssh_key: str = "~/.ssh/id_rsa"


@dataclass
class Config:
    """All configuration loaded from the YAML file."""
    trunk_interface: str = "en0" if IS_MACOS else "eth0"
    trunk_mac: str = ""  # if set, resolved to an interface name at startup
    vlans: dict[str, VLAN] = field(default_factory=dict)
    access_rules: list[tuple[str, str, bool]] = field(default_factory=list)
    management_endpoints: list[dict] = field(default_factory=list)
    management_allowed_vlans: list[str] = field(default_factory=list)
    wan_ip: str = ""
    wan_allowed_ports: list[int] = field(default_factory=list)
    wan_scan_ports: list[int] = field(default_factory=lambda: [
        21, 22, 23, 25, 53, 80, 443, 445, 993, 995,
        3306, 3389, 5900, 8080, 8443, 51820,
    ])
    expected_dns_server: str = ""
    assert_dns_hijack_protection: bool = True
    upnp_should_be_disabled: bool = True
    assert_mdns_isolation: bool = True
    native_vlan_id: int = 1
    hop_target_vlan_ids: list[int] = field(default_factory=lambda: [10, 20, 30, 40, 50, 99])
    probe_image: str = "alpine:3.19"
    docker_prefix: str = "netassert"
    ping_timeout: int = 2
    ping_count: int = 2
    ssh_timeout: int = 5
    tcp_probe_ports: list[int] = field(default_factory=lambda: [22, 80, 443, 8443])


def _load_yaml(path: str) -> dict:
    """Load YAML config. Requires PyYAML (pip install pyyaml)."""
    try:
        import yaml
    except ImportError:
        print("  !! PyYAML is required to parse the config file.")
        print("     Install it with: pip install pyyaml")
        sys.exit(1)

    with open(path) as f:
        return yaml.safe_load(f) or {}


def load_config(path: Optional[str] = None) -> tuple[Config, str]:
    """
    Load configuration from a YAML file.
    Falls back to built-in defaults if no config file is found.
    """
    # Find config file
    if path:
        candidates = [path]
    else:
        candidates = DEFAULT_CONFIG_PATHS

    config_path = None
    for p in candidates:
        if os.path.isfile(p):
            config_path = p
            break

    if not config_path:
        print(f"  !! No config file found. Searched: {candidates}")
        print(f"     Create one with: python3 {sys.argv[0]} --init-config")
        sys.exit(1)

    try:
        raw = _load_yaml(config_path)
    except Exception as exc:
        print(f"  !! Failed to parse {config_path}: {exc}")
        sys.exit(1)

    cfg = Config()

    # Scalars
    cfg.trunk_interface = raw.get("trunk_interface", cfg.trunk_interface)
    cfg.trunk_mac = str(raw.get("trunk_mac", cfg.trunk_mac) or "")
    cfg.wan_ip = str(raw.get("wan_ip", cfg.wan_ip) or "")
    cfg.expected_dns_server = str(raw.get("expected_dns_server", cfg.expected_dns_server))
    cfg.assert_dns_hijack_protection = bool(raw.get("assert_dns_hijack_protection",
                                                     cfg.assert_dns_hijack_protection))
    cfg.upnp_should_be_disabled = bool(raw.get("upnp_should_be_disabled",
                                                cfg.upnp_should_be_disabled))
    cfg.assert_mdns_isolation = bool(raw.get("assert_mdns_isolation",
                                             cfg.assert_mdns_isolation))
    cfg.native_vlan_id = int(raw.get("native_vlan_id", cfg.native_vlan_id))
    cfg.probe_image = str(raw.get("probe_image", cfg.probe_image))
    cfg.docker_prefix = str(raw.get("docker_prefix", cfg.docker_prefix))
    cfg.ping_timeout = int(raw.get("ping_timeout", cfg.ping_timeout))
    cfg.ping_count = int(raw.get("ping_count", cfg.ping_count))
    cfg.ssh_timeout = int(raw.get("ssh_timeout", cfg.ssh_timeout))

    # Lists of ints
    for attr in ("wan_allowed_ports", "wan_scan_ports", "hop_target_vlan_ids",
                 "tcp_probe_ports"):
        if attr in raw and isinstance(raw[attr], list):
            setattr(cfg, attr, [int(x) for x in raw[attr]])

    # VLANs
    if "vlans" in raw and isinstance(raw["vlans"], dict):
        for vname, vdata in raw["vlans"].items():
            if not isinstance(vdata, dict):
                continue
            cfg.vlans[vname] = VLAN(
                name=vname,
                vlan_id=int(vdata.get("vlan_id", 0)),
                subnet=str(vdata.get("subnet", "")),
                gateway=str(vdata.get("gateway", "")),
                test_host=str(vdata.get("test_host", "")),
                probe_ip=str(vdata.get("probe_ip", "")),
                client_isolation=bool(vdata.get("client_isolation", False)),
                ssh_probe_host=str(vdata.get("ssh_probe_host", "")),
                ssh_user=str(vdata.get("ssh_user", "pi")),
                ssh_key=str(vdata.get("ssh_key", "~/.ssh/id_rsa")),
            )

    # Access rules: [[src, dst, bool], ...]
    if "access_rules" in raw and isinstance(raw["access_rules"], list):
        cfg.access_rules = []
        for rule in raw["access_rules"]:
            if isinstance(rule, list) and len(rule) == 3:
                cfg.access_rules.append((str(rule[0]), str(rule[1]), bool(rule[2])))

    # Management endpoints
    if "management_endpoints" in raw and isinstance(raw["management_endpoints"], list):
        cfg.management_endpoints = []
        for ep in raw["management_endpoints"]:
            if isinstance(ep, dict):
                ports = ep.get("ports", [])
                if isinstance(ports, list):
                    ports = [int(p) for p in ports]
                cfg.management_endpoints.append({
                    "name": str(ep.get("name", "")),
                    "host": str(ep.get("host", "")),
                    "ports": ports,
                })

    if "management_allowed_vlans" in raw and isinstance(raw["management_allowed_vlans"], list):
        cfg.management_allowed_vlans = [str(v) for v in raw["management_allowed_vlans"]]

    return cfg, config_path


def resolve_trunk_by_mac(mac: str) -> Optional[str]:
    """
    Return the interface name whose Ethernet address matches `mac`.
    Tries networksetup (macOS) first, then falls back to ifconfig.
    Returns None if no match is found.
    """
    mac_norm = mac.lower().strip()
    if IS_MACOS:
        r = _run(["networksetup", "-listallhardwareports"], timeout=5)
        if r.returncode == 0:
            iface = None
            for line in r.stdout.splitlines():
                line = line.strip()
                if line.startswith("Device:"):
                    iface = line.split(":", 1)[1].strip()
                elif line.startswith("Ethernet Address:") and iface:
                    if line.split(":", 1)[1].strip().lower() == mac_norm:
                        return iface
    # Fallback: parse ifconfig -a
    r = _run([IFCONFIG, "-a"], timeout=5)
    if r.returncode == 0:
        current = None
        for line in r.stdout.splitlines():
            m = re.match(r"^(\S+):", line)
            if m:
                current = m.group(1)
            elif current:
                parts = line.split()
                for i, p in enumerate(parts):
                    if p in ("ether", "lladdr") and i + 1 < len(parts):
                        if parts[i + 1].lower() == mac_norm:
                            return current
    return None


def write_default_config(path: str):
    """Write a default config file that users can customise."""
    # Read the template from the installed default
    template_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                 "network_config.yaml")
    if os.path.isfile(template_path):
        import shutil as _shutil
        _shutil.copy2(template_path, path)
    else:
        # Generate a minimal one inline
        with open(path, "w") as f:
            f.write("# Generated by network_security_test.py --init-config\n")
            f.write("# See documentation for full options.\n\n")
            f.write(f'trunk_interface: {"en0" if IS_MACOS else "eth0"}\n\n')
            f.write("vlans:\n")
            f.write("  example:\n")
            f.write("    vlan_id: 10\n")
            f.write('    subnet: "192.168.10.0/24"\n')
            f.write('    gateway: "192.168.10.1"\n')
            f.write('    test_host: "192.168.10.100"\n\n')
            f.write("access_rules:\n")
            f.write("  # - [source_vlan, dest_vlan, true/false]\n\n")
    print(f"  Config written to: {path}")
    print(f"  Edit it to match your network, then run the script.")


# Module-level config — populated in main()
CFG: Config = Config()


# ═════════════════════════════════════════════════════════════════════════════
# TEST ENGINE
# ═════════════════════════════════════════════════════════════════════════════

class Status(Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    SKIP = "SKIP"
    ERROR = "ERROR"


@dataclass
class TestResult:
    name: str
    status: Status
    detail: str = ""
    expected: str = ""
    actual: str = ""
    tags: list[str] = field(default_factory=list)


@dataclass
class TestReport:
    results: list[TestResult] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0

    def add(self, result: TestResult):
        self.results.append(result)

    @property
    def passed(self):
        return sum(1 for r in self.results if r.status == Status.PASS)

    @property
    def failed(self):
        return sum(1 for r in self.results if r.status == Status.FAIL)

    @property
    def skipped(self):
        return sum(1 for r in self.results if r.status == Status.SKIP)

    @property
    def errors(self):
        return sum(1 for r in self.results if r.status == Status.ERROR)

    @property
    def total(self):
        return len(self.results)

    @property
    def duration(self):
        return self.end_time - self.start_time


# ═════════════════════════════════════════════════════════════════════════════
# CROSS-PLATFORM HELPERS
# ═════════════════════════════════════════════════════════════════════════════

def _find_cmd(name: str) -> str:
    """Resolve full path, searching sbin directories too."""
    found = shutil.which(name)
    if found:
        return found
    for d in ["/sbin", "/usr/sbin", "/usr/local/sbin",
              "/bin", "/usr/bin", "/usr/local/bin",
              "/opt/homebrew/bin", "/opt/homebrew/sbin"]:
        candidate = os.path.join(d, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return name


# Resolve commands at import time
IFCONFIG = _find_cmd("ifconfig")
PING_CMD = _find_cmd("ping")
NC = _find_cmd("nc")
DIG = _find_cmd("dig")
CURL = _find_cmd("curl")
NMAP_CMD = _find_cmd("nmap")

if IS_LINUX:
    IP = _find_cmd("ip")
    DOCKER = _find_cmd("docker")
else:
    IP = ""
    DOCKER = ""


def _run(cmd: list[str], timeout: int = 10) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr=str(exc))


def _auto_probe_ip(vlan: VLAN) -> str:
    """Pick .200 in the subnet if probe_ip is not set."""
    if vlan.probe_ip:
        return vlan.probe_ip
    net = ipaddress.ip_network(vlan.subnet, strict=False)
    return str(net.network_address + 200)


def _subnet_prefixlen(vlan: VLAN) -> int:
    return ipaddress.ip_network(vlan.subnet, strict=False).prefixlen


def _ping_from(source_ip: str, target_ip: str) -> list[str]:
    """Build a platform-correct ping command bound to a source IP."""
    if IS_MACOS:
        # macOS: -S source_ip, -W is milliseconds
        return [PING_CMD, "-S", source_ip,
                "-c", str(CFG.ping_count),
                "-W", str(CFG.ping_timeout * 1000),
                target_ip]
    else:
        # Linux: -I source_ip, -W is seconds
        return [PING_CMD, "-I", source_ip,
                "-c", str(CFG.ping_count),
                "-W", str(CFG.ping_timeout),
                target_ip]


def _nc_from(source_ip: str, target_ip: str, port: int) -> list[str]:
    """Build a platform-correct nc (netcat) probe bound to a source IP."""
    # Both macOS and Linux nc support -s for source address
    return ["sh", "-c",
            f"echo '' | {NC} -s {source_ip} -z -w {CFG.ping_timeout} {target_ip} {port}"]


def _list_interfaces() -> list[str]:
    """List network interface names."""
    if IS_MACOS:
        r = _run([IFCONFIG, "-l"], timeout=5)
        return r.stdout.strip().split() if r.returncode == 0 else []
    else:
        r = _run([IP, "link", "show"], timeout=5)
        ifaces = []
        for line in r.stdout.splitlines():
            m = re.match(r"\d+:\s+(\S+?)[@:]", line)
            if m:
                ifaces.append(m.group(1))
        return ifaces


def _interface_exists(name: str) -> bool:
    if IS_MACOS:
        r = _run([IFCONFIG, name], timeout=5)
        return r.returncode == 0
    else:
        r = _run([IP, "link", "show", name], timeout=5)
        return r.returncode == 0


# ── Logging ──────────────────────────────────────────────────────────────────

class Logger:
    def __init__(self, verbose: bool, quiet: bool):
        self.verbose = verbose
        self.quiet = quiet

    def section(self, title: str):
        if not self.quiet:
            print(f"\n>> {title}")

    def info(self, msg: str):
        if not self.quiet:
            print(msg)

    def detail(self, result: TestResult):
        if self.verbose and not self.quiet:
            sym = {"PASS": "+", "FAIL": "X", "SKIP": "-", "ERROR": "!"}.get(
                result.status.value, "?")
            print(f"    [{sym}] {result.name}")
            if result.expected or result.actual:
                print(f"        expected={result.expected}  actual={result.actual}")
            if result.detail:
                print(f"        -> {result.detail}")


# ═════════════════════════════════════════════════════════════════════════════
# PROBE MANAGERS
# ═════════════════════════════════════════════════════════════════════════════

# ── macOS native VLAN probe manager ──────────────────────────────────────────

class MacOSProbeManager:
    """
    Creates VLAN sub-interfaces directly on macOS using ifconfig.
    Each VLAN gets its own interface (e.g. vlan10) with a static IP,
    and probes bind to that source IP.

    Network topology:
        physical NIC (en0) carrying 802.1Q trunk
            ├── vlan10  192.168.10.200  (trusted)
            ├── vlan20  192.168.20.200  (work)
            └── ...
    """

    def __init__(self, vlans: dict[str, VLAN], trunk_iface: str,
                 native_vlan_id: int = 0, keep: bool = False):
        self.vlans = vlans
        self.trunk = trunk_iface
        self.native_vlan_id = native_vlan_id
        self.keep = keep
        self._created_ifaces: list[str] = []
        self._aliases_to_remove: list[str] = []
        self._scoped_routes: list[tuple[str, str]] = []  # (subnet, iface)
        self._ready: dict[str, str] = {}  # vlan_name -> source_ip

    def setup(self, log: Logger) -> dict[str, str]:
        log.section("macOS native VLAN probe setup")

        # Preflight
        if not os.path.isfile(IFCONFIG):
            log.info(f"  !! ifconfig not found at {IFCONFIG}")
            return {}

        if not _interface_exists(self.trunk):
            log.info(f"  !! Trunk interface '{self.trunk}' not found.")
            log.info(f"     Available: {', '.join(_list_interfaces())}")
            log.info(f"     Tip: run 'networksetup -listallhardwareports' to find your NIC")
            return {}

        log.info(f"  trunk: {self.trunk}")

        for vlan_name, vlan in self.vlans.items():
            ok = self._setup_vlan(vlan_name, vlan, log)
            if ok:
                self._ready[vlan_name] = _auto_probe_ip(vlan)

        # Add scoped routes so source-bound probes use the correct VLAN interface.
        # Without these, macOS routes packets for other VLAN subnets via the default
        # gateway (en7/management) instead of the tagged VLAN sub-interface.
        for src_name, src_vlan in self.vlans.items():
            if src_vlan.vlan_id == self.native_vlan_id or src_name not in self._ready:
                continue
            src_iface = self._vlan_iface_name(src_vlan)
            for dst_vlan in self.vlans.values():
                if dst_vlan.subnet == src_vlan.subnet:
                    continue
                r = _run(["route", "add", "-net", dst_vlan.subnet,
                          "-ifscope", src_iface, src_vlan.gateway], timeout=5)
                if r.returncode == 0:
                    self._scoped_routes.append((dst_vlan.subnet, src_iface))

        log.info(f"  Ready: {list(self._ready.keys())}")
        return dict(self._ready)

    def teardown(self, log: Logger):
        if self.keep:
            log.info("  --keep-interfaces: skipping teardown")
            return
        log.section("macOS VLAN interface teardown")
        for iface in self._created_ifaces:
            _run([IFCONFIG, iface, "destroy"], timeout=5)
            log.info(f"  destroyed {iface}")
        for alias_ip in self._aliases_to_remove:
            _run([IFCONFIG, self.trunk, "-alias", alias_ip], timeout=5)
            log.info(f"  removed alias {alias_ip} from {self.trunk}")
        for subnet, iface in self._scoped_routes:
            _run(["route", "delete", "-net", subnet, "-ifscope", iface], timeout=5)
            log.info(f"  removed scoped route {subnet} via {iface}")
        log.info("  Done")

    def is_ready(self, vlan_name: str) -> bool:
        return vlan_name in self._ready

    def source_ip(self, vlan_name: str) -> str:
        return self._ready.get(vlan_name, "")

    def _vlan_iface_name(self, vlan: VLAN) -> str:
        return f"vlan{vlan.vlan_id}"

    def _setup_vlan(self, vlan_name: str, vlan: VLAN, log: Logger) -> bool:
        if vlan.vlan_id == self.native_vlan_id:
            return self._setup_native_alias(vlan_name, vlan, log)

        iface = self._vlan_iface_name(vlan)
        probe_ip = _auto_probe_ip(vlan)
        prefixlen = _subnet_prefixlen(vlan)

        # Destroy stale interface from a previous run
        if _interface_exists(iface):
            _run([IFCONFIG, iface, "destroy"], timeout=5)

        # 1. Create the VLAN interface
        r = _run([IFCONFIG, iface, "create"], timeout=5)
        if r.returncode != 0:
            log.info(f"  X {vlan_name}: failed to create {iface}: {r.stderr.strip()}")
            return False
        self._created_ifaces.append(iface)

        # 2. Assign it to the trunk and VLAN tag
        r = _run([IFCONFIG, iface, "vlan", str(vlan.vlan_id), "vlandev", self.trunk],
                 timeout=5)
        if r.returncode != 0:
            log.info(f"  X {vlan_name}: failed to set vlan tag on {iface}: {r.stderr.strip()}")
            return False

        # 3. Assign the IP address
        r = _run([IFCONFIG, iface, "inet", f"{probe_ip}/{prefixlen}"], timeout=5)
        if r.returncode != 0:
            log.info(f"  X {vlan_name}: failed to assign {probe_ip} to {iface}: "
                     f"{r.stderr.strip()}")
            return False

        # 4. Bring it up
        _run([IFCONFIG, iface, "up"], timeout=5)

        # 5. Add a route for this subnet via the VLAN gateway
        _run(["route", "add", "-net", vlan.subnet, vlan.gateway], timeout=5)

        # 6. Wait for gateway reachability
        time.sleep(0.5)
        for attempt in range(5):
            r = _run(_ping_from(probe_ip, vlan.gateway),
                     timeout=CFG.ping_timeout * CFG.ping_count + 5)
            if r.returncode == 0:
                log.info(f"  OK {vlan_name}: {iface} = {probe_ip} on vlan{vlan.vlan_id} "
                         f"-- gateway reachable")
                return True
            time.sleep(1)

        log.info(f"  !! {vlan_name}: {iface} up but gateway {vlan.gateway} unreachable")
        return True  # interface exists; tests will naturally show the failure

    def _setup_native_alias(self, vlan_name: str, vlan: VLAN, log: Logger) -> bool:
        """
        The native (untagged) VLAN shares the trunk interface itself.
        Add a secondary alias IP so probes can source-bind to it without
        disturbing the existing address on the trunk.
        """
        probe_ip = _auto_probe_ip(vlan)
        prefixlen = _subnet_prefixlen(vlan)

        # Remove any stale alias from a previous run
        _run([IFCONFIG, self.trunk, "-alias", probe_ip], timeout=5)

        r = _run([IFCONFIG, self.trunk, "alias", f"{probe_ip}/{prefixlen}"], timeout=5)
        if r.returncode != 0:
            log.info(f"  X {vlan_name}: failed to add alias {probe_ip} to {self.trunk}: "
                     f"{r.stderr.strip()}")
            return False
        self._aliases_to_remove.append(probe_ip)

        # No sub-interface or route needed — trunk is already on this subnet.

        time.sleep(0.5)
        for attempt in range(5):
            r = _run(_ping_from(probe_ip, vlan.gateway),
                     timeout=CFG.ping_timeout * CFG.ping_count + 5)
            if r.returncode == 0:
                log.info(f"  OK {vlan_name}: {self.trunk} alias {probe_ip} "
                         f"-- gateway reachable")
                return True
            time.sleep(1)

        log.info(f"  !! {vlan_name}: alias {probe_ip} up but gateway {vlan.gateway} unreachable")
        return True  # alias exists; tests will naturally show the failure


# ── Linux Docker macvlan probe manager ───────────────────────────────────────

class DockerProbeManager:
    """
    Creates macvlan Docker networks and ephemeral containers per VLAN.
    Linux only — Docker Desktop on macOS runs in a VM and can't do macvlan
    to the host's physical NIC.
    """

    def __init__(self, vlans: dict[str, VLAN], trunk_iface: str, keep: bool = False):
        self.vlans = vlans
        self.trunk = trunk_iface
        self.keep = keep
        self._created_networks: list[str] = []
        self._created_containers: list[str] = []
        self._created_subifs: list[str] = []
        self._ready: dict[str, str] = {}

    def setup(self, log: Logger) -> dict[str, str]:
        log.section("Docker macvlan probe setup")

        for cmd_name, cmd_path in [("ip", IP), ("docker", DOCKER)]:
            if not os.path.isfile(cmd_path):
                log.info(f"  !! '{cmd_name}' not found at: {cmd_path}")
                return {}
            log.info(f"  {cmd_name:>8} -> {cmd_path}")

        if not _interface_exists(self.trunk):
            log.info(f"  !! Trunk interface '{self.trunk}' not found.")
            log.info(f"     Available: {', '.join(_list_interfaces())}")
            return {}

        log.info(f"  Pulling {CFG.probe_image} ...")
        r = _run([DOCKER, "pull", "-q", CFG.probe_image], timeout=120)
        if r.returncode != 0:
            log.info(f"  !! docker pull failed: {r.stderr.strip()}")
            return {}

        for vlan_name, vlan in self.vlans.items():
            if self._setup_vlan(vlan_name, vlan, log):
                self._ready[vlan_name] = f"{CFG.docker_prefix}-probe-{vlan_name}"

        log.info(f"  Ready: {list(self._ready.keys())}")
        return dict(self._ready)

    def teardown(self, log: Logger):
        if self.keep:
            log.info("  --keep-interfaces: skipping teardown")
            return
        log.section("Docker macvlan teardown")
        for ctr in self._created_containers:
            _run([DOCKER, "rm", "-f", ctr], timeout=15)
        for net in self._created_networks:
            _run([DOCKER, "network", "rm", net], timeout=15)
        for subif in self._created_subifs:
            _run([IP, "link", "delete", subif], timeout=5)
        log.info("  Done")

    def exec(self, vlan_name: str, cmd: str, timeout: int = 15) -> subprocess.CompletedProcess:
        ctr = self._ready.get(vlan_name)
        if not ctr:
            return subprocess.CompletedProcess([], 1, "", f"No container for {vlan_name}")
        return _run([DOCKER, "exec", ctr, "sh", "-c", cmd], timeout=timeout)

    def is_ready(self, vlan_name: str) -> bool:
        return vlan_name in self._ready

    def _setup_vlan(self, vlan_name: str, vlan: VLAN, log: Logger) -> bool:
        subif = f"{self.trunk}.{vlan.vlan_id}"
        net_name = f"{CFG.docker_prefix}-{vlan_name}"
        ctr_name = f"{CFG.docker_prefix}-probe-{vlan_name}"
        ctr_ip = _auto_probe_ip(vlan)

        _run([DOCKER, "rm", "-f", ctr_name], timeout=10)
        _run([DOCKER, "network", "rm", net_name], timeout=10)

        if not _interface_exists(subif):
            r = _run([IP, "link", "add", "link", self.trunk,
                      "name", subif, "type", "vlan", "id", str(vlan.vlan_id)], timeout=5)
            if r.returncode != 0:
                log.info(f"  X {vlan_name}: failed to create {subif}: {r.stderr.strip()}")
                return False
            self._created_subifs.append(subif)
            _run([IP, "link", "set", subif, "up"], timeout=5)

        r = _run([DOCKER, "network", "create", "-d", "macvlan",
                  "--subnet", vlan.subnet, "--gateway", vlan.gateway,
                  "--ip-range", f"{ctr_ip}/32", "-o", f"parent={subif}",
                  net_name], timeout=15)
        if r.returncode != 0:
            log.info(f"  X {vlan_name}: macvlan network failed: {r.stderr.strip()}")
            return False
        self._created_networks.append(net_name)

        r = _run([DOCKER, "run", "-d", "--name", ctr_name, "--network", net_name,
                  "--ip", ctr_ip, "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
                  CFG.probe_image, "sh", "-c",
                  "apk add --no-cache iputils bind-tools nmap-ncat curl "
                  "> /dev/null 2>&1; sleep infinity"], timeout=60)
        if r.returncode != 0:
            log.info(f"  X {vlan_name}: container failed: {r.stderr.strip()}")
            return False
        self._created_containers.append(ctr_name)

        for _ in range(15):
            time.sleep(1)
            check = _run([DOCKER, "exec", ctr_name, "ping", "-c1", "-W1", vlan.gateway],
                         timeout=8)
            if check.returncode == 0:
                log.info(f"  OK {vlan_name}: container {ctr_ip} on vlan{vlan.vlan_id} "
                         f"-- gateway reachable")
                return True

        log.info(f"  !! {vlan_name}: container up but gateway {vlan.gateway} unreachable")
        return True


# ── SSH probe helpers ────────────────────────────────────────────────────────

def ssh_available(vlan: VLAN) -> bool:
    if not vlan.ssh_probe_host:
        return False
    key = os.path.expanduser(vlan.ssh_key)
    r = _run(["ssh", "-i", key, "-o", "StrictHostKeyChecking=no",
              "-o", "BatchMode=yes", "-o", f"ConnectTimeout={CFG.ssh_timeout}",
              f"{vlan.ssh_user}@{vlan.ssh_probe_host}", "echo ok"],
             timeout=CFG.ssh_timeout + 3)
    return r.returncode == 0 and "ok" in r.stdout


def ssh_run(vlan: VLAN, cmd: str, timeout: int = 15) -> subprocess.CompletedProcess:
    key = os.path.expanduser(vlan.ssh_key)
    return _run(["ssh", "-i", key, "-o", "StrictHostKeyChecking=no",
                 "-o", "BatchMode=yes", "-o", f"ConnectTimeout={CFG.ssh_timeout}",
                 f"{vlan.ssh_user}@{vlan.ssh_probe_host}", cmd], timeout=timeout)


# ── Unified probe interface ──────────────────────────────────────────────────

class ProbeMethod(Enum):
    NATIVE = "native"   # macOS VLAN interfaces
    DOCKER = "docker"   # Linux Docker macvlan
    SSH = "ssh"
    LOCAL = "local"


@dataclass
class ProbeContext:
    """
    Wraps all probe strategies behind a single interface.
    Callers use ctx.is_reachable(src_vlan, target_ip) without knowing
    which backend is active.
    """
    native_mgr: Optional[MacOSProbeManager] = None
    docker_mgr: Optional[DockerProbeManager] = None
    ssh_status: dict[str, bool] = field(default_factory=dict)
    method_used: dict[str, ProbeMethod] = field(default_factory=dict)

    def best_method(self, vlan_name: str) -> ProbeMethod:
        if self.native_mgr and self.native_mgr.is_ready(vlan_name):
            return ProbeMethod.NATIVE
        if self.docker_mgr and self.docker_mgr.is_ready(vlan_name):
            return ProbeMethod.DOCKER
        if self.ssh_status.get(vlan_name):
            return ProbeMethod.SSH
        return ProbeMethod.LOCAL

    def run(self, vlan_name: str, cmd: str, timeout: int = 15) -> subprocess.CompletedProcess:
        """Run an arbitrary shell command from the perspective of src VLAN."""
        method = self.best_method(vlan_name)
        self.method_used[vlan_name] = method

        if method == ProbeMethod.DOCKER:
            return self.docker_mgr.exec(vlan_name, cmd, timeout)
        elif method == ProbeMethod.SSH:
            return ssh_run(CFG.vlans[vlan_name], cmd, timeout)
        else:
            # NATIVE and LOCAL both run on the host
            return _run(["sh", "-c", cmd], timeout=timeout)

    def is_reachable(self, src_vlan: str, target_ip: str) -> tuple[bool, str]:
        """Probe target_ip from src_vlan's perspective."""
        method = self.best_method(src_vlan)
        self.method_used[src_vlan] = method
        tag = f"via {method.value}"

        if method == ProbeMethod.NATIVE:
            # Use source-bound probes from the VLAN interface
            src_ip = self.native_mgr.source_ip(src_vlan)
            r = _run(_ping_from(src_ip, target_ip),
                     timeout=CFG.ping_timeout * CFG.ping_count + 5)
            if r.returncode == 0:
                return True, f"icmp ({tag}, src={src_ip})"
            for port in CFG.tcp_probe_ports:
                r = _run(_nc_from(src_ip, target_ip, port),
                         timeout=CFG.ping_timeout + 5)
                if r.returncode == 0:
                    return True, f"tcp/{port} ({tag}, src={src_ip})"
            return False, f"none ({tag}, src={src_ip})"

        elif method == ProbeMethod.DOCKER:
            r = self.docker_mgr.exec(
                src_vlan,
                f"ping -c {CFG.ping_count} -W {CFG.ping_timeout} {target_ip}",
                timeout=CFG.ping_timeout * CFG.ping_count + 8)
            if r.returncode == 0:
                return True, f"icmp ({tag})"
            for port in CFG.tcp_probe_ports:
                r = self.docker_mgr.exec(
                    src_vlan,
                    f"echo '' | nc -z -w {CFG.ping_timeout} {target_ip} {port}",
                    timeout=CFG.ping_timeout + 8)
                if r.returncode == 0:
                    return True, f"tcp/{port} ({tag})"
            return False, f"none ({tag})"

        elif method == ProbeMethod.SSH:
            vlan = CFG.vlans[src_vlan]
            r = ssh_run(vlan, f"ping -c {CFG.ping_count} -W {CFG.ping_timeout} {target_ip}",
                        timeout=CFG.ssh_timeout + CFG.ping_timeout * CFG.ping_count + 5)
            if r.returncode == 0:
                return True, f"icmp ({tag})"
            for port in CFG.tcp_probe_ports:
                r = ssh_run(vlan,
                            f"echo '' | nc -z -w {CFG.ping_timeout} {target_ip} {port}",
                            timeout=CFG.ssh_timeout + CFG.ping_timeout + 5)
                if r.returncode == 0:
                    return True, f"tcp/{port} ({tag})"
            return False, f"none ({tag})"

        else:
            # LOCAL — no source control
            ping_flag = "-W"
            ping_val = str(CFG.ping_timeout) if IS_LINUX else str(CFG.ping_timeout * 1000)
            r = _run([PING_CMD, "-c", str(CFG.ping_count), ping_flag, ping_val, target_ip],
                     timeout=CFG.ping_timeout * CFG.ping_count + 5)
            if r.returncode == 0:
                return True, f"icmp ({tag})"
            for port in CFG.tcp_probe_ports:
                r = _run(["sh", "-c",
                          f"echo '' | {NC} -z -w {CFG.ping_timeout} {target_ip} {port}"],
                         timeout=CFG.ping_timeout + 5)
                if r.returncode == 0:
                    return True, f"tcp/{port} ({tag})"
            return False, f"none ({tag})"

    def label_warning(self, vlan_name: str) -> str:
        m = self.method_used.get(vlan_name, self.best_method(vlan_name))
        if m == ProbeMethod.LOCAL:
            return " !! LOCAL-ONLY, source VLAN not verified"
        return ""


def detect_wan_ip() -> str:
    for svc in ["https://ifconfig.me", "https://api.ipify.org", "https://icanhazip.com"]:
        r = _run([CURL, "-s", "--max-time", "5", svc], timeout=8)
        ip = r.stdout.strip()
        if r.returncode == 0 and ip:
            return ip
    return ""


# ═════════════════════════════════════════════════════════════════════════════
# TEST SUITES
# ═════════════════════════════════════════════════════════════════════════════

def test_gateway_reachability(report: TestReport, log: Logger, ctx: ProbeContext,
                              dry_run: bool):
    log.section("Gateway reachability (per-VLAN)")
    for vlan_name, vlan in CFG.vlans.items():
        label = f"gateway: {vlan.name}(vlan{vlan.vlan_id}) -> {vlan.gateway}"
        if dry_run:
            r = TestResult(name=label, status=Status.SKIP, detail="dry-run", tags=["vlan"])
            report.add(r); log.detail(r); continue

        reachable, method = ctx.is_reachable(vlan_name, vlan.gateway)
        warn = ctx.label_warning(vlan_name)
        if vlan.client_isolation:
            status = Status.PASS if not reachable else Status.FAIL
            expected = "unreachable (client isolation)"
            actual = ("blocked — client isolation confirmed" if not reachable
                      else f"reachable ({method}) — client isolation may be disabled")
        else:
            status = Status.PASS if reachable else Status.FAIL
            expected = "reachable"
            actual = f"{'reachable' if reachable else 'unreachable'} ({method}){warn}"
        r = TestResult(name=label, status=status, expected=expected, actual=actual,
                       tags=["vlan"])
        report.add(r); log.detail(r)


def test_access_rules(report: TestReport, log: Logger, ctx: ProbeContext,
                      dry_run: bool):
    log.section("VLAN access-policy matrix")
    for src_name, dst_name, allowed in CFG.access_rules:
        src, dst = CFG.vlans.get(src_name), CFG.vlans.get(dst_name)
        if not src or not dst:
            report.add(TestResult(name=f"{src_name} -> {dst_name}", status=Status.SKIP,
                                  detail="unknown VLAN", tags=["vlan"]))
            continue

        label = f"{src.name}(vlan{src.vlan_id}) -> {dst.name}(vlan{dst.vlan_id})"
        expected = "reachable" if allowed else "blocked"

        # Skip tests where the destination is the native/management VLAN.
        # The probe host sits on that VLAN (en7 alias), so macOS routes directly
        # via the native interface regardless of which source VLAN is used.
        if dst.vlan_id == CFG.native_vlan_id:
            r = TestResult(name=label, status=Status.SKIP, expected=expected,
                           actual="skipped — destination is native VLAN; probe host is on this VLAN",
                           tags=["vlan"])
            report.add(r); log.detail(r); continue

        if dry_run:
            r = TestResult(name=label, status=Status.SKIP, expected=expected,
                           detail="dry-run", tags=["vlan"])
            report.add(r); log.detail(r); continue

        reachable, method = ctx.is_reachable(src_name, dst.test_host)
        warn = ctx.label_warning(src_name)
        actual = f"reachable ({method}){warn}" if reachable else f"blocked ({method}){warn}"
        status = Status.PASS if (allowed == reachable) else Status.FAIL
        r = TestResult(name=label, status=status, expected=expected, actual=actual,
                       tags=["vlan"])
        report.add(r); log.detail(r)


def test_vlan_hopping(report: TestReport, log: Logger, ctx: ProbeContext,
                      dry_run: bool):
    log.section("VLAN hopping (double-tag 802.1Q)")
    try:
        from scapy.all import Ether, Dot1Q, IP as ScapyIP, ICMP, sendp, AsyncSniffer
    except ImportError:
        r = TestResult(name="vlan-hop: scapy", status=Status.SKIP,
                       detail="scapy not installed (pip install scapy)", tags=["hopping"])
        report.add(r); log.detail(r); return

    for vid in CFG.hop_target_vlan_ids:
        tv = next((v for v in CFG.vlans.values() if v.vlan_id == vid), None)
        if not tv:
            continue
        label = f"vlan-hop: double-tag native({CFG.native_vlan_id}) -> vlan{vid}"
        if dry_run:
            r = TestResult(name=label, status=Status.SKIP, detail="dry-run", tags=["hopping"])
            report.add(r); log.detail(r); continue

        pkt = (Ether(dst="ff:ff:ff:ff:ff:ff")
               / Dot1Q(vlan=CFG.native_vlan_id) / Dot1Q(vlan=vid)
               / ScapyIP(dst=tv.gateway) / ICMP())
        try:
            sniff = AsyncSniffer(iface=CFG.trunk_interface,
                                 filter=f"src host {tv.gateway}",
                                 timeout=CFG.ping_timeout + 1, count=1)
            sniff.start(); time.sleep(0.3)
            sendp(pkt, iface=CFG.trunk_interface, verbose=False, count=3)
            sniff.join()
            got = len(sniff.results) > 0
        except Exception as exc:
            report.add(TestResult(name=label, status=Status.ERROR, detail=str(exc),
                                  tags=["hopping"]))
            continue

        status = Status.FAIL if got else Status.PASS
        actual = "reply -- hop succeeded (BAD)" if got else "no reply -- blocked"
        r = TestResult(name=label, status=status, expected="blocked", actual=actual,
                       tags=["hopping"])
        report.add(r); log.detail(r)


def test_arp_isolation(report: TestReport, log: Logger, ctx: ProbeContext,
                       dry_run: bool):
    log.section("ARP isolation")
    try:
        from scapy.all import Ether, ARP, srp
    except ImportError:
        r = TestResult(name="arp-leak: scapy", status=Status.SKIP,
                       detail="scapy not installed", tags=["hopping"])
        report.add(r); log.detail(r); return

    if dry_run:
        report.add(TestResult(name="arp-leak", status=Status.SKIP,
                              detail="dry-run", tags=["hopping"]))
        return

    for dv in CFG.vlans.values():
        label = f"arp-leak: ARP for {dv.test_host} (vlan{dv.vlan_id})"
        # The trunk interface is a member of the native VLAN, so an ARP reply
        # from a host on that VLAN is expected and not a cross-VLAN leak.
        if dv.vlan_id == CFG.native_vlan_id:
            r = TestResult(name=label, status=Status.SKIP, expected="no reply",
                           actual="skipped — native VLAN, trunk is a member",
                           tags=["hopping"])
            report.add(r); log.detail(r)
            continue
        try:
            ans, _ = srp(Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=dv.test_host),
                         iface=CFG.trunk_interface, timeout=CFG.ping_timeout, verbose=False)
            got = len(ans) > 0
        except Exception as exc:
            report.add(TestResult(name=label, status=Status.ERROR, detail=str(exc),
                                  tags=["hopping"]))
            continue
        status = Status.FAIL if got else Status.PASS
        actual = "ARP reply -- possible leak" if got else "no reply -- isolated"
        r = TestResult(name=label, status=status, expected="no reply", actual=actual,
                       tags=["hopping"])
        report.add(r); log.detail(r)


def test_wan_firewall(report: TestReport, log: Logger, ctx: ProbeContext,
                      dry_run: bool):
    log.section("WAN firewall")
    wan_ip = CFG.wan_ip or detect_wan_ip()
    if not wan_ip:
        report.add(TestResult(name="wan-firewall: WAN IP", status=Status.SKIP,
                              detail="Set CFG.wan_ip in config", tags=["firewall"]))
        return
    if dry_run:
        report.add(TestResult(name=f"wan-firewall: {wan_ip}", status=Status.SKIP,
                              detail="dry-run", tags=["firewall"]))
        return
    if not os.path.isfile(NMAP_CMD) or NMAP_CMD == "nmap":
        if not shutil.which("nmap"):
            report.add(TestResult(name="wan-firewall: nmap", status=Status.SKIP,
                                  detail="nmap not installed", tags=["firewall"]))
            return

    ports_csv = ",".join(str(p) for p in CFG.wan_scan_ports)
    result = _run([NMAP_CMD, "-Pn", "-sT", "--open", "-p", ports_csv, wan_ip], timeout=60)
    open_ports = [int(m.group(1)) for line in result.stdout.splitlines()
                  for m in [re.match(r"(\d+)/tcp\s+open", line)] if m]
    unexpected = [p for p in open_ports if p not in CFG.wan_allowed_ports]

    if unexpected:
        r = TestResult(name=f"wan-firewall: unexpected open on {wan_ip}", status=Status.FAIL,
                       expected=f"only {CFG.wan_allowed_ports or 'none'}",
                       actual=f"unexpected: {unexpected}", tags=["firewall"])
    else:
        r = TestResult(name=f"wan-firewall: {wan_ip}", status=Status.PASS,
                       expected=f"only {CFG.wan_allowed_ports or 'none'}",
                       actual=f"open: {open_ports or 'none'}", tags=["firewall"])
    report.add(r); log.detail(r)

    missing = [p for p in CFG.wan_allowed_ports if p not in open_ports]
    if missing:
        r = TestResult(name=f"wan-firewall: missing expected on {wan_ip}", status=Status.FAIL,
                       expected=f"open: {CFG.wan_allowed_ports}",
                       actual=f"missing: {missing}", tags=["firewall"])
        report.add(r); log.detail(r)


def test_management_access(report: TestReport, log: Logger, ctx: ProbeContext,
                           dry_run: bool):
    log.section("Management interface access control")
    # Name of the native VLAN — the probe host sits on this VLAN, so probes
    # FROM other VLANs to management endpoints (which live in this subnet) route
    # directly via the native interface and bypass the firewall under test.
    native_vlan_name = next(
        (n for n, v in CFG.vlans.items() if v.vlan_id == CFG.native_vlan_id), None
    )
    for ep in CFG.management_endpoints:
        for vlan_name, vlan in CFG.vlans.items():
            should_allow = vlan_name in CFG.management_allowed_vlans
            expected = "reachable" if should_allow else "blocked"
            for port in ep["ports"]:
                label = f"mgmt: {vlan.name}(vlan{vlan.vlan_id}) -> {ep['name']}:{port}"
                if vlan_name != native_vlan_name:
                    r = TestResult(name=label, status=Status.SKIP, expected=expected,
                                   actual="skipped — management endpoint on native VLAN; "
                                          "cross-VLAN probe routes via native interface",
                                   tags=["management"])
                    report.add(r); log.detail(r); continue
                if dry_run:
                    report.add(TestResult(name=label, status=Status.SKIP, expected=expected,
                                         detail="dry-run", tags=["management"]))
                    continue

                method = ctx.best_method(vlan_name)
                if method == ProbeMethod.NATIVE:
                    src_ip = ctx.native_mgr.source_ip(vlan_name)
                    r = _run(_nc_from(src_ip, ep["host"], port), timeout=CFG.ping_timeout + 5)
                    reachable = r.returncode == 0
                elif method == ProbeMethod.DOCKER:
                    r = ctx.docker_mgr.exec(
                        vlan_name,
                        f"echo '' | nc -z -w {CFG.ping_timeout} {ep['host']} {port}",
                        timeout=CFG.ping_timeout + 8)
                    reachable = r.returncode == 0
                else:
                    r = ctx.run(vlan_name,
                                f"echo '' | {NC} -z -w {CFG.ping_timeout} {ep['host']} {port}",
                                timeout=CFG.ping_timeout + 5)
                    reachable = r.returncode == 0

                warn = ctx.label_warning(vlan_name)
                actual = (f"reachable ({method.value}){warn}" if reachable
                          else f"blocked ({method.value}){warn}")
                status = Status.PASS if (should_allow == reachable) else Status.FAIL
                r = TestResult(name=label, status=status, expected=expected,
                               actual=actual, tags=["management"])
                report.add(r); log.detail(r)


def test_dns_security(report: TestReport, log: Logger, ctx: ProbeContext,
                      dry_run: bool):
    log.section("DNS security")
    if dry_run:
        report.add(TestResult(name="dns", status=Status.SKIP, detail="dry-run", tags=["dns"]))
        return

    # Internal resolver
    r_res = _run([DIG, "+short", "+time=3", f"@{CFG.expected_dns_server}",
                  "cloudflare.com", "A"], timeout=8)
    ok = r_res.returncode == 0 and r_res.stdout.strip()
    report.add(TestResult(
        name=f"dns: internal resolver ({CFG.expected_dns_server})",
        status=Status.PASS if ok else Status.FAIL,
        expected="responds", actual="responds" if ok else "no response", tags=["dns"]))

    # DNS hijack per-VLAN
    if CFG.assert_dns_hijack_protection:
        for vlan_name, vlan in CFG.vlans.items():
            for ext_dns in ["8.8.8.8", "1.1.1.1"]:
                label = f"dns: {vlan.name}(vlan{vlan.vlan_id}) -> {ext_dns} blocked/redirected"
                ext = ctx.run(vlan_name,
                              f"{DIG} +short +time=3 @{ext_dns} cloudflare.com A 2>/dev/null",
                              timeout=10)
                intl = ctx.run(vlan_name,
                               f"{DIG} +short +time=3 @{CFG.expected_dns_server} cloudflare.com A 2>/dev/null",
                               timeout=10)
                ext_a, int_a = ext.stdout.strip(), intl.stdout.strip()

                if not ext_a:
                    r = TestResult(name=label, status=Status.PASS,
                                   expected="blocked/redirected",
                                   actual="blocked (no response)", tags=["dns"])
                elif ext_a == int_a:
                    r = TestResult(name=label, status=Status.PASS,
                                   expected="blocked/redirected",
                                   actual="redirected (same answer)", tags=["dns"])
                else:
                    r = TestResult(name=label, status=Status.FAIL,
                                   expected="blocked/redirected",
                                   actual=f"bypass! direct from {ext_dns}", tags=["dns"])
                report.add(r); log.detail(r)


def test_upnp(report: TestReport, log: Logger, ctx: ProbeContext, dry_run: bool):
    log.section("UPnP / SSDP")
    if dry_run:
        report.add(TestResult(name="upnp", status=Status.SKIP, detail="dry-run",
                              tags=["services"]))
        return

    import socket
    for vlan_name, vlan in CFG.vlans.items():
        label = f"upnp: SSDP from {vlan.name}(vlan{vlan.vlan_id})"
        method = ctx.best_method(vlan_name)

        if method in (ProbeMethod.DOCKER, ProbeMethod.SSH):
            ssdp_cmd = (
                'printf "M-SEARCH * HTTP/1.1\\r\\nHOST: 239.255.255.250:1900\\r\\n'
                'MAN: \\"ssdp:discover\\"\\r\\nMX: 2\\r\\nST: ssdp:all\\r\\n\\r\\n" | '
                'nc -u -w 3 239.255.255.250 1900 2>/dev/null || true')
            res = ctx.run(vlan_name, ssdp_cmd, timeout=8)
            got = bool(res.stdout.strip())
        else:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(3)
                msg = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n'
                       'MAN: "ssdp:discover"\r\nMX: 2\r\nST: ssdp:all\r\n\r\n')
                sock.sendto(msg.encode(), ("239.255.255.250", 1900))
                try:
                    sock.recvfrom(4096); got = True
                except socket.timeout:
                    got = False
                finally:
                    sock.close()
            except Exception:
                got = False

        if CFG.upnp_should_be_disabled:
            status = Status.FAIL if got else Status.PASS
            expected = "no UPnP"
        else:
            status = Status.PASS if got else Status.FAIL
            expected = "UPnP active"
        actual = "responded" if got else "silent"
        report.add(TestResult(name=label, status=status, expected=expected,
                              actual=actual, tags=["services"]))


def test_rogue_dhcp(report: TestReport, log: Logger, ctx: ProbeContext,
                    dry_run: bool):
    log.section("Rogue DHCP detection")
    try:
        from scapy.all import Ether, IP as SIP, UDP, BOOTP, DHCP, srp
    except ImportError:
        report.add(TestResult(name="rogue-dhcp", status=Status.SKIP,
                              detail="scapy not installed", tags=["services"]))
        return
    if dry_run:
        report.add(TestResult(name="rogue-dhcp", status=Status.SKIP,
                              detail="dry-run", tags=["services"]))
        return

    try:
        pkt = (Ether(dst="ff:ff:ff:ff:ff:ff")
               / SIP(src="0.0.0.0", dst="255.255.255.255")
               / UDP(sport=68, dport=67)
               / BOOTP(chaddr=b'\x00\x11\x22\x33\x44\x55')
               / DHCP(options=[("message-type", "discover"), "end"]))
        ans, _ = srp(pkt, iface=CFG.trunk_interface, timeout=5, verbose=False)
        servers = {recv[SIP].src for _, recv in ans if recv.haslayer(BOOTP)}
        known = {v.gateway for v in CFG.vlans.values()}
        rogue = servers - known

        if rogue:
            r = TestResult(name="rogue-dhcp", status=Status.FAIL,
                           expected="known gateways only",
                           actual=f"ROGUE: {rogue}", tags=["services"])
        elif servers:
            r = TestResult(name="rogue-dhcp", status=Status.PASS,
                           expected="known only", actual=f"{servers}", tags=["services"])
        else:
            r = TestResult(name="rogue-dhcp", status=Status.SKIP,
                           actual="no replies", tags=["services"])
    except Exception as exc:
        r = TestResult(name="rogue-dhcp", status=Status.ERROR, detail=str(exc),
                       tags=["services"])
    report.add(r); log.detail(r)


def test_ipv6_exposure(report: TestReport, log: Logger, ctx: ProbeContext,
                       dry_run: bool):
    log.section("IPv6 exposure")
    if dry_run:
        report.add(TestResult(name="ipv6", status=Status.SKIP, detail="dry-run",
                              tags=["firewall"]))
        return

    if IS_MACOS:
        result = _run([IFCONFIG, "-a"], timeout=5)
        global_v6 = [l.strip() for l in result.stdout.splitlines()
                     if "inet6" in l and "scopeid" not in l
                     and "fe80" not in l and "::1" not in l]
    else:
        result = _run([IP, "-6", "addr", "show", "scope", "global"], timeout=5)
        global_v6 = [l.strip() for l in result.stdout.splitlines()
                     if "inet6" in l and "scope global" in l]

    if global_v6:
        r = TestResult(name="ipv6: global addresses", status=Status.FAIL,
                       expected="no global IPv6 (or firewalled)",
                       actual=f"{len(global_v6)} found",
                       detail="; ".join(global_v6[:3]), tags=["firewall"])
    else:
        r = TestResult(name="ipv6: global addresses", status=Status.PASS,
                       expected="no global IPv6", actual="none", tags=["firewall"])
    report.add(r); log.detail(r)


def test_mdns_leak(report: TestReport, log: Logger, ctx: ProbeContext,
                   dry_run: bool):
    log.section("mDNS cross-VLAN leak")
    if dry_run or not CFG.assert_mdns_isolation:
        detail = "dry-run" if dry_run else "assert_mdns_isolation disabled (mDNS repeater in use)"
        report.add(TestResult(name="mdns", status=Status.SKIP, detail=detail,
                              tags=["services"]))
        return

    for vlan_name, vlan in CFG.vlans.items():
        if ctx.best_method(vlan_name) not in (ProbeMethod.NATIVE, ProbeMethod.DOCKER,
                                               ProbeMethod.SSH):
            continue
        label = f"mdns: leak from {vlan.name}(vlan{vlan.vlan_id})"
        network = ipaddress.ip_network(vlan.subnet, strict=False)

        mdns_cmd = (
            'printf "\\x00\\x00\\x00\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00'
            '\\x09_services\\x07_dns-sd\\x04_udp\\x05local\\x00\\x00\\x0c\\x00\\x01" | '
            f'{NC} -u -w 3 224.0.0.251 5353 2>/dev/null; '
            'arp -a 2>/dev/null || ip neigh show 2>/dev/null')
        res = ctx.run(vlan_name, mdns_cmd, timeout=8)

        foreign = []
        for line in res.stdout.splitlines():
            for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)", line):
                try:
                    ip = ipaddress.ip_address(m.group(1))
                    if ip not in network and not ip.is_link_local:
                        foreign.append(str(ip))
                except ValueError:
                    pass

        if foreign:
            r = TestResult(name=label, status=Status.FAIL,
                           expected="no cross-VLAN mDNS",
                           actual=f"foreign IPs: {foreign[:5]}", tags=["services"])
        else:
            r = TestResult(name=label, status=Status.PASS,
                           expected="no cross-VLAN mDNS",
                           actual="no foreign IPs", tags=["services"])
        report.add(r); log.detail(r)


# ═════════════════════════════════════════════════════════════════════════════
# REPORTING
# ═════════════════════════════════════════════════════════════════════════════

COLORS = {
    Status.PASS:  "\033[92m",
    Status.FAIL:  "\033[91m",
    Status.SKIP:  "\033[93m",
    Status.ERROR: "\033[95m",
}
RESET = "\033[0m"


def print_text_report(report: TestReport):
    print()
    print("=" * 76)
    print("  HOME NETWORK SECURITY ASSERTION REPORT")
    print("=" * 76)

    tag_order = ["vlan", "hopping", "firewall", "management", "dns", "services"]
    tag_labels = {
        "vlan":       "VLAN Access Policy",
        "hopping":    "VLAN Hopping / ARP Isolation",
        "firewall":   "Firewall & IPv6",
        "management": "Management Interface Access",
        "dns":        "DNS Security",
        "services":   "Network Services (UPnP, DHCP, mDNS)",
    }

    printed = set()
    for tag in tag_order:
        tagged = [r for r in report.results if tag in r.tags]
        if not tagged:
            continue
        printed.add(tag)
        heading = tag_labels.get(tag, tag)
        print(f"\n-- {heading} {'-' * max(1, 60 - len(heading))}")
        for r in tagged:
            color = COLORS.get(r.status, "")
            print(f"  {color}[{r.status.value:>5}]{RESET}  {r.name}")
            if r.expected or r.actual:
                print(f"           expected={r.expected}  actual={r.actual}")
            if r.detail:
                print(f"           note: {r.detail}")

    print()
    print("-" * 76)
    print(f"  Total: {report.total}  |  "
          f"{COLORS[Status.PASS]}Pass: {report.passed}{RESET}  |  "
          f"{COLORS[Status.FAIL]}Fail: {report.failed}{RESET}  |  "
          f"{COLORS[Status.SKIP]}Skip: {report.skipped}{RESET}  |  "
          f"{COLORS[Status.ERROR]}Error: {report.errors}{RESET}  |  "
          f"Duration: {report.duration:.1f}s")
    print("-" * 76)

    if report.failed > 0:
        print(f"\n  {COLORS[Status.FAIL]}!!  {report.failed} ASSERTION(S) FAILED{RESET}\n")
    else:
        print(f"\n  {COLORS[Status.PASS]}OK  All assertions passed{RESET}\n")


def print_json_report(report: TestReport):
    print(json.dumps({
        "summary": {
            "total": report.total, "passed": report.passed,
            "failed": report.failed, "skipped": report.skipped,
            "errors": report.errors,
            "duration_seconds": round(report.duration, 2),
            "all_passed": report.failed == 0,
        },
        "results": [
            {"name": r.name, "status": r.status.value, "expected": r.expected,
             "actual": r.actual, "detail": r.detail, "tags": r.tags}
            for r in report.results
        ],
    }, indent=2))


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

ALL_TESTS = {
    "gateway":    ("vlan",        test_gateway_reachability),
    "access":     ("vlan",        test_access_rules),
    "hopping":    ("hopping",     test_vlan_hopping),
    "arp":        ("hopping",     test_arp_isolation),
    "wan":        ("firewall",    test_wan_firewall),
    "mgmt":       ("management",  test_management_access),
    "dns":        ("dns",         test_dns_security),
    "upnp":       ("services",    test_upnp),
    "dhcp":       ("services",    test_rogue_dhcp),
    "ipv6":       ("firewall",    test_ipv6_exposure),
    "mdns":       ("services",    test_mdns_leak),
}


def main():
    default_probe = "native" if IS_MACOS else "auto"

    parser = argparse.ArgumentParser(
        description="Home Network Security Assertion Tester",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""\
            Platform: {'macOS' if IS_MACOS else 'Linux' if IS_LINUX else sys.platform}
            Default probe mode: {default_probe}

            Probe modes:
              auto   — macOS: native, Linux: docker, fallback to SSH/local
              native — macOS VLAN interfaces via ifconfig (macOS only)
              docker — Linux Docker macvlan containers (Linux only)
              ssh    — SSH into probe hosts on each VLAN
              local  — Local-only (unreliable, no source VLAN control)

            Tags: vlan, hopping, firewall, management, dns, services

            Examples:
              sudo python3 network_security_test.py --verbose
              sudo python3 network_security_test.py --config my_network.yaml -v
              sudo python3 network_security_test.py --init-config          # generate config
              sudo python3 network_security_test.py --probe native -v
              sudo python3 network_security_test.py --tags vlan,dns --json
              sudo python3 network_security_test.py --dry-run
        """),
    )
    parser.add_argument("--probe", choices=["auto", "native", "docker", "ssh", "local"],
                        default=default_probe)
    parser.add_argument("--config", "-c", type=str, default=None,
                        help="Path to YAML config file (default: network_config.yaml)")
    parser.add_argument("--init-config", type=str, nargs="?", const="network_config.yaml",
                        metavar="PATH",
                        help="Generate a default config file and exit")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--tags", type=str, default="")
    parser.add_argument("--skip-tags", type=str, default="")
    parser.add_argument("--keep-interfaces", action="store_true",
                        help="Don't tear down VLAN interfaces/containers on exit")
    args = parser.parse_args()

    # Handle --init-config
    if args.init_config:
        write_default_config(args.init_config)
        sys.exit(0)

    # Load configuration from YAML
    global CFG
    CFG, config_path = load_config(args.config)

    # Resolve trunk interface from MAC address if configured
    if CFG.trunk_mac:
        resolved = resolve_trunk_by_mac(CFG.trunk_mac)
        if resolved:
            if resolved != CFG.trunk_interface:
                print(f"  trunk_mac {CFG.trunk_mac} -> {resolved} "
                      f"(config had: {CFG.trunk_interface})")
            CFG.trunk_interface = resolved
        else:
            print(f"  !! trunk_mac {CFG.trunk_mac} not found on any interface. "
                  f"Falling back to trunk_interface: {CFG.trunk_interface}")

    include_tags = set(args.tags.split(",")) if args.tags else set()
    skip_tags = set(args.skip_tags.split(",")) if args.skip_tags else set()

    log = Logger(verbose=args.verbose, quiet=args.json)
    report = TestReport()
    report.start_time = time.time()

    if not args.json:
        plat = "macOS" if IS_MACOS else "Linux" if IS_LINUX else sys.platform
        print(f"\n== Home Network Security Assertion Tester ({plat}) ==")
        print(f"   Config: {config_path}")
        print(f"   VLANs:  {', '.join(CFG.vlans.keys())}")
        print(f"   Rules:  {len(CFG.access_rules)}\n")

    # ── Set up probe infrastructure ─────────────────────────────────────────

    native_mgr: Optional[MacOSProbeManager] = None
    docker_mgr: Optional[DockerProbeManager] = None
    ssh_status: dict[str, bool] = {}

    probe = args.probe
    if probe == "auto":
        probe = "native" if IS_MACOS else "docker"

    if probe == "native" and not args.dry_run:
        if not IS_MACOS:
            log.info("  !! --probe native is macOS only. Use --probe docker on Linux.")
            sys.exit(1)
        native_mgr = MacOSProbeManager(CFG.vlans, CFG.trunk_interface,
                                       native_vlan_id=CFG.native_vlan_id,
                                       keep=args.keep_interfaces)
        native_mgr.setup(log)
        atexit.register(native_mgr.teardown, log)

    elif probe == "docker" and not args.dry_run:
        if IS_MACOS:
            log.info("  !! Docker macvlan doesn't work on macOS (Docker Desktop uses a VM).")
            log.info("     Use --probe native instead.")
            sys.exit(1)
        docker_ok = _run([DOCKER, "info"], timeout=10).returncode == 0
        if docker_ok:
            docker_mgr = DockerProbeManager(CFG.vlans, CFG.trunk_interface,
                                            keep=args.keep_interfaces)
            docker_mgr.setup(log)
            atexit.register(docker_mgr.teardown, log)
        else:
            log.info("  !! Docker not available")
            sys.exit(1)

    if probe in ("auto", "ssh") and not args.dry_run:
        log.section("SSH probe availability")
        for name, vlan in CFG.vlans.items():
            if (native_mgr and native_mgr.is_ready(name)):
                continue
            if (docker_mgr and docker_mgr.is_ready(name)):
                continue
            ok = ssh_available(vlan)
            ssh_status[name] = ok
            if ok:
                log.info(f"  OK {name}: SSH -> {vlan.ssh_probe_host}")
            elif vlan.ssh_probe_host:
                log.info(f"  X  {name}: SSH failed -> {vlan.ssh_probe_host}")

    ctx = ProbeContext(native_mgr=native_mgr, docker_mgr=docker_mgr,
                       ssh_status=ssh_status)

    if not args.json and not args.dry_run:
        log.section("Probe method summary")
        for name in CFG.vlans:
            method = ctx.best_method(name)
            icons = {"native": "[native]", "docker": "[docker]",
                     "ssh": "[ssh]", "local": "[local!]"}
            log.info(f"  {icons.get(method.value, '[?]'):>10}  {name}")

    # ── Run tests ───────────────────────────────────────────────────────────

    for test_name, (tag, test_fn) in ALL_TESTS.items():
        if include_tags and tag not in include_tags:
            continue
        if tag in skip_tags:
            continue
        test_fn(report, log, ctx, args.dry_run)

    report.end_time = time.time()

    if args.json:
        print_json_report(report)
    else:
        print_text_report(report)

    sys.exit(0 if report.failed == 0 else 1)


if __name__ == "__main__":
    main()
