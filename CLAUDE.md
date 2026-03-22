# CLAUDE.md — network-security-test

Home network security assertion tester. Verifies VLAN isolation, firewall posture,
DNS security, service exposure, and more against a declarative config.

---

## Project layout

| File | Purpose |
|------|---------|
| `network_security_test.py` | Single-file test engine (~1,490 lines, 11 test suites) |
| `network_config.yaml` | Real network topology and policy — **gitignored, local only** |
| `network_config.example.yaml` | Sanitised template committed to the repo |
| `pyproject.toml` | Project metadata; `pyyaml` required, `scapy` optional |
| `tests/test_unit.py` | Unit tests for config loading, report model, and IP helpers |

---

## Running tests

Always run with `sudo` — the engine creates VLAN interfaces or Docker networks.

```bash
# Dry-run (no network changes, confirms config loads)
uv run python network_security_test.py --dry-run

# Full run, auto-detect probe method
sudo uv run python network_security_test.py --verbose

# Force a specific probe method
sudo uv run python network_security_test.py --probe native   # macOS VLAN interfaces
sudo uv run python network_security_test.py --probe docker   # Linux Docker macvlan
sudo uv run python network_security_test.py --probe ssh      # SSH into VLAN hosts
sudo uv run python network_security_test.py --probe local    # local only (unreliable)

# Run a subset of tests
sudo uv run python network_security_test.py --tags vlan,dns
sudo uv run python network_security_test.py --skip-tags hopping

# CI / machine-readable output
sudo uv run python network_security_test.py --json

# Debug — leave VLAN interfaces up after run
sudo uv run python network_security_test.py --keep-interfaces
```

### Available tags

| Tag | Test suites covered |
|-----|-------------------|
| `vlan` | Gateway reachability, access-policy matrix |
| `hopping` | VLAN hopping (double-tag 802.1Q), ARP isolation |
| `firewall` | WAN firewall, IPv6 exposure |
| `management` | Management interface access control |
| `dns` | DNS server assertion, DNS hijack protection |
| `services` | UPnP/SSDP, rogue DHCP detection, mDNS cross-VLAN leak |

---

## Dependencies

```bash
uv sync                    # install pyyaml (required)
uv sync --extra scapy      # also install scapy (enables hopping + ARP tests)
uv sync --extra test       # install pytest for unit tests
```

`nmap` must be installed separately (OS package) for the WAN firewall scan.
Tests that require missing dependencies are skipped gracefully with a note.

---

## Unit tests

The unit tests cover the testable-without-network surface: config loading, the
`TestReport`/`TestResult` data model, and the pure IP helpers. They run without
`sudo` and without any network access.

```bash
uv sync --extra test
uv run pytest tests/ -v
```

---

## Configuration (`network_config.yaml`)

Key sections to customise for a new network:

- `trunk_interface` — physical NIC on the trunk port (`en0` on macOS, `eth0` on Linux)
- `vlans` — VLAN IDs, subnets, gateways, test hosts, optional SSH probe hosts
- `access_rules` — `[src, dst, allowed]` tuples defining the expected policy matrix
- `management_endpoints` — devices whose admin UIs must only be reachable from allowed VLANs
- `management_allowed_vlans` — which VLANs may reach management endpoints
- `wan_ip` — leave blank to auto-detect; set explicitly to skip the external lookup
- `wan_allowed_ports` — ports that SHOULD be open on the WAN (everything else must be closed)
- `expected_dns_server` — IP every VLAN's clients should be using (e.g. Pi-hole)

---

## Probe methods (how multi-VLAN probing works)

**macOS native** — creates VLAN sub-interfaces with `ifconfig`, assigns a static IP
per VLAN, and runs source-bound `ping`/`nc` probes. Requires a trunk port. No Docker.

**Linux Docker macvlan** — spins up ephemeral Alpine containers on per-VLAN macvlan
Docker networks. Requires Docker and a trunk port.

**SSH** — SSHes into a configured host on each VLAN and runs probes remotely.
Configure `ssh_probe_host`, `ssh_user`, `ssh_key` per VLAN in `network_config.yaml`.

**Local** — probes from the runner's own VLAN only. Results are flagged as unreliable.

---

## Adding a new test

1. Write a `test_<name>(report, log, ctx, cfg, dry_run)` function in `network_security_test.py`.
2. Append `TestResult` objects to `report` using `Status.PASS`, `Status.FAIL`, or `Status.SKIP`.
3. Tag each result (e.g. `tags=["services"]`).
4. Call the function from `main()` alongside the existing suite calls.

---

## Known caveats

- Using `vlan_id: 0` means untagged/native traffic. On macOS, `ifconfig vlan0 create vlan 0 vlandev en0` behaviour can be unexpected — use with care.
- The `ping_flag` for macOS vs Linux difference is handled by `ping_val` (seconds vs
  milliseconds); `ping_flag` itself is always `"-W"` on both platforms.
