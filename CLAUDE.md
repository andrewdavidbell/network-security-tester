# CLAUDE.md — network-security-test

Home network security assertion tester. Verifies VLAN isolation, firewall posture,
DNS security, service exposure, and more against a declarative config.

---

## Project layout

| File | Purpose |
|------|---------|
| `network_security_test.py` | Single-file test engine (~1,640 lines, 11 test suites) |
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

If `uv sync` fails with a `Permission denied` error (can happen when the `.venv`
was previously written by `sudo`), run the sync with `sudo` once to fix ownership:

```bash
sudo uv sync --extra test
uv run pytest tests/ -v
```

---

## Configuration (`network_config.yaml`)

Key sections to customise for a new network:

- `trunk_interface` — physical NIC on the trunk port (`en0` on macOS, `eth0` on Linux)
- `trunk_mac` — (optional) MAC address of the trunk NIC; resolved to an interface name at
  startup so the correct NIC is always used regardless of OS-assigned name (e.g. `en7`)
- `vlans` — VLAN IDs, subnets, gateways, test hosts, optional SSH probe hosts
  - `client_isolation: true` — set on VLANs where the gateway is intentionally unreachable
    from non-DHCP IPs (e.g. UniFi guest isolation); the test expects and confirms unreachability
  - Use `vlan_id` matching your switch's native/untagged VLAN (typically `1`) for the
    management VLAN. The probe creates an alias IP on the trunk interface directly instead
    of a tagged sub-interface, so native frames are untagged as the switch expects.
- `access_rules` — `[src, dst, allowed]` tuples defining the expected policy matrix.
  Rules where the destination is the native VLAN are automatically skipped — the probe
  host itself sits on that VLAN so macOS routes traffic directly via the trunk, bypassing
  the firewall under test. Verify those rules from a real device on each source VLAN.
- `management_endpoints` — devices whose admin UIs must only be reachable from allowed VLANs.
  All endpoints must be in the native VLAN subnet; probes from other VLANs are skipped for
  the same routing reason as above.
- `management_allowed_vlans` — which VLANs may reach management endpoints
- `wan_ip` — leave blank to auto-detect; set explicitly to skip the external lookup
- `wan_allowed_ports` — ports that SHOULD be open on the WAN (everything else must be closed)
- `expected_dns_server` — IP every VLAN's clients should be using (e.g. Pi-hole)
- `assert_mdns_isolation` — set to `false` if an mDNS repeater is intentionally enabled
  for cross-VLAN discovery (suppresses the mDNS leak test)

---

## Probe methods (how multi-VLAN probing works)

**macOS native** — creates VLAN sub-interfaces with `ifconfig`, assigns a static IP
per VLAN, and runs source-bound `ping`/`nc` probes. Requires a trunk port. No Docker.
For the native/untagged VLAN, adds an alias IP to the trunk interface directly (rather
than a tagged sub-interface) so frames are sent untagged as the switch expects.
Scoped routes (`route add -net … -ifscope vlanN gateway`) are added after setup so
inter-VLAN probes exit via the correct sub-interface rather than the default route.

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

- **Native VLAN probe limitation** — tests *to* the management/native VLAN from other
  VLANs are automatically skipped. macOS has a directly-connected route for the native
  subnet on the trunk interface; that route always wins over scoped routes, so probes
  exit via the trunk regardless of which source VLAN is used. To verify those firewall
  rules, configure an SSH probe host on each VLAN (`ssh_probe_host`, `ssh_user`,
  `ssh_key` per VLAN in `network_config.yaml`).
- **`vlan_id: 1` (native VLAN)** — do not use `vlan_id: 0` as a workaround; macOS
  creates a `vlan0` sub-interface with VLAN priority tag 0, which is still a tagged
  frame and will be dropped by most switches on their native VLAN. Set the actual
  native VLAN ID (typically `1`) and let the script use the alias approach.
- The `ping` timeout unit differs between platforms. macOS uses milliseconds (`-W`),
  Linux uses seconds. The script converts `ping_timeout` from the config (seconds)
  to milliseconds automatically on macOS.
