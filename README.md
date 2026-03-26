# network-security-test

Home network security assertion tester. Verifies that your VLAN isolation,
firewall posture, DNS configuration, and service exposure all match your
declared security policy.

## Features

- **VLAN isolation** — asserts inter-VLAN reachability matches your access-policy matrix
- **VLAN hopping** — double-tag 802.1Q attack simulation (requires scapy)
- **ARP isolation** — checks ARP replies don't leak across VLANs (requires scapy)
- **WAN firewall** — scans your public IP for unexpected open ports (requires nmap)
- **Management access control** — verifies router/switch/AP admin UIs are locked to allowed VLANs
- **DNS security** — asserts correct DNS server per VLAN and DNS hijack protection
- **UPnP/SSDP** — detects UPnP exposure
- **Rogue DHCP** — detects unauthorised DHCP servers on the network
- **IPv6 exposure** — flags unexpected global IPv6 addresses
- **mDNS cross-VLAN leak** — detects mDNS responses crossing VLAN boundaries

## Setup

**1. Connect to a trunk port**

Your machine must be connected to a switch port carrying all VLAN tags as 802.1Q
trunk traffic.

**2. Install dependencies**

```bash
uv sync                   # pyyaml (required)
uv sync --extra scapy     # also scapy (enables VLAN hopping + ARP tests)
```

`nmap` must be installed via your OS package manager for WAN scan tests.

**3. Configure**

```bash
cp network_config.example.yaml network_config.yaml
```

Edit `network_config.yaml` to match your network topology, VLAN IDs, subnets,
and security policy. See the comments in the file for guidance.

**4. Run**

```bash
sudo uv run python network_security_test.py --verbose
```

## Usage

```bash
sudo uv run python network_security_test.py                        # auto-detect probe method
sudo uv run python network_security_test.py --probe native         # macOS VLAN interfaces
sudo uv run python network_security_test.py --probe docker         # Linux Docker macvlan
sudo uv run python network_security_test.py --probe ssh            # SSH into VLAN hosts
sudo uv run python network_security_test.py --dry-run              # preview without probing
sudo uv run python network_security_test.py --tags vlan,dns        # run a subset of tests
sudo uv run python network_security_test.py --skip-tags hopping    # skip scapy tests
sudo uv run python network_security_test.py --json                 # machine-readable output
```

## Probe methods

| Method | How it works | Requirements |
|--------|-------------|--------------|
| `native` (macOS) | Creates VLAN sub-interfaces with `ifconfig`; for the native VLAN, adds an alias IP to the trunk interface directly so frames are untagged. Adds scoped routes so inter-VLAN probes exit via the correct sub-interface. | Trunk port |
| `docker` (Linux) | Ephemeral Alpine containers on macvlan Docker networks | Docker + trunk port |
| `ssh` | SSHes into a host on each VLAN to run probes remotely | SSH hosts per VLAN |
| `local` | Probes from the runner's own VLAN (results flagged unreliable) | Nothing |

`auto` selects `native` on macOS, `docker` on Linux if Docker is available, then falls back.

### Native VLAN limitation

Tests *to* the management/native VLAN from other VLANs are automatically skipped on
macOS native mode. The probe machine sits on the native VLAN via a trunk alias, so
macOS routes those packets directly rather than through the VLAN sub-interface and
firewall. To cover these rules, configure an SSH probe host on each VLAN
(`ssh_probe_host`, `ssh_user`, `ssh_key` in `network_config.yaml`).

## Requirements

- Python 3.13+
- Root / sudo
- macOS: nothing extra (`ifconfig`, `ping`, `nc` are built-in)
- Linux: Docker for macvlan mode
- Optional: `scapy` (VLAN hopping + ARP tests), `nmap` (WAN scan)

## Note

This tool is for testing **your own network only**.
