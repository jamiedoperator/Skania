# SKANIA — Multi-Vendor Free IP Discovery Tool

A Python CLI tool that identifies available IP addresses in a subnet by querying the gateway's live ARP table, with optional verification sweep to detect hosts that drop ICMP.

## Problem

Network engineers constantly face the question: *"Which IPs are free in this subnet?"* Common approaches are slow and error-prone:

- **IPAM spreadsheets** — outdated, manually maintained
- **Ping sweeps** — miss hosts that drop ICMP (firewalled devices, some printers)
- **Manual gateway checks** — tedious and prone to mistakes

SKANIA solves this with a two-pass verification: ARP table inspection + optional gateway-side ping sweep to catch silent hosts.

## How It Works

1. **Platform Detection** — SSH into the gateway and auto-detect the vendor (Cisco IOS/XE, NX-OS, Juniper, Palo Alto) using Netmiko's `SSHDetect`.

2. **ARP Pass** — Pull the live ARP table and extract IPs within the target subnet. Anything in ARP is actively in use.

3. **Verification Sweep** (optional) — Ping every remaining candidate IP *from the gateway*. To send an ARP request, the gateway must do layer-2 resolution for each address. Any live device answers ARP, even if it drops ICMP. Re-read the ARP table to catch these hosts.

4. **Report** — Output summary statistics and a timestamped text file of free IPs.

### Why ARP + Sweep?

- **ARP only** — captures recently-active devices, but misses hosts idle longer than the ARP timeout (typically 4 hours on Cisco).
- **Ping sweep only** — misses hosts with ICMP filters (firewalls, some managed devices, printers).
- **ARP + sweep** — combines both. The sweep forces every device on the subnet to answer ARP at layer 2, which cannot be filtered. This is as close to ground truth as possible without SNMP or IPAM integration.

## Installation

```bash
# Clone the repo
git clone https://github.com/yourusername/skania.git
cd skania

# Install dependencies
pip install -r requirements.txt

# Or use a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python3 skania.py
```

You will be prompted for:
- **Subnet (CIDR)** — e.g., `10.20.30.0/24`
- **Gateway/Firewall IP** — the device serving that subnet
- **Username** — account with read access to `show arp` and `show version`
- **Password** — (prompt is hidden)
- **Verification sweep?** — run the slow but accurate ping sweep (default: yes)

### Example Run

```
========== SKANIA ==========

Subnet (CIDR): 10.20.30.0/24
Gateway/Firewall IP: 10.20.30.1
Username: admin
Password: 
Verification sweep? [Y/n]: y

Detecting platform...
Platform: cisco_ios
Collecting ARP table...
Sweeping 200 candidate IPs from the gateway (~6m 40s)...
  swept 25/200
  swept 50/200
  swept 75/200
  swept 100/200
  swept 125/200
  swept 150/200
  swept 175/200
  swept 200/200
Re-reading ARP table...

Subnet:        10.20.30.0/24
Usable hosts:  254
In use:        89
Free:          165
Verified:      yes (ARP + sweep)

Free IPs:
  10.20.30.5
  10.20.30.6
  10.20.30.7
  ...
  10.20.30.254

Saved to free-ips_10.20.30.0_20260618-143022.txt
```

## Supported Platforms

- **Cisco IOS / IOS-XE** — `show ip arp`
- **Cisco NX-OS** — `show ip arp vrf all` or `show ip arp`
- **Juniper Junos** — `show arp no-resolve`
- **Palo Alto Networks PAN-OS** — `show arp all`

## Limitations

1. **Powered-off devices** — SKANIA only sees live or recently-active hosts. Devices that are powered off, in extended maintenance, or never deployed will look free.

2. **DHCP leases** — The tool checks what is *alive on the wire*, not IPAM/DHCP records. An IP leased to an offline device is technically in-use but will appear free. Cross-check the output against your DHCP server or IPAM before assignment.

3. **VRF isolation** — On multi-VRF devices, ensure the gateway's interface for that subnet is queried in the correct VRF context. The NX-OS command includes `vrf all`, but single-VRF platforms may need manual adjustment.

4. **Routed subnets** — SKANIA only works against devices *directly connected* to the subnet. If the queried device reaches the subnet through another router, ARP entries won't exist. Query the actual gateway instead.

## Performance

- **ARP-only mode** — 2–5 seconds
- **ARP + sweep** — roughly 1–2 seconds per candidate IP (sequential). A /24 with ~200 candidates takes ~6–8 minutes.

## Network Impact

The sweep generates one ICMP ping per candidate IP, sequentially. Impact is negligible:

- **Bandwidth** — a few hundred bytes/sec on links measured in gigabits
- **Broadcast load** — ~1 ARP request per second, well below any storm-control threshold
- **Gateway CPU** — trivial control-plane load

The sweep does create a reconnaissance signature (sequential pings from the gateway). Some IDS/IPS platforms flag this as "Host Sweep." If the originating IP is the gateway itself it's usually whitelisted, but high-security environments may warrant a heads-up to the SOC.

## Future Enhancements

- DHCP lease integration (Windows Server, ISC dhcpd, Kea) to exclude leased-but-offline IPs
- Export to CSV/JSON formats
- Multi-subnet batch mode
- Concurrent sweep (faster, higher network impact)

## Requirements

- Python 3.7+
- SSH access to the gateway with read-capable credentials
- Gateway must support basic show commands (`show version`, `show arp`)

## License

MIT — see LICENSE file.

## Contributing

Issues and PRs welcome. Test against your platform and report any command syntax mismatches or platform-specific edge cases.

---

## Author

**Will** — Network & Security Engineer  
Built to solve a repetitive problem in production network operations.
