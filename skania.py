#!/usr/bin/env python3
"""
SKANIA - Free IP finder with verification sweep.

Give it a subnet and the gateway/firewall that serves it.
It auto-detects the vendor, pulls the ARP table over one SSH
session, and diffs it against the subnet to list free IPs.

Optional verification: pings every candidate free IP FROM the
gateway itself, then re-reads the ARP table. Hosts that drop
ICMP still answer ARP at layer 2, so this catches quiet or
firewalled devices the first pass missed.

Supports: Cisco IOS/IOS-XE, Cisco NX-OS, Juniper, Palo Alto.

Requires: pip install netmiko
"""

import ipaddress
import re
import sys
import getpass
from datetime import datetime

from netmiko import ConnectHandler, SSHDetect
from netmiko.exceptions import (
    NetmikoAuthenticationException,
    NetmikoTimeoutException,
)

# ARP commands per device_type, in order. First one that
# returns valid output wins.
ARP_COMMANDS = {
    "cisco_ios":      ["show ip arp"],
    "cisco_xe":       ["show ip arp"],
    "cisco_nxos":     ["show ip arp vrf all", "show ip arp"],
    "juniper_junos":  ["show arp no-resolve"],
    "paloalto_panos": ["show arp all"],
}

# Single-packet, short-timeout ping run ON the device.
PING_COMMANDS = {
    "cisco_ios":      "ping {ip} repeat 1 timeout 1",
    "cisco_xe":       "ping {ip} repeat 1 timeout 1",
    "cisco_nxos":     "ping {ip} count 1 timeout 1",
    "juniper_junos":  "ping {ip} count 1 wait 1",
    "paloalto_panos": "ping count 1 timeout 1 host {ip}",
}

ERROR_MARKERS = (
    "Invalid input",
    "Incomplete command",
    "syntax error",
    "unknown command",
    "Unknown command",
)

IP_RE = re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")


def detect_device_type(host, username, password):
    """One probe session via Netmiko SSHDetect."""
    probe = {
        "device_type": "autodetect",
        "host": host,
        "username": username,
        "password": password,
    }
    guesser = SSHDetect(**probe)
    best_match = guesser.autodetect()
    guesser.connection.disconnect()
    return best_match


def read_arp(conn, device_type):
    """Run the right ARP command on an open session."""
    for cmd in ARP_COMMANDS[device_type]:
        output = conn.send_command(cmd, read_timeout=60)
        if not any(m in output for m in ERROR_MARKERS):
            return output
    raise RuntimeError(
        f"No ARP command accepted by device ({device_type})."
    )


def parse_used_ips(raw_output, network):
    """Extract valid IPs that fall inside the target subnet."""
    used = set()
    for match in IP_RE.findall(raw_output):
        try:
            ip = ipaddress.ip_address(match)
        except ValueError:
            continue  # garbage like 999.1.1.1
        if ip in network:
            used.add(ip)
    return used


def sweep_from_device(conn, device_type, candidates):
    """Ping each candidate IP from the gateway. The goal is
    not the ping replies themselves - it is forcing the
    gateway to ARP for every address so the ARP table
    repopulates with anything alive."""
    template = PING_COMMANDS[device_type]
    total = len(candidates)
    for i, ip in enumerate(sorted(candidates), 1):
        conn.send_command(
            template.format(ip=ip),
            read_timeout=15,
        )
        if i % 25 == 0 or i == total:
            print(f"  swept {i}/{total}")


def main():
    print("\n========== SKANIA ==========\n")

    subnet = input("Subnet (CIDR): ").strip()
    try:
        network = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        print(f"'{subnet}' is not a valid CIDR.")
        sys.exit(1)

    device_ip = input("Gateway/Firewall IP: ").strip()
    username = input("Username: ").strip()
    password = getpass.getpass("Password: ")

    verify = input(
        "Run verification ping sweep from the gateway? "
        "Slower but accurate. [Y/n]: "
    ).strip().lower() != "n"

    try:
        print("\nDetecting platform...")
        device_type = detect_device_type(
            device_ip, username, password
        )

        if device_type not in ARP_COMMANDS:
            print(
                f"Detected '{device_type}' but it is not "
                "supported. Supported: "
                + ", ".join(sorted(ARP_COMMANDS))
            )
            sys.exit(1)

        print(f"Platform: {device_type}")

        conn = ConnectHandler(
            device_type=device_type,
            host=device_ip,
            username=username,
            password=password,
        )

        try:
            # Pass 1: current ARP table
            print("Collecting ARP table...")
            used = parse_used_ips(
                read_arp(conn, device_type), network
            )

            all_hosts = set(network.hosts())
            candidates = all_hosts - used

            # Pass 2 (optional): ping every candidate from
            # the gateway, then re-read ARP. Anything alive
            # now appears, even if it drops ICMP.
            if verify and candidates:
                est = len(candidates) * 2
                print(
                    f"Sweeping {len(candidates)} candidate "
                    f"IPs from the gateway "
                    f"(~{est // 60}m {est % 60}s)..."
                )
                sweep_from_device(
                    conn, device_type, candidates
                )
                print("Re-reading ARP table...")
                used = parse_used_ips(
                    read_arp(conn, device_type), network
                )
        finally:
            conn.disconnect()

    except NetmikoAuthenticationException:
        print("\nAuthentication failed - check credentials.")
        sys.exit(1)
    except NetmikoTimeoutException:
        print(f"\nConnection to {device_ip} timed out.")
        sys.exit(1)

    # The device itself may not list its own interface IP.
    try:
        gw = ipaddress.ip_address(device_ip)
        if gw in network:
            used.add(gw)
    except ValueError:
        pass

    all_hosts = set(network.hosts())
    free = sorted(all_hosts - used)

    print(f"\nSubnet:        {network}")
    print(f"Usable hosts:  {len(all_hosts)}")
    print(f"In use:        {len(used & all_hosts)}")
    print(f"Free:          {len(free)}")
    print(f"Verified:      {'yes (ARP + sweep)' if verify else 'no (ARP only)'}\n")

    if free:
        print("Free IPs:")
        for ip in free:
            print(f"  {ip}")

        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        fname = f"free-ips_{network.network_address}_{stamp}.txt"
        with open(fname, "w") as f:
            f.write(f"# Free IPs in {network}\n")
            f.write(f"# Source: {device_ip} ({device_type})\n")
            f.write(f"# Verified by sweep: {verify}\n")
            f.write(f"# Generated: {datetime.now()}\n")
            for ip in free:
                f.write(f"{ip}\n")
        print(f"\nSaved to {fname}")
    else:
        print("No free IPs found in this subnet.")

    if not verify:
        print(
            "\nNote: ARP-only mode. Idle or firewalled hosts "
            "may not appear - rerun with the sweep before "
            "assigning anything critical.\n"
        )


if __name__ == "__main__":
    main()
