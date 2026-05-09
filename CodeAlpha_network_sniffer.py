#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║   TASK 1 — Basic Network Sniffer  |  CodeAlpha Internship ║
╚══════════════════════════════════════════════════════════╝

Requirements:
    pip install scapy

Run with admin/root privileges:
    Windows : Run terminal as Administrator → python task1_network_sniffer.py
    Linux   : sudo python3 task1_network_sniffer.py
"""

import sys
import argparse
import logging
from datetime import datetime

# ── Graceful scapy import ────────────────────────────────────────────────────
try:
    from scapy.all import (
        sniff, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, ARP, Ether, get_if_list
    )
    from scapy.layers.http import HTTP, HTTPRequest, HTTPResponse
except ImportError:
    print("\n[ERROR] scapy is not installed.")
    print("        Run:  pip install scapy\n")
    sys.exit(1)

# ── Suppress scapy warnings ──────────────────────────────────────────────────
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# ── ANSI colors (Windows-safe) ───────────────────────────────────────────────
try:
    import colorama; colorama.init()
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    CYAN   = "\033[96m"
    BLUE   = "\033[94m"
    MAGENTA= "\033[95m"
    BOLD   = "\033[1m"
    RESET  = "\033[0m"
except ImportError:
    RED = GREEN = YELLOW = CYAN = BLUE = MAGENTA = BOLD = RESET = ""

# ── Stats tracker ────────────────────────────────────────────────────────────
stats = {
    "total":   0,
    "tcp":     0,
    "udp":     0,
    "icmp":    0,
    "arp":     0,
    "dns":     0,
    "http":    0,
    "other":   0,
}

# ── Helpers ──────────────────────────────────────────────────────────────────
DIVIDER = "─" * 70

def timestamp() -> str:
    return datetime.now().strftime("%H:%M:%S.%f")[:-3]


def protocol_color(proto: str) -> str:
    mapping = {
        "TCP":  GREEN,
        "UDP":  CYAN,
        "ICMP": YELLOW,
        "ARP":  MAGENTA,
        "DNS":  BLUE,
        "HTTP": RED,
    }
    return mapping.get(proto, RESET)


def safe_payload(raw_bytes: bytes, max_len: int = 80) -> str:
    """Decode payload safely, replacing non-printable chars."""
    try:
        text = raw_bytes.decode("utf-8", errors="replace")
    except Exception:
        text = repr(raw_bytes)
    text = "".join(c if c.isprintable() else "." for c in text)
    return text[:max_len] + ("…" if len(text) > max_len else "")


def print_header(proto: str, src: str, dst: str):
    color = protocol_color(proto)
    print(f"\n{DIVIDER}")
    print(
        f"  {BOLD}{color}[{proto}]{RESET}  "
        f"{timestamp()}  "
        f"{CYAN}{src}{RESET}  →  {CYAN}{dst}{RESET}"
    )


# ── Per-protocol handlers ────────────────────────────────────────────────────
def handle_tcp(pkt):
    stats["tcp"] += 1
    ip   = pkt[IP]
    tcp  = pkt[TCP]
    src  = f"{ip.src}:{tcp.sport}"
    dst  = f"{ip.dst}:{tcp.dport}"
    print_header("TCP", src, dst)

    # Flags
    flag_map = {"S": "SYN", "A": "ACK", "F": "FIN",
                "R": "RST", "P": "PSH", "U": "URG"}
    flags = " | ".join(
        name for code, name in flag_map.items() if code in str(tcp.flags)
    ) or str(tcp.flags)
    print(f"  Flags : {flags}")
    print(f"  Seq   : {tcp.seq}   Ack: {tcp.ack}")
    print(f"  Window: {tcp.window}")

    # HTTP layer
    if pkt.haslayer(HTTPRequest):
        stats["http"] += 1
        http = pkt[HTTPRequest]
        method = http.Method.decode() if http.Method else "?"
        path   = http.Path.decode()   if http.Path   else "?"
        host   = http.Host.decode()   if http.Host   else "?"
        print(f"  {RED}[HTTP REQ]{RESET} {method} http://{host}{path}")

    elif pkt.haslayer(HTTPResponse):
        stats["http"] += 1
        http = pkt[HTTPResponse]
        code = http.Status_Code.decode() if http.Status_Code else "?"
        print(f"  {RED}[HTTP RES]{RESET} Status: {code}")

    # Raw payload
    if pkt.haslayer(Raw):
        payload = safe_payload(bytes(pkt[Raw]))
        if payload.strip():
            print(f"  Payload: {payload}")


def handle_udp(pkt):
    stats["udp"] += 1
    ip  = pkt[IP]
    udp = pkt[UDP]
    src = f"{ip.src}:{udp.sport}"
    dst = f"{ip.dst}:{udp.dport}"
    print_header("UDP", src, dst)
    print(f"  Length: {udp.len}")

    # DNS
    if pkt.haslayer(DNS):
        stats["dns"] += 1
        dns = pkt[DNS]
        if pkt.haslayer(DNSQR):
            qname = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
            print(f"  {BLUE}[DNS Query]{RESET}  {qname}")
        if dns.an:
            answers = []
            ans = dns.an
            while ans:
                try:
                    answers.append(ans.rdata)
                except Exception:
                    pass
                ans = ans.payload if ans.payload else None
            if answers:
                print(f"  {BLUE}[DNS Reply]{RESET}  {', '.join(str(a) for a in answers)}")

    # Raw payload
    if pkt.haslayer(Raw):
        payload = safe_payload(bytes(pkt[Raw]))
        if payload.strip():
            print(f"  Payload: {payload}")


def handle_icmp(pkt):
    stats["icmp"] += 1
    ip   = pkt[IP]
    icmp = pkt[ICMP]
    print_header("ICMP", ip.src, ip.dst)
    icmp_types = {0: "Echo Reply", 8: "Echo Request", 3: "Dest Unreachable",
                  11: "Time Exceeded", 5: "Redirect"}
    type_name = icmp_types.get(icmp.type, f"Type {icmp.type}")
    print(f"  Type  : {type_name}  (Code: {icmp.code})")
    print(f"  TTL   : {ip.ttl}   ID: {ip.id}")


def handle_arp(pkt):
    stats["arp"] += 1
    arp = pkt[ARP]
    op  = "Request" if arp.op == 1 else "Reply"
    print_header("ARP", arp.psrc, arp.pdst)
    print(f"  Op    : {op}")
    print(f"  HW Src: {arp.hwsrc}  →  HW Dst: {arp.hwdst}")


def handle_other(pkt):
    stats["other"] += 1
    if pkt.haslayer(IP):
        ip = pkt[IP]
        print_header("???", ip.src, ip.dst)
        print(f"  Proto : {ip.proto}  TTL: {ip.ttl}")


# ── Main packet callback ─────────────────────────────────────────────────────
def packet_callback(pkt):
    stats["total"] += 1

    try:
        if pkt.haslayer(ARP):
            handle_arp(pkt)
        elif pkt.haslayer(IP):
            if pkt.haslayer(TCP):
                handle_tcp(pkt)
            elif pkt.haslayer(UDP):
                handle_udp(pkt)
            elif pkt.haslayer(ICMP):
                handle_icmp(pkt)
            else:
                handle_other(pkt)
    except Exception as e:
        print(f"  [parse error] {e}")


# ── Stats display ────────────────────────────────────────────────────────────
def print_stats():
    print(f"\n\n{'═'*70}")
    print(f"  {BOLD}📊 CAPTURE SUMMARY{RESET}")
    print(f"  {'─'*40}")
    print(f"  Total Packets : {stats['total']}")
    print(f"  TCP           : {stats['tcp']}  (HTTP: {stats['http']})")
    print(f"  UDP           : {stats['udp']}  (DNS: {stats['dns']})")
    print(f"  ICMP          : {stats['icmp']}")
    print(f"  ARP           : {stats['arp']}")
    print(f"  Other         : {stats['other']}")
    print(f"{'═'*70}\n")


# ── Interface listing ────────────────────────────────────────────────────────
def list_interfaces():
    print(f"\n{BOLD}Available Network Interfaces:{RESET}")
    for i, iface in enumerate(get_if_list(), 1):
        print(f"  [{i}] {iface}")
    print()


# ── Entry point ──────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha — Basic Network Sniffer",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument(
        "-i", "--iface",
        help="Network interface to sniff on (default: auto)",
        default=None,
    )
    parser.add_argument(
        "-c", "--count",
        type=int, default=0,
        help="Number of packets to capture (0 = unlimited)",
    )
    parser.add_argument(
        "-f", "--filter",
        default="",
        help=(
            "BPF filter string. Examples:\n"
            "  'tcp'            — TCP only\n"
            "  'udp port 53'    — DNS only\n"
            "  'host 8.8.8.8'  — specific host\n"
            "  'icmp'           — ICMP only"
        ),
    )
    parser.add_argument(
        "--list-ifaces",
        action="store_true",
        help="List available network interfaces and exit",
    )

    args = parser.parse_args()

    if args.list_ifaces:
        list_interfaces()
        return

    print(f"\n{'═'*70}")
    print(f"  {BOLD}{CYAN}🔍 CodeAlpha — Basic Network Sniffer{RESET}")
    print(f"{'═'*70}")
    print(f"  Interface : {args.iface or 'auto-detect'}")
    print(f"  Count     : {args.count or 'unlimited'}")
    print(f"  BPF Filter: {args.filter or 'none (all traffic)'}")
    print(f"  Started   : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Press Ctrl+C to stop.\n")

    try:
        sniff(
            iface=args.iface,
            filter=args.filter,
            count=args.count,
            prn=packet_callback,
            store=False,        # Don't store in memory — stream live
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print(f"\n{RED}[ERROR]{RESET} Permission denied.")
        print("  Run with administrator/root privileges.\n")
        sys.exit(1)
    except Exception as e:
        print(f"\n{RED}[ERROR]{RESET} {e}\n")
        sys.exit(1)
    finally:
        print_stats()


if __name__ == "__main__":
    main()
