#!/usr/bin/env python3
"""HomeShield Scan - lists devices on your router with IP, MAC, name and port status."""
import ipaddress
import os
import platform
import random
import re
import socket
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

# port: (service name, is risky)
PORTS = {
    21: ("FTP (plain text password)", True),
    22: ("SSH (remote login)", False),
    23: ("Telnet (very unsafe)", True),
    80: ("HTTP (website)", False),
    135: ("MS RPC", True),
    139: ("NetBIOS", True),
    443: ("HTTPS (website)", False),
    445: ("SMB (common ransomware target)", True),
    1433: ("MS SQL Server", True),
    3306: ("MySQL", True),
    3389: ("RDP (Remote Desktop)", True),
    5900: ("VNC (remote control)", True),
    6379: ("Redis (often has no password)", True),
    27017: ("MongoDB", True),
    9200: ("Elasticsearch", True),
}

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWN_FILE = os.path.join(HERE, "known_macs.txt")   # format: "MAC  Name" (name optional)
REPORT_FILE = os.path.join(HERE, "report.txt")

IP_RE = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")
MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}\b")
LINUX_GOOD_STATES = {"REACHABLE", "STALE", "DELAY", "PROBE", "PERMANENT"}


def norm_mac(text):
    """Converts aa-bb-cc-1-2-3 into aa:bb:cc:01:02:03."""
    return ":".join(part.zfill(2) for part in re.split(r"[:-]", text.strip().lower()))


def load_known_devices():
    """Reads known_macs.txt and returns {mac: name}. Lines starting with # are ignored."""
    known = {}
    try:
        with open(KNOWN_FILE, encoding="utf-8") as f:
            for line in f:
                parts = line.strip().split(maxsplit=1)
                if not parts or parts[0].startswith("#"):
                    continue
                name = parts[1] if len(parts) > 1 else ""
                known[norm_mac(parts[0])] = name
    except FileNotFoundError:
        pass
    return known


def ping(ip):
    system = platform.system()
    if system == "Windows":
        cmd = ["ping", "-n", "1", "-w", "500", str(ip)]
    elif system == "Darwin":  # macOS
        cmd = ["ping", "-c", "1", "-W", "1000", str(ip)]
    else:                     # Linux
        cmd = ["ping", "-c", "1", "-W", "1", str(ip)]
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except FileNotFoundError:
        print("Error: 'ping' command not found. On Kali run: sudo apt install iputils-ping")
        raise SystemExit(1)
    return result.returncode == 0


def ping_sweep(network):
    """Pings every address in the network so the ARP table gets filled."""
    hosts = list(network.hosts())
    with ThreadPoolExecutor(max_workers=100) as ex:
        alive = list(ex.map(ping, hosts))
    return {str(h) for h, ok in zip(hosts, alive) if ok}


def read_neighbors():
    """Builds an IP -> MAC map from the ARP/neighbor table (only real LAN devices)."""
    table = {}
    linux = platform.system() == "Linux"
    cmd = ["ip", "neigh"] if linux else ["arp", "-a"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True).stdout
    except FileNotFoundError:
        return table
    for line in out.splitlines():
        ip = IP_RE.search(line)
        mac = MAC_RE.search(line)
        if not (ip and mac):
            continue
        if linux and not any(tok in LINUX_GOOD_STATES for tok in line.split()):
            continue
        m = norm_mac(mac.group())
        if m == "ff:ff:ff:ff:ff:ff" or m.startswith(("01:00:5e", "33:33")):
            continue
        table[ip.group(1)] = m
    return table


def local_ip():
    """Returns this computer's LAN IP. No data is actually sent."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("10.255.255.255", 1))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


# ---------- DNS / NetBIOS helpers for finding device names ----------

def encode_name(name):
    """'a.bc' -> DNS label format b'\\x01a\\x02bc\\x00'."""
    out = b""
    for label in name.split("."):
        raw = label.encode("utf-8")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def read_name(data, offset):
    """Reads a DNS name (supports compression). Returns (name, next_offset)."""
    labels = []
    jumped = False
    next_offset = offset
    hops = 0
    while offset < len(data) and hops < 50:
        length = data[offset]
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            break
        if length & 0xC0 == 0xC0:              # compression pointer
            if not jumped:
                next_offset = offset + 2
            offset = ((length & 0x3F) << 8) | data[offset + 1]
            jumped = True
            hops += 1
            continue
        labels.append(data[offset + 1:offset + 1 + length].decode("utf-8", "replace"))
        offset += 1 + length
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


def _send_dns(ip, port, packet, query_id, timeout):
    """Sends one UDP packet and returns the reply (or None)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(packet, (ip, port))
        data, _ = s.recvfrom(4096)
    except OSError:
        return None
    finally:
        s.close()
    if len(data) < 12 or struct.unpack("!H", data[:2])[0] != query_id:
        return None
    return data


def _answers(data):
    """Yields (type, rdata_offset, rdata_length) for each answer in a DNS reply."""
    qd, an = struct.unpack("!HH", data[4:8])
    offset = 12
    for _ in range(qd):
        _, offset = read_name(data, offset)
        offset += 4
    for _ in range(an):
        _, offset = read_name(data, offset)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        yield rtype, offset, rdlen
        offset += rdlen


def mdns_name(ip, timeout=0.6):
    """Asks the device for its own name over mDNS. Works on many iPhones, Macs and Linux devices."""
    reverse = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    qid = random.randint(1, 65535)
    packet = struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 0) + encode_name(reverse) + struct.pack("!HH", 12, 1)
    data = _send_dns(ip, 5353, packet, qid, timeout)
    if not data:
        return ""
    try:
        for rtype, rd_off, _ in _answers(data):
            if rtype == 12:  # PTR
                name, _ = read_name(data, rd_off)
                return name[:-6] if name.endswith(".local") else name
    except (struct.error, IndexError, ValueError):
        pass
    return ""


def netbios_name(ip, timeout=0.6):
    """Asks a Windows PC for its NetBIOS name (UDP 137)."""
    qid = random.randint(1, 65535)
    raw = b"*" + b"\x00" * 15                            # NetBIOS wildcard name, 16 bytes
    encoded = b"".join(bytes([(c >> 4) + 0x41, (c & 0x0F) + 0x41]) for c in raw)
    qname = bytes([0x20]) + encoded + b"\x00"
    packet = struct.pack("!HHHHHH", qid, 0, 1, 0, 0, 0) + qname + struct.pack("!HH", 0x21, 1)
    data = _send_dns(ip, 137, packet, qid, timeout)
    if not data:
        return ""
    try:
        for rtype, rd_off, _ in _answers(data):
            if rtype == 0x21:                            # NBSTAT reply
                count = data[rd_off]
                pos = rd_off + 1
                fallback = ""
                for _ in range(count):
                    name = data[pos:pos + 15].decode("ascii", "ignore").strip()
                    suffix = data[pos + 15]
                    if name and suffix == 0x00:          # 0x00 = workstation name
                        return name
                    if name and not fallback:
                        fallback = name
                    pos += 18
                return fallback
    except (struct.error, IndexError, ValueError):
        pass
    return ""


def get_hostname(ip):
    """Name from the router's DNS (reverse lookup). Returns '' if none."""
    try:
        name = socket.gethostbyaddr(ip)[0]
    except OSError:
        return ""
    if IP_RE.fullmatch(name):  # some routers return the IP itself as the name
        return ""
    return name


def network_name(ip):
    """Returns (name, source) from the network itself: mDNS, NetBIOS or router DNS."""
    for func, source in ((mdns_name, "mDNS"), (netbios_name, "NetBIOS"), (get_hostname, "router DNS")):
        name = func(ip)
        if name:
            return name, source
    return "", ""


def guess_type(name):
    """Rough guess from the device name only. Not exact."""
    h = name.lower()
    if not h:
        return ""
    if "iphone" in h or "ipad" in h:
        return "iPhone / iPad"
    if any(k in h for k in ("android", "galaxy", "redmi", "xiaomi", "oppo",
                            "vivo", "realme", "huawei", "honor", "oneplus", "pixel")):
        return "Android phone"
    if "macbook" in h or "imac" in h:
        return "Mac"
    if h.startswith("desktop-") or "laptop" in h or h.startswith("win"):
        return "Windows PC / laptop"
    return ""


# ---------- Port scan ----------

def check_port(ip, port, timeout=0.5):
    """OPEN = port open, CLOSED = device replied but port is closed,
    FILTERED = no reply (firewall or timeout)."""
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "OPEN"
    except ConnectionRefusedError:
        return "CLOSED"
    except OSError:
        return "FILTERED"


def scan_ports(ip):
    with ThreadPoolExecutor(max_workers=len(PORTS)) as ex:
        states = list(ex.map(lambda p: check_port(ip, p), PORTS))
    return dict(zip(PORTS, states))


# ---------- Report ----------

def device_block(num, ip, mac, router_ip, me, known):
    is_router = ip == router_ip
    is_me = ip == me

    if is_me:
        auto, auto_source = socket.gethostname(), "this computer"
    else:
        auto, auto_source = network_name(ip)

    # Name priority: your name in known_macs.txt > role > name from network > unknown
    if mac != "-" and known.get(mac):
        name, name_source = known[mac], "known_macs.txt"
    elif is_router:
        name, name_source = "Router", ""
    elif is_me:
        name, name_source = "This computer", ""
    elif auto:
        name, name_source = auto, auto_source
    else:
        name, name_source = "Unknown (name not found)", ""

    guess = guess_type(auto)

    flags = []
    if not is_me and not is_router:
        if mac == "-":
            flags.append("MAC not found")
        elif mac not in known:
            flags.append("NEW / UNKNOWN (add it in known_macs.txt)")

    name_line = f"    Name     : {name}"
    if name_source:
        name_line += f"  (from {name_source})"

    lines = [
        f"[{num}]",
        f"    IP       : {ip}",
        f"    MAC      : {mac}",
        name_line,
    ]
    if auto and auto != name:
        lines.append(f"    Network name: {auto}")
    if guess:
        lines.append(f"    Type     : {guess} (guess)")
    if flags:
        lines.append(f"    Flag     : {', '.join(flags)}")
    lines.append("    Ports    :")

    states = scan_ports(ip)
    risky_open = 0
    for port, (service, risky) in PORTS.items():
        state = states[port]
        tag = ""
        if state == "OPEN" and risky:
            tag = "   <-- RISKY"
            risky_open += 1
        lines.append(f"      {port:<6}{service:<32}{state:<9}{tag}")
    return lines, risky_open


def main():
    default = "192.168.1.1"
    router_ip = input(f"Enter router IP [{default}]: ").strip() or default
    try:
        network = ipaddress.ip_network(f"{router_ip}/24", strict=False)
    except ValueError:
        print("Invalid IP. Example: 192.168.1.1")
        return

    print(f"\nScanning network {network}. Please wait...\n")
    alive = ping_sweep(network)
    neighbors = read_neighbors()
    known = load_known_devices()

    me = local_ip()
    if me and ipaddress.ip_address(me) not in network:
        me = None

    # Only IPs that replied to ping AND have a MAC in the ARP table.
    # The router and this computer are always added.
    candidates = {ip for ip in alive if ip in neighbors}
    if router_ip in alive:
        candidates.add(router_ip)
    if me:
        candidates.add(me)

    device_ips = sorted(candidates, key=ipaddress.ip_address)
    if not device_ips:
        print("No devices found. Check the router IP and network.")
        return

    report = [
        "HomeShield Scan report",
        f"Network: {network}",
        f"Devices found: {len(device_ips)}",
        "",
    ]
    total_risky = 0
    for num, ip in enumerate(device_ips, 1):
        mac = neighbors.get(ip, "-")
        lines, risky = device_block(num, ip, mac, router_ip, me, known)
        total_risky += risky
        print("\n".join(lines) + "\n")
        report += lines + [""]

    summary = f"Total devices: {len(device_ips)} | Open RISKY ports: {total_risky}"
    print(summary)
    report.append(summary)

    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        f.write("\n".join(report) + "\n")
    print(f"Report saved: {REPORT_FILE}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped by user.")
