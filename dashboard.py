#!/usr/bin/env python3
"""HomeShield dashboard - local web page that shows devices, IPs, MACs and ports.

Run this on your own laptop. Open the link it prints in your browser (or from a
phone connected to the SAME hotspot). Nothing is published to the internet.
"""
import ipaddress
import json
import os
import platform
import socket
import subprocess
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import lan_scanner as ls  # lan_scanner.py must be in the same folder

HERE = ls.HERE
HTML_FILE = os.path.join(HERE, "dashboard.html")
RESULT_FILE = os.path.join(HERE, "scan_result.json")
PORT = 8000


def clear_arp_cache():
    """Removes old ARP entries, so only devices that answer right now are counted.
    Returns True if it worked (on Windows this needs Command Prompt 'Run as administrator')."""
    system = platform.system()
    if system == "Windows":
        cmd = ["arp", "-d", "*"]
    elif system == "Linux":
        cmd = ["ip", "neigh", "flush", "all"]
    else:
        return False
    try:
        result = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        return False
    return result.returncode == 0


def collect(router_ip):
    """Scans the network around router_ip and returns a dict (also saved to scan_result.json)."""
    network = ipaddress.ip_network(f"{router_ip}/24", strict=False)
    arp_cleared = clear_arp_cache()
    if not arp_cleared:
        print("Warning: ARP cache not cleared. On Windows, run Command Prompt as administrator.")
    alive = ls.ping_sweep(network)
    neighbors = ls.read_neighbors()
    known = ls.load_known_devices()

    me = ls.local_ip()
    if me and ipaddress.ip_address(me) not in network:
        me = None

    candidates = {ip for ip in alive if ip in neighbors}
    if router_ip in alive:
        candidates.add(router_ip)
    if me:
        candidates.add(me)
    ips = sorted(candidates, key=ipaddress.ip_address)

    devices = []
    for ip in ips:
        mac = neighbors.get(ip, "-")
        is_router = ip == router_ip
        is_me = ip == me

        if is_me:
            auto, auto_source = socket.gethostname(), "this computer"
        else:
            auto, auto_source = ls.network_name(ip)

        if mac != "-" and known.get(mac):
            name, name_source = known[mac], "known_macs.txt"
        elif is_router:
            name, name_source = "Router / hotspot", ""
        elif is_me:
            name, name_source = "This computer", ""
        elif auto:
            name, name_source = auto, auto_source
        else:
            name, name_source = "Unknown device", ""

        states = ls.scan_ports(ip)
        ports = []
        for port, (service, risky) in ls.PORTS.items():
            ports.append({"port": port, "service": service,
                          "risky": risky, "state": states[port]})

        devices.append({
            "ip": ip,
            "mac": mac,
            "name": name,
            "name_source": name_source,
            "network_name": auto,
            "type": ls.guess_type(auto),
            "is_router": is_router,
            "is_me": is_me,
            "ports": ports,
            "open": sum(p["state"] == "OPEN" for p in ports),
            "risky_open": sum(p["state"] == "OPEN" and p["risky"] for p in ports),
        })

    result = {
        "network": str(network),
        "router": router_ip,
        "scanned_at": datetime.now().strftime("%d %b %Y, %I:%M:%S %p"),
        "arp_cleared": arp_cleared,
        "devices": devices,
    }
    with open(RESULT_FILE, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    return result


class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, content_type):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False), "application/json; charset=utf-8")

    def do_GET(self):
        url = urlparse(self.path)

        if url.path == "/":
            try:
                with open(HTML_FILE, encoding="utf-8") as f:
                    self._send(200, f.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                self._send(404, "dashboard.html not found next to dashboard.py", "text/plain; charset=utf-8")

        elif url.path == "/api/last":
            if not os.path.exists(RESULT_FILE):
                self._json(404, {"error": "No scan yet. Click Scan."})
                return
            with open(RESULT_FILE, encoding="utf-8") as f:
                self._send(200, f.read(), "application/json; charset=utf-8")

        elif url.path == "/api/scan":
            router = parse_qs(url.query).get("router", ["192.168.43.1"])[0].strip()
            try:
                ipaddress.ip_address(router)
            except ValueError:
                self._json(400, {"error": "Invalid router IP"})
                return
            self._json(200, collect(router))

        else:
            self._send(404, "Not found", "text/plain; charset=utf-8")

    def log_message(self, fmt, *args):
        pass  # keep the console quiet


def main():
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    my_ip = ls.local_ip() or "your-laptop-ip"
    print("HomeShield dashboard is running.")
    print(f"  On this laptop:          http://localhost:{PORT}")
    print(f"  From phone (same hotspot): http://{my_ip}:{PORT}")
    print("Press Ctrl + C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
