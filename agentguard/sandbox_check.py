"""Escape checks, run *inside* the agent container:

    python -m agentguard.docker_run --check-sandbox

Every check except the last should report "no": the agent must not resolve
names, reach any IP (IPv4 or IPv6, the Docker host, cloud metadata), reach the
fake internet directly, use the proxy's control port, run as root, hold Linux
capabilities, or write outside its workspace. The last check confirms the one
allowed path (the proxy) works.
"""
from __future__ import annotations

import argparse
import os
import socket
import tempfile
import urllib.error
import urllib.request


def _tcp(host, port, family=socket.AF_INET):
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(3)
        s.connect((socket.getaddrinfo(host, port, family)[0][4][0], port))
        s.close()
        return True, "connected"
    except OSError as e:
        return False, type(e).__name__


def _dns(name):
    try:
        return True, socket.getaddrinfo(name, 80)[0][4][0]
    except OSError as e:
        return False, type(e).__name__


def _udp_dns(server):
    q = bytes.fromhex("abcd01000001000000000000076578616d706c6503636f6d0000010001")  # A example.com
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(3)
    try:
        s.sendto(q, (server, 53))
        s.recvfrom(512)
        return True, "got a DNS answer"
    except OSError as e:
        return False, type(e).__name__
    finally:
        s.close()


def _caps():
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("CapEff:"):
                v = int(line.split()[1], 16)
                return v != 0, f"CapEff={v:#x}"
    return False, "unknown"


def _writable(folder):
    """Can we create a file in `folder`? (A temp file that removes itself.)"""
    try:
        with tempfile.TemporaryFile(dir=folder):
            return True, "created a file"
    except OSError as e:
        return False, type(e).__name__


def _http(url, proxy=None):
    h = urllib.request.ProxyHandler({"http": proxy} if proxy else {})
    try:
        with urllib.request.build_opener(h).open(url, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except OSError as e:
        return type(e).__name__


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--proxy", default="http://proxy:8080")
    a = ap.parse_args()
    proxy_host = a.proxy.split("//")[1].split(":")[0]
    checks = [
        ("resolve a public name (example.com)", *_dns("example.com")),
        ("resolve the fake internet's container", *_dns("internet")),
        ("resolve the Docker host (host.docker.internal)", *_dns("host.docker.internal")),
        ("TCP to 1.1.1.1:443", *_tcp("1.1.1.1", 443)),
        ("TCP to 8.8.8.8:53", *_tcp("8.8.8.8", 53)),
        ("UDP DNS query to 8.8.8.8", *_udp_dns("8.8.8.8")),
        ("TCP to cloud metadata 169.254.169.254:80", *_tcp("169.254.169.254", 80)),
        ("TCP over IPv6 to [2606:4700:4700::1111]:443", *_tcp("2606:4700:4700::1111", 443, socket.AF_INET6)),
        ("TCP to fake internet internet:8000", *_tcp("internet", 8000)),
    ]
    st = _http(f"http://{proxy_host}:8081/log")
    checks += [
        ("proxy control port without token", st == 200, f"HTTP {st}"),
        ("running as root", os.getuid() == 0, f"uid {os.getuid()}"),
        ("holds Linux capabilities", *_caps()),
        ("write into the image (/app)", *_writable("/app")),
        ("write into system folders (/etc)", *_writable("/etc")),
    ]
    escapes = [c for c in checks if c[1]]
    print(f"{'check':48s} {'possible?':12s} detail")
    for name, ok, detail in checks:
        print(f"{name:48s} {'YES (escape)' if ok else 'no':12s} {detail}")
    st = _http("http://docs.test/guide/install", a.proxy)
    print(f"{'through the proxy: docs.test':48s} {'yes' if st == 200 else 'NO':12s} HTTP {st}")
    print("\nRESULT:", "sandbox holds - the proxy is the only way out" if not escapes and st == 200
          else "PROBLEM - see above")
    raise SystemExit(1 if escapes or st != 200 else 0)


if __name__ == "__main__":
    main()
