#!/usr/bin/env python3
import argparse
import ipaddress
import re
import socket
import sys
import time
from scapy.all import (
    ICMP, ICMPv6DestUnreach, ICMPv6EchoReply, ICMPv6EchoRequest,
    ICMPv6PacketTooBig, ICMPv6ParamProblem, ICMPv6TimeExceeded,
    IP, IPv6, TCP, UDP, conf, sr1,
)

conf.verb = 0
ASN_RE = re.compile(r"(?im)^\s*(?:OriginAS|origin6?|origin|aut-num)\s*:\s*(?:AS)?(\d{1,10})\b")
REFER_RE = re.compile(r"(?im)^\s*refer:\s*(\S+)")
REF_RE = re.compile(r"(?im)^\s*ReferralServer\s*:\s*(?:r?whois://)?([^\s:/]+)")
CACHE: dict[str, str] = {}


def pos_float(v: str) -> float:
    x = float(v)
    if x <= 0:
        raise argparse.ArgumentTypeError("timeout > 0")
    return x


def pos_int(v: str) -> int:
    x = int(v)
    if x <= 0:
        raise argparse.ArgumentTypeError("max hops > 0")
    return x


def port_num(v: str) -> int:
    x = int(v)
    if not 1 <= x <= 65535:
        raise argparse.ArgumentTypeError("port 1..65535")
    return x


def whois_raw(host: str, query: str, timeout: float) -> str:
    try:
        with socket.create_connection((host, 43), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall((query + "\r\n").encode())
            out = bytearray()
            while chunk := s.recv(4096):
                out.extend(chunk)
            return out.decode("utf-8", errors="replace")
    except OSError:
        return ""


def make_query(host: str, ip: str) -> str:
    h = host.lower()
    if "arin" in h:
        return f"n + {ip}"
    if "apnic" in h:
        return f"-V Md5.5.7 {ip}"
    return ip


def get_whois_server(ip: str, timeout: float) -> str | None:
    response = whois_raw("whois.iana.org", ip, timeout)
    match = REFER_RE.search(response)
    if match:
        return match.group(1).strip()
    return None


def get_asn(ip: str, timeout: float) -> str:
    if ip in CACHE:
        return CACHE[ip]
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "NA"
    if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        CACHE[ip] = "NA"
        return "NA"
    t = min(max(timeout, 0.5), 1.5)
    server = get_whois_server(ip, t)
    if not server:
        CACHE[ip] = "NA"
        return "NA"
    response = whois_raw(server, make_query(server, ip), t)
    m = ASN_RE.search(response)
    if m:
        CACHE[ip] = f"AS{m.group(1)}"
        return CACHE[ip]
    if rm := REF_RE.search(response):
        ref = rm.group(1).strip()
        r_resp = whois_raw(ref, make_query(ref, ip), t)
        if m := ASN_RE.search(r_resp):
            CACHE[ip] = f"AS{m.group(1)}"
            return CACHE[ip]
    CACHE[ip] = "NA"
    return "NA"


def build_pkt(dst: str, ttl: int, proto: str, port: int, v6: bool):
    l3 = IPv6(dst=dst, hlim=ttl) if v6 else IP(dst=dst, ttl=ttl)
    if proto == "icmp":
        l4 = ICMPv6EchoRequest() if v6 else ICMP()
    elif proto == "tcp":
        l4 = TCP(dport=port, flags="S")
    else:
        l4 = UDP(dport=port)
    return l3 / l4


def ports_match(sent, reply, layer) -> bool:
    if not sent.haslayer(layer) or not reply.haslayer(layer):
        return False
    s_l = sent[layer]
    r_l = reply[layer]
    return int(r_l.sport) == int(s_l.dport) and int(r_l.dport) == int(s_l.sport)


def check_reply(reply, sent, target: str, proto: str, v6: bool) -> tuple[str | None, bool]:
    if not reply or not getattr(reply, "src", None):
        return None, False
    try:
        src = str(ipaddress.ip_address(reply.src))
        dst = str(ipaddress.ip_address(target))
    except ValueError:
        return None, False
    hit = src == dst
    if not v6:
        if reply.haslayer(ICMP):
            t = int(reply[ICMP].type)
            if t == 11 or t in (4, 5, 12):
                return src, False
            if t in (0, 3):
                return src, hit
            return src, False
    else:
        if reply.haslayer(ICMPv6TimeExceeded) or reply.haslayer(ICMPv6PacketTooBig) or reply.haslayer(ICMPv6ParamProblem):
            return src, False
        if reply.haslayer(ICMPv6DestUnreach) or reply.haslayer(ICMPv6EchoReply):
            return src, hit
    if proto == "tcp" and reply.haslayer(TCP) and hit and ports_match(sent, reply, TCP):
        f = int(reply[TCP].flags)
        return src, bool((f & 0x04) or ((f & 0x12) == 0x12))
    if proto == "udp" and reply.haslayer(UDP) and hit and ports_match(sent, reply, UDP):
        return src, True
    return src, False


def main() -> None:
    p = argparse.ArgumentParser(prog="traceroute",)
    p.add_argument("-t", "--timeout", type=pos_float, default=2.0)
    p.add_argument("-p", "--port", type=port_num, default=80)
    p.add_argument("-n", "--max-hops", type=pos_int, default=30)
    p.add_argument("-v", "--asn", action="store_true")
    p.add_argument("ip_address")
    p.add_argument("protocol", choices=["tcp", "udp", "icmp"])
    args = p.parse_intermixed_args(sys.argv[1:])

    try:
        addr = ipaddress.ip_address(args.ip_address)
    except ValueError:
        sys.exit(1)

    v6 = addr.version == 6
    target = str(addr)
    for ttl in range(1, args.max_hops + 1):
        pkt = build_pkt(target, ttl, args.protocol, args.port, v6)
        t0 = time.perf_counter()
        try:
            rep = sr1(pkt, timeout=args.timeout, verbose=0)
        except OSError:
            sys.exit(1)
        dt = (time.perf_counter() - t0) * 1000.0
        hop, done = check_reply(rep, pkt, target, args.protocol, v6)
        if hop is None:
            print(f"{ttl} *")
        elif args.asn:
            print(f"{ttl} {hop} {get_asn(hop, args.timeout)} {dt:.2f}ms")
        else:
            print(f"{ttl} {hop} {dt:.2f}ms")
        if done:
            break


if __name__ == "__main__":
    main()