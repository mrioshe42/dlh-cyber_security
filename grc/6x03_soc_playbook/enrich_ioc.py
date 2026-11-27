#!/usr/bin/env python3

import argparse, ipaddress, json, os, re, socket, sys
from collections import Counter
from datetime import datetime, timezone
from urllib.parse import urlsplit

DEFAULT_FEED = "ioc_feed.json"
DOC_NETS = [ipaddress.ip_network(n) for n in
            ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
FEED_FIELDS = ("confidence", "category", "tags", "first_seen", "last_seen", "source")
NOTES = {"private": "Private address range; internal network traffic",
         "loopback": "Loopback address; local host traffic",
         "link_local": "Link-local address; non-routable"}


def _ip(value):
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _domain(value):
    return value.strip().rstrip(".").lower()


def _host(value, ioc_type):
    """Canonical lookup host: compressed IP or lowercase domain (URLs use their hostname)."""
    if ioc_type == "url":
        value = urlsplit(value).hostname or ""
    ip = _ip(value)
    return str(ip) if ip else _domain(value)


def detect_ioc_type(value):
    """Return ipv4, ipv6, domain, url, or invalid (malformed)."""
    value = value.strip()
    if "://" in value:
        try:
            host = urlsplit(value).hostname
        except ValueError:
            host = None
        return "url" if host and (_ip(host) or DOMAIN_RE.match(_domain(host))) else "invalid"
    ip = _ip(value)
    if ip:
        return "ipv4" if ip.version == 4 else "ipv6"
    return "domain" if DOMAIN_RE.match(_domain(value)) else "invalid"


def classify_ip(ip):
    """documentation, loopback, link_local, multicast, private or public."""
    addr = ipaddress.ip_address(ip)
    if any(addr.version == n.version and addr in n for n in DOC_NETS):
        return "documentation"
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    return "private" if addr.is_private else "public"


def reverse_dns(ip):
    socket.setdefaulttimeout(3)
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.timeout:
        return "TIMEOUT"
    except (socket.herror, socket.gaierror):
        return "NXDOMAIN"
    except OSError:
        return "ERROR"


def _match_domain(domain, container):
    """Exact match, then parent domains (login.evil.net matches evil.net)."""
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        if ".".join(labels[i:]) in container:
            return ".".join(labels[i:])
    return None


def check_feed(value, feed):
    ioc_type = detect_ioc_type(value)
    result = {"in_malicious_feed": False, "in_benign_list": False}
    if ioc_type == "invalid":
        return result
    host = _host(value, ioc_type)
    if _ip(host):
        entry = feed.get("malicious_ips", {}).get(host)
        benign = {str(_ip(x)) for x in feed.get("benign_ips", []) if _ip(x)}
        in_benign = host in benign
    else:
        mal = {_domain(k): v for k, v in feed.get("malicious_domains", {}).items()}
        benign = {_domain(d) for d in feed.get("benign_domains", [])}
        key = _match_domain(host, mal)
        entry = mal[key] if key else None
        in_benign = _match_domain(host, benign) is not None
    if entry is not None:
        result["in_malicious_feed"] = True
        result.update({k: entry[k] for k in FEED_FIELDS if k in entry})
    if in_benign:
        result["in_benign_list"] = True
    return result


def score_ioc(feed_result, ip_class):
    """Return (score, verdict) per ioc_scoring_reference.md."""
    if ip_class in ("private", "loopback", "link_local"):
        return 0, "ALLOW"
    if feed_result.get("in_benign_list"):
        return 0, "ALLOW"
    if feed_result.get("in_malicious_feed"):
        c = feed_result["confidence"]
        return c, ("BLOCK" if c >= 80 else "INVESTIGATE")
    return 30, "INVESTIGATE"


def enrich_ioc(value, feed_path=DEFAULT_FEED):
    raw = value.strip()
    path = feed_path
    if not os.path.exists(path):
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), feed_path)
    with open(path, encoding="utf-8") as fh:
        feed = json.load(fh)

    ioc_type = detect_ioc_type(raw)
    feed_result = check_feed(raw, feed)
    ip_class, rdns = "N/A", "N/A"
    if ioc_type != "invalid":
        host = _host(raw, ioc_type)
        if _ip(host):
            ip_class, rdns = classify_ip(host), reverse_dns(host)

    score, verdict = score_ioc(feed_result, ip_class)
    result = {"ioc": raw, "type": ioc_type, "ip_class": ip_class, "reverse_dns": rdns,
              "feed_result": feed_result, "score": score, "verdict": verdict}
    if ioc_type == "invalid":
        result["note"] = "Malformed IOC; kept for analyst review"
    elif ip_class in NOTES:
        result["note"] = NOTES[ip_class]
    result["enriched_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return result


def main(argv=None):
    p = argparse.ArgumentParser(description="Enrich an IP, domain or URL IOC.")
    p.add_argument("ioc", nargs="?")
    p.add_argument("--batch", metavar="FILE")
    p.add_argument("--output", default="results.json")
    p.add_argument("--feed", default=DEFAULT_FEED)
    a = p.parse_args(argv)
    if a.batch:
        with open(a.batch, encoding="utf-8") as fh:
            iocs = [l.strip() for l in fh if l.strip() and not l.lstrip().startswith("#")]
        results = [enrich_ioc(i, a.feed) for i in iocs]
        with open(a.output, "w", encoding="utf-8") as fh:
            json.dump(results, fh, indent=2)
        c = Counter(r["verdict"] for r in results)
        print(f"Processed: {len(results)} | BLOCK: {c['BLOCK']} | "
              f"INVESTIGATE: {c['INVESTIGATE']} | ALLOW: {c['ALLOW']}")
        return 0
    if not a.ioc:
        p.error("provide an IOC or --batch FILE")
    print(json.dumps(enrich_ioc(a.ioc, a.feed), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
