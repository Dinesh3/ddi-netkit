import http.client, ipaddress, json, re, smtplib, socket, ssl, urllib.request
from urllib.parse import urljoin, urlsplit
import dns.flags, dns.message, dns.query, dns.rdatatype, dns.resolver, dns.reversename

def txt(name, rtype="TXT"):
    try:
        return [r.to_text().replace('" "', "").strip('"') for r in dns.resolver.resolve(name, rtype, lifetime=4)]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return []

def public_ip(host):
    ips = [a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)]
    if not ips or not all(ipaddress.ip_address(i).is_global for i in ips):
        raise ValueError("Only public addresses are allowed")
    return ips[0]

def email(domain, selector):
    spf = [r for r in txt(domain) if r.lower().startswith("v=spf1")]
    dmarc = [r for r in txt(f"_dmarc.{domain}") if r.startswith("v=DMARC1")]
    mx = txt(domain, "MX")
    advice = []
    if len(spf) != 1: advice.append("Publish exactly one SPF record")
    elif "+all" in spf[0]: advice.append("SPF +all lets anyone send as you")
    if not dmarc: advice.append("Add a DMARC record at _dmarc")
    elif "p=none" in dmarc[0].replace(" ", ""): advice.append("DMARC only monitors; consider quarantine or reject")
    if not mx: advice.append("No MX records")
    dkim = txt(f"{selector}._domainkey.{domain}") if selector else "Enter a selector to check"
    return {"mx": mx, "spf": spf, "dmarc": dmarc, "dkim": dkim, "advice": advice}

def ask(name, rtype, ip):
    q = dns.message.make_query(name, rtype)
    q.flags &= ~dns.flags.RD
    return dns.query.udp_with_fallback(q, ip, timeout=3)[0]

def records(msg, section="answer"):
    return [f"{rr.name} {dns.rdatatype.to_text(rr.rdtype)} {r.to_text()}" for rr in getattr(msg, section) for r in rr]

def trace(domain, rtype):
    ip, steps = "198.41.0.4", []
    for _ in range(12):
        m = ask(domain, rtype or "A", ip)
        steps.append({"server": ip, "answer": records(m), "referral": records(m, "authority")})
        ns = [r.target.to_text() for rr in m.authority if rr.rdtype == dns.rdatatype.NS for r in rr]
        if m.answer or not ns: break
        ip = public_ip(ns[0])
    return steps

def authoritative(domain, rtype):
    zone = dns.resolver.zone_for_name(domain)
    out = {}
    for ns in txt(zone, "NS")[:8]:
        try: out[ns] = records(ask(domain, rtype or "A", public_ip(ns)))
        except Exception as e: out[ns] = f"Failed: {type(e).__name__}"
    return {"zone": str(zone), "authoritative": out, "public": txt(domain, rtype or "A")}

def dangling(host, _):
    cname = txt(host, "CNAME")
    if not cname: return {"result": "No CNAME on this name"}
    try:
        dns.resolver.resolve(cname[0], "A", lifetime=4)
    except dns.resolver.NXDOMAIN:
        return {"cname": cname[0], "result": "Target does not exist: possible takeover risk"}
    except dns.resolver.NoAnswer:
        pass
    return {"cname": cname[0], "result": "Target name exists"}

def blacklist(host, _):
    ip = public_ip(host)
    rev = ".".join(reversed(ip.split(".")))
    out = {"ip": ip}
    for zone in ("zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org"):
        try:
            hit = txt(f"{rev}.{zone}", "A")
            out[zone] = "Check refused" if any(h.startswith("127.255.") for h in hit) else "Listed" if hit else "Not listed"
        except Exception: out[zone] = "Check failed"
    return out

def ipinfo(host, _):
    ip = public_ip(host)
    rev = ".".join(reversed(ip.split(".")))
    return {"ip": ip, "reverse": txt(dns.reversename.from_address(ip), "PTR"),
            "asn (number | prefix | country)": txt(f"{rev}.origin.asn.cymru.com")}

def smtp(host, _):
    ip = public_ip(host)
    with smtplib.SMTP(ip, 25, timeout=6) as s:
        s._host = host
        s.ehlo()
        starttls = s.has_extn("starttls")
    return {"ip": ip, "port25": "Open", "starttls": starttls}

def web(host, _):
    url, hops = f"https://{host}/", []
    for _ in range(6):
        u = urlsplit(url)
        if u.scheme not in ("http", "https") or u.port not in (None, 80, 443):
            raise ValueError("Unsupported redirect")
        ip = public_ip(u.hostname)
        cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        c = cls(u.hostname, timeout=6)
        c._create_connection = lambda addr, *a, ip=ip: socket.create_connection((ip, addr[1]), *a)
        c.request("HEAD", u.path or "/", headers={"User-Agent": "NetKit"})
        r = c.getresponse()
        hops.append({"url": url, "status": r.status})
        h = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        if r.status not in (301, 302, 303, 307, 308) or "location" not in h: break
        url = urljoin(url, h["location"])
    wanted = ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"]
    return {"hops": hops, "server": h.get("server"), "missingSecurityHeaders": [w for w in wanted if w not in h]}

def rdap(domain, _):
    with urllib.request.urlopen(f"https://rdap.org/domain/{domain}", timeout=8) as r:
        d = json.load(r)
    return {"status": d.get("status"), "events": {e["eventAction"]: e["eventDate"] for e in d.get("events", [])},
            "nameservers": [n.get("ldhName") for n in d.get("nameservers", [])]}

TOOLS = {"Email health": email, "Delegation trace": trace, "Authoritative compare": authoritative,
         "Dangling CNAME": dangling, "Blacklist": blacklist, "IP info": ipinfo, "SMTP test": smtp,
         "HTTP headers": web, "Domain registration": rdap}

def run(tool, target, extra):
    if tool not in TOOLS or not re.fullmatch(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]{0,252})", target):
        raise ValueError("Enter a valid domain name")
    if extra and not re.fullmatch(r"[A-Za-z0-9_-]{1,63}", extra):
        raise ValueError("Invalid selector or type")
    return TOOLS[tool](target, extra)
