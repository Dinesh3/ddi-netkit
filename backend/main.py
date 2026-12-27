import asyncio, ipaddress, re, socket, ssl, time
from contextlib import asynccontextmanager, suppress
import dns.asyncresolver, dns.reversename
import dns.exception, dns.message, dns.query, dns.rcode, dns.rdatatype
from cryptography import x509
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from typing import Literal
import httpx

import monitoring
import store

@asynccontextmanager
async def lifespan(application):
    application.state.monitor_scheduler = asyncio.create_task(monitoring.scheduler())
    try:
        yield
    finally:
        application.state.monitor_scheduler.cancel()
        with suppress(asyncio.CancelledError):
            await application.state.monitor_scheduler

app = FastAPI(title="NetKit API", lifespan=lifespan)
TYPES = "A AAAA CNAME MX NS TXT SOA PTR SRV CAA DS DNSKEY RRSIG NSEC NSEC3PARAM TLSA SSHFP NAPTR HTTPS SVCB DNAME LOC HINFO RP URI CERT CDS CDNSKEY SPF".split()
COMMON = "A AAAA CNAME MX NS TXT SOA CAA HTTPS DS DNSKEY".split()
RESOLVERS = {
    "Google": "8.8.8.8", "Cloudflare": "1.1.1.1", "Quad9": "9.9.9.9", "OpenDNS": "208.67.222.222",
    "AdGuard": "94.140.14.14", "Level3": "4.2.2.1", "Verisign": "64.6.64.6", "Comodo": "8.26.56.26",
    "CleanBrowsing": "185.228.168.9", "ControlD": "76.76.2.0", "AliDNS (China)": "223.5.5.5",
    "114DNS (China)": "114.114.114.114", "Yandex (Russia)": "77.88.8.8", "HiNet (Taiwan)": "168.95.1.1"}
DOH_RESOLVERS = {
    "Google": "https://dns.google/dns-query",
    "Cloudflare": "https://cloudflare-dns.com/dns-query",
    "Quad9": "https://dns.quad9.net/dns-query",
    "OpenDNS": "https://doh.opendns.com/dns-query",
}
limit = asyncio.Semaphore(20)

async def query(name, rtype, server):
    if rtype not in TYPES:
        raise HTTPException(400, "Unsupported record type")
    validate_server(server)
    r = dns.asyncresolver.Resolver(configure=False)
    r.nameservers, r.lifetime = [server], 4
    start = time.perf_counter()
    out = {"name": name, "type": rtype, "server": server, "records": [], "ttl": None}
    try:
        if rtype == "PTR":
            try:
                name = dns.reversename.from_address(name)
            except Exception:
                pass
        async with limit:
            ans = await r.resolve(name, rtype)
        out.update(status="OK", records=sorted(x.to_text() for x in ans), ttl=ans.rrset.ttl)
    except Exception as e:
        out["status"] = type(e).__name__
    out["ms"] = round((time.perf_counter() - start) * 1000)
    return out

def validate_server(server):
    if server not in RESOLVERS.values():
        try:
            ok = ipaddress.ip_address(server).is_global
        except ValueError:
            ok = False
        if not ok:
            raise HTTPException(400, "Name server must be a public IP")

async def collect_sync(function, *args):
    try:
        return await asyncio.to_thread(function, *args)
    except Exception as e:
        return {"error": str(e) or type(e).__name__}

def query_doh_sync(name, rtype, provider):
    started = time.perf_counter()
    try:
        message = dns.message.make_query(name, dns.rdatatype.from_text(rtype))
        response = dns.query.https(
            message,
            DOH_RESOLVERS[provider],
            timeout=5,
            http_version=dns.query.HTTPVersion.H2,
        )
    except (dns.exception.DNSException, httpx.HTTPError, OSError, TimeoutError, ValueError) as error:
        return {
            "resolver": provider,
            "status": "ERROR",
            "rcode": None,
            "records": [],
            "ms": round((time.perf_counter() - started) * 1000),
            "error": f"{type(error).__name__}: {error}",
        }

    response_code = dns.rcode.to_text(response.rcode())
    records = sorted(
        record.to_text()
        for rrset in response.answer
        for record in rrset
    )
    return {
        "resolver": provider,
        "status": "OK" if response.rcode() == dns.rcode.NOERROR else response_code,
        "rcode": response_code,
        "records": records,
        "ms": round((time.perf_counter() - started) * 1000),
    }

async def query_doh(name, rtype, provider):
    return await asyncio.to_thread(query_doh_sync, name, rtype, provider)

@app.get("/api/meta")
def meta():
    return {"types": TYPES, "resolvers": RESOLVERS}

class Lookup(BaseModel):
    domains: list[str]
    type: str = "A"
    server: str = "1.1.1.1"

@app.post("/api/lookup")
async def lookup(q: Lookup):
    names = [d.strip() for d in q.domains if d.strip()]
    if not 0 < len(names) <= 100:
        raise HTTPException(400, "Enter 1 to 100 domains")
    if q.type == "ALL" and len(names) > 20:
        raise HTTPException(400, "All common supports up to 20 domains")
    types = COMMON if q.type == "ALL" else [q.type]
    result = await asyncio.gather(*(query(n, t, q.server) for n in names for t in types))
    store.save_scan("DNS lookup", ", ".join(names), result)
    return result

@app.get("/api/propagation")
async def propagation(name: str, type: str = "A"):
    rows = await asyncio.gather(*(query(name, type, ip) for ip in RESOLVERS.values()))
    result = [{**r, "resolver": label} for label, r in zip(RESOLVERS, rows)]
    store.save_scan("Propagation", name, result)
    return result

@app.get("/api/domain-report")
async def domain_report(name: str, type: str = "A", server: str = "1.1.1.1"):
    target = name.strip().rstrip(".").lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not target or len(target) > 253 or not all(re.fullmatch(label, part) for part in target.split(".")):
        raise HTTPException(400, "Enter a valid hostname")
    if type != "ALL" and type not in TYPES:
        raise HTTPException(400, "Unsupported record type")
    validate_server(server)

    record_types = list(COMMON)
    if type not in ("ALL", *record_types):
        record_types.append(type)
    propagation_type = type if type in TYPES else "A"
    record_task = asyncio.gather(*(query(target, rtype, server) for rtype in record_types))
    resolver_task = asyncio.gather(*(
        query(target, propagation_type, ip) for ip in RESOLVERS.values()
    ))
    doh_task = asyncio.gather(*(
        query_doh(target, propagation_type, provider) for provider in DOH_RESOLVERS
    ))
    records, resolvers, doh_resolvers, dnssec, email, cname, ip_info = await asyncio.gather(
        record_task,
        resolver_task,
        doh_task,
        collect_sync(monitoring.check_dnssec, target),
        collect_sync(checks.run, "Email health", target, "default"),
        collect_sync(checks.run, "Dangling CNAME", target, ""),
        collect_sync(checks.run, "IP info", target, ""),
    )
    propagation_results = [
        {**row, "resolver": label}
        for label, row in zip(RESOLVERS, resolvers)
    ]
    result = {
        "target": target,
        "query": {"type": type, "server": server},
        "records": records,
        "propagation": propagation_results,
        "dohResolvers": doh_resolvers,
        "dnssec": dnssec,
        "email": email,
        "cname": cname,
        "ipInfo": ip_info,
    }
    result["reportId"] = store.save_scan("Domain report", target, result)
    return result

@app.get("/api/dnssec")
async def dnssec(name: str):
    try:
        result = await asyncio.to_thread(monitoring.check_dnssec, name)
    except Exception as e:
        raise HTTPException(400, str(e) or type(e).__name__)
    store.save_scan("DNSSEC", name, result)
    return result

@app.get("/api/ssl")
def cert(host: str, port: int = 443):
    if port not in (443, 465, 636, 993, 995, 8443):
        raise HTTPException(400, "Port not allowed")
    try:
        ip = socket.getaddrinfo(host, port, socket.AF_INET)[0][4][0]
        if not ipaddress.ip_address(ip).is_global:
            raise HTTPException(400, "Private addresses are not allowed")
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        with socket.create_connection((ip, port), 5) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            c = x509.load_der_x509_certificate(t.getpeercert(True))
        trusted = True
        try:
            with socket.create_connection((ip, port), 5) as s, ssl.create_default_context().wrap_socket(s, server_hostname=host):
                pass
        except ssl.SSLCertVerificationError:
            trusted = False
    except OSError as e:
        raise HTTPException(400, str(e))
    result = {"subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(), "trusted": trusted,
            "expires": c.not_valid_after_utc.isoformat(),
            "daysLeft": int((c.not_valid_after_utc.timestamp() - time.time()) // 86400)}
    store.save_scan("SSL check", host, result)
    return result

@app.get("/api/subnet")
def subnet(cidr: str):
    try:
        n = ipaddress.ip_network(cidr, strict=False)
    except ValueError as e:
        raise HTTPException(400, str(e))
    result = {"network": str(n), "netmask": str(n.netmask), "first": str(n[0]), "last": str(n[-1]), "addresses": str(n.num_addresses)}
    store.save_scan("IP calculator", cidr, result)
    return result

# --- production additions ---
import os
from collections import defaultdict, deque
from pathlib import Path
from dotenv import load_dotenv
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
import checks

load_dotenv(Path(__file__).resolve().parent.parent / ".env")

hits = defaultdict(deque)
RATE = int(os.getenv("RATE_PER_MINUTE", "30"))
KEY = os.getenv("API_KEY")

@app.middleware("http")
async def guard(request, call_next):
    public_report = request.url.path.startswith("/api/reports/")
    if request.url.path.startswith("/api/") and request.url.path != "/api/health":
        if KEY and not public_report and request.headers.get("x-api-key") != KEY:
            return JSONResponse({"detail": "Invalid API key"}, 401)
        now = time.monotonic()
        if len(hits) > 10000:
            hits.clear()
        q = hits[request.client.host]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE:
            return JSONResponse({"detail": "Too many requests, wait a minute"}, 429)
        q.append(now)
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response

@app.get("/api/health")
def health():
    return {"ok": True}

@app.get("/api/history")
def history(limit: int = Query(default=50, ge=1, le=200)):
    return store.list_scans(limit)

@app.get("/api/reports/{scan_id}")
def report(scan_id: str):
    result = store.get_scan(scan_id)
    if result is None:
        raise HTTPException(404, "Report not found")
    return result

class MonitorRequest(BaseModel):
    kind: Literal["dns", "dnssec", "ssl", "uptime"]
    target: str = Field(min_length=1, max_length=253)
    record_type: Literal["A", "AAAA", "CNAME", "MX", "TXT"] = "A"
    interval_seconds: int = Field(default=300, ge=60, le=86400)

@app.get("/api/monitors")
def monitors():
    return store.list_monitors()

@app.post("/api/monitors")
def add_monitor(request: MonitorRequest):
    target = request.target.strip().rstrip(".").lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if not target or len(target) > 253 or not all(re.fullmatch(label, part) for part in target.split(".")):
        raise HTTPException(400, "Enter a valid hostname")
    try:
        return store.create_monitor(
            request.kind, target, request.record_type, request.interval_seconds
        )
    except ValueError as e:
        raise HTTPException(409, str(e))

@app.delete("/api/monitors/{monitor_id}")
def remove_monitor(monitor_id: str):
    if not store.delete_monitor(monitor_id):
        raise HTTPException(404, "Monitor not found")
    return {"ok": True}

@app.get("/api/alerts")
def alerts(limit: int = Query(default=50, ge=1, le=200)):
    return store.list_alerts(limit)

@app.get("/api/tools/{tool}")
def tools(tool: str, target: str, extra: str = ""):
    try:
        result = checks.run(tool, target.strip(), extra.strip())
    except Exception as e:
        raise HTTPException(400, str(e) or type(e).__name__)
    store.save_scan(tool, target.strip(), result)
    return result

static = Path(__file__).parent / "static"
if static.exists():
    app.mount("/", StaticFiles(directory=static, html=True))
