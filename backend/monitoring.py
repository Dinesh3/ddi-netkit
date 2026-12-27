import asyncio
import ipaddress
import json
import socket
import ssl
import time
import urllib.parse
import urllib.request

import dns.rcode
import dns.resolver

import checks
import store


def check_dns(target, record_type):
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    try:
        answer = resolver.resolve(target, record_type, lifetime=5, raise_on_no_answer=False)
        records = sorted(record.to_text() for record in answer)
        return {"records": records}
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer) as exc:
        return {"records": [], "status": type(exc).__name__}


def check_dnssec(target):
    params = urllib.parse.urlencode({"name": target, "type": "A", "do": "1"})
    request = urllib.request.Request(
        f"https://dns.google/resolve?{params}",
        headers={"accept": "application/dns-json"},
    )
    with urllib.request.urlopen(request, timeout=5) as response:
        result = json.load(response)
    if not isinstance(result, dict) or not isinstance(result.get("Status"), int) or not isinstance(result.get("AD"), bool):
        raise ValueError("Google Public DNS returned an invalid DNSSEC response")
    response_code = dns.rcode.to_text(result["Status"])
    authenticated = result["AD"]
    return {
        "authenticated": authenticated,
        "status": "Authenticated" if authenticated else "Not authenticated by Google Public DNS",
        "resolver": "Google Public DNS (HTTPS)",
        "responseCode": response_code,
        "note": "Reports Google Public DNS's AD flag over HTTPS; it is not an independent DNSSEC chain validation.",
    }


def check_ssl(target):
    addresses = socket.getaddrinfo(target, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)
    public_addresses = sorted({
        item[4][0] for item in addresses
        if ipaddress.ip_address(item[4][0]).is_global
    })
    if not public_addresses:
        raise ValueError("Only public addresses are allowed")
    context = ssl.create_default_context()
    with socket.create_connection((public_addresses[0], 443), timeout=5) as raw:
        with context.wrap_socket(raw, server_hostname=target) as connection:
            certificate = connection.getpeercert()
    expires = certificate.get("notAfter")
    if not expires:
        raise ValueError("The server did not provide a certificate expiry")
    expires_at = ssl.cert_time_to_seconds(expires)
    days_left = int((expires_at - time.time()) // 86400)
    return {"trusted": True, "expires": expires, "daysLeft": days_left}


def check_uptime(target):
    result = checks.web(target, "")
    final_status = result["hops"][-1]["status"]
    return {
        "online": 200 <= final_status < 400,
        "httpStatus": final_status,
        "url": result["hops"][-1]["url"],
    }


def perform(monitor):
    kind = monitor["kind"]
    target = monitor["target"]
    if kind == "dns":
        result = check_dns(target, monitor["record_type"])
        return ("up" if result.get("records") else "down"), result
    if kind == "dnssec":
        result = check_dnssec(target)
        return ("up" if result["authenticated"] else "warning"), result
    if kind == "ssl":
        result = check_ssl(target)
        return ("up" if result["daysLeft"] >= 14 else "warning"), result
    result = check_uptime(target)
    return ("up" if result["online"] else "down"), result


async def run_monitor(monitor):
    try:
        status, result = await asyncio.to_thread(perform, monitor)
    except Exception as exc:
        status, result = "down", {"error": str(exc) or type(exc).__name__}
    store.record_monitor_result(monitor["id"], status, result)


async def scheduler():
    while True:
        for monitor in store.due_monitors():
            await run_monitor(monitor)
        await asyncio.sleep(15)
