from fastapi.testclient import TestClient
import pytest
import io
import json
import dns.message
import dns.rrset
import main
from main import app
import monitoring
import store

@pytest.fixture
def client():
    store.reset()
    with TestClient(app) as test_client:
        yield test_client

def test_health(client):
    assert client.get("/api/health").json() == {"ok": True}

def test_reset_clears_in_memory_history_and_monitors():
    scan_id = store.save_scan("test", "example.com", {"ok": True})
    monitor = store.create_monitor("dns", "example.com", "A", 60)
    assert store.get_scan(scan_id) is not None
    assert store.get_monitor(monitor["id"]) is not None

    store.reset()
    assert store.list_scans() == []
    assert store.list_monitors() == []

def test_subnet_ipv6(client):
    assert client.get("/api/subnet?cidr=2001:db8::1/64").json()["network"] == "2001:db8::/64"

def test_private_blocked(client):
    assert client.get("/api/ssl?host=127.0.0.1").status_code == 400
    assert client.get("/api/tools/HTTP headers?target=127.0.0.1").status_code == 400

def test_scan_history_and_shareable_report(client):
    result = client.get("/api/subnet?cidr=192.0.2.0/24")
    assert result.status_code == 200

    scans = client.get("/api/history").json()
    assert scans[0]["kind"] == "IP calculator"
    report = client.get(f"/api/reports/{scans[0]['id']}")
    assert report.status_code == 200
    assert report.json()["result"]["network"] == "192.0.2.0/24"

def test_share_report_remains_public_with_api_key(client, monkeypatch):
    client.get("/api/subnet?cidr=192.0.2.0/24")
    scan_id = client.get("/api/history").json()[0]["id"]
    monkeypatch.setattr(main, "KEY", "test-key")
    assert client.get("/api/history").status_code == 401
    assert client.get(f"/api/reports/{scan_id}").status_code == 200

def test_monitor_validation_and_change_alert(client):
    response = client.post("/api/monitors", json={
        "kind": "dns", "target": "Example.COM", "record_type": "A", "interval_seconds": 60
    })
    assert response.status_code == 200
    monitor = response.json()
    assert monitor["target"] == "example.com"
    assert client.post("/api/monitors", json={
        "kind": "uptime", "target": "example.com", "interval_seconds": 10
    }).status_code == 422

    store.record_monitor_result(monitor["id"], "up", {"records": ["192.0.2.1"]})
    store.record_monitor_result(monitor["id"], "down", {"records": []})
    alerts = client.get("/api/alerts").json()
    assert len(alerts) == 1
    assert "status changed to down" in alerts[0]["message"]

def test_ssl_monitor_does_not_alert_for_countdown(client):
    monitor = client.post("/api/monitors", json={
        "kind": "ssl", "target": "example.com", "interval_seconds": 60
    }).json()
    store.record_monitor_result(monitor["id"], "up", {"trusted": True, "daysLeft": 30})
    store.record_monitor_result(monitor["id"], "up", {"trusted": True, "daysLeft": 29})
    assert client.get("/api/alerts").json() == []

def test_deleting_monitor_removes_its_alerts(client):
    monitor = client.post("/api/monitors", json={
        "kind": "dns", "target": "example.com", "record_type": "A", "interval_seconds": 60
    }).json()
    store.record_monitor_result(monitor["id"], "down", {"records": []})
    assert len(client.get("/api/alerts").json()) == 1

    assert client.delete(f"/api/monitors/{monitor['id']}").json() == {"ok": True}
    assert client.get("/api/monitors").json() == []
    assert client.get("/api/alerts").json() == []

@pytest.mark.parametrize(
    ("payload", "authenticated", "response_code"),
    [
        ({"Status": 0, "AD": True}, True, "NOERROR"),
        ({"Status": 0, "AD": False}, False, "NOERROR"),
        ({"Status": 2, "AD": False}, False, "SERVFAIL"),
    ],
)
def test_dnssec_check_uses_google_public_dns_https(monkeypatch, payload, authenticated, response_code):
    def fake_urlopen(request, timeout):
        assert request.full_url.startswith("https://dns.google/resolve?")
        assert "name=example.com" in request.full_url
        assert "do=1" in request.full_url
        assert timeout == 5
        return io.BytesIO(json.dumps(payload).encode())

    monkeypatch.setattr(monitoring.urllib.request, "urlopen", fake_urlopen)
    result = monitoring.check_dnssec("example.com")
    assert result["authenticated"] is authenticated
    assert result["responseCode"] == response_code
    assert result["resolver"] == "Google Public DNS (HTTPS)"

def test_doh_query_uses_http2_and_parses_dns_answers(monkeypatch):
    def fake_https(message, endpoint, timeout, http_version):
        assert endpoint == main.DOH_RESOLVERS["Google"]
        assert timeout == 5
        assert http_version == main.dns.query.HTTPVersion.H2
        response = dns.message.make_response(message)
        response.answer.append(
            dns.rrset.from_text("example.com.", 300, "IN", "A", "192.0.2.1")
        )
        return response

    monkeypatch.setattr(main.dns.query, "https", fake_https)
    result = main.query_doh_sync("example.com", "A", "Google")

    assert result["status"] == "OK"
    assert result["rcode"] == "NOERROR"
    assert result["records"] == ["192.0.2.1"]
    assert result["ms"] >= 0

def test_domain_report_collects_one_domain_in_a_single_request(client, monkeypatch):
    async def fake_query(name, record_type, server):
        return {
            "name": name, "type": record_type, "server": server,
            "records": ["192.0.2.1"] if record_type == "A" else [],
            "ttl": 120, "status": "OK", "ms": 12,
        }

    async def fake_query_doh(*call_args):
        provider = call_args[2]
        return {
            "resolver": provider, "status": "OK", "rcode": "NOERROR",
            "records": ["192.0.2.1"], "ms": 8,
        }

    async def fake_collect(*call_args):
        args = call_args[1:]
        if args and args[0] == "Email health":
            return {"spf": ["v=spf1 -all"], "dmarc": ["v=DMARC1; p=reject"], "dkim": []}
        if args and args[0] == "Dangling CNAME":
            return {"result": "No CNAME on this name"}
        if args and args[0] == "IP info":
            return {"ip": "192.0.2.1"}
        return {"authenticated": True}

    monkeypatch.setattr(main, "query", fake_query)
    monkeypatch.setattr(main, "query_doh", fake_query_doh)
    monkeypatch.setattr(main, "collect_sync", fake_collect)
    response = client.get("/api/domain-report?name=Example.com&type=A&server=1.1.1.1")
    assert response.status_code == 200
    report = response.json()
    assert report["target"] == "example.com"
    assert report["records"][0]["type"] == "A"
    assert report["propagation"][0]["resolver"] == "Google"
    assert report["dohResolvers"][0]["resolver"] == "Google"
    assert report["reportId"]
    assert client.get("/api/reports/" + report["reportId"]).status_code == 200
