import json
import os
import socket
import ssl
from datetime import datetime, timezone
import dns.resolver
from flask import Flask, jsonify, render_template, request
from flask_cors import CORS

app = Flask(__name__)
CORS(app)

DATA_FILE = "domains.json"
DEFAULT_DOMAINS = ["dopatapastries.co.ke", "truehost.co.ke", "google.com"]


def load_domains():
    if not os.path.exists(DATA_FILE):
        save_domains(DEFAULT_DOMAINS)
    with open(DATA_FILE, "r") as f:
        return json.load(f)


def save_domains(domains):
    with open(DATA_FILE, "w") as f:
        json.dump(sorted(list(set(domains))), f, indent=2)


def check_dns_records(domain):
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3.0
    resolver.lifetime = 3.0
    result = {
        "a_records": [],
        "ns_records": [],
        "spf": {"status": "missing", "record": None},
        "dmarc": {"status": "missing", "record": None},
        "dkim": {"status": "missing", "selector": None},
    }

    # A Records
    try:
        answers = resolver.resolve(domain, "A")
        result["a_records"] = [rdata.to_text() for rdata in answers]
    except Exception:
        pass

    # NS Records
    try:
        answers = resolver.resolve(domain, "NS")
        result["ns_records"] = [rdata.to_text().rstrip(".") for rdata in answers]
    except Exception:
        pass

    # SPF Record
    try:
        answers = resolver.resolve(domain, "TXT")
        for rdata in answers:
            txt = "".join([s.decode("utf-8", errors="ignore") for s in rdata.strings])
            if txt.lower().startswith("v=spf1"):
                result["spf"] = {"status": "valid", "record": txt}
                break
    except Exception:
        pass

    # DMARC Record
    try:
        answers = resolver.resolve(f"_dmarc.{domain}", "TXT")
        for rdata in answers:
            txt = "".join([s.decode("utf-8", errors="ignore") for s in rdata.strings])
            if txt.lower().startswith("v=dmarc1"):
                result["dmarc"] = {"status": "valid", "record": txt}
                break
    except Exception:
        pass

    # DKIM Probe (Common Selectors)
    for selector in ["default", "mail", "google", "k1", "dkim", "selector1"]:
        try:
            answers = resolver.resolve(f"{selector}._domainkey.{domain}", "TXT")
            for rdata in answers:
                txt = "".join([s.decode("utf-8", errors="ignore") for s in rdata.strings])
                if "v=dkim1" in txt.lower() or "p=" in txt.lower():
                    result["dkim"] = {"status": "valid", "selector": selector}
                    break
            if result["dkim"]["status"] == "valid":
                break
        except Exception:
            continue

    return result


def check_ssl(domain):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=4.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                days_left = (not_after - datetime.now(timezone.utc)).days
                issuer = dict(x[0] for x in cert.get("issuer", []))
                return {
                    "valid": days_left > 0,
                    "days_remaining": days_left,
                    "expires_on": not_after.strftime("%Y-%m-%d"),
                    "issuer": issuer.get("organizationName", "Unknown"),
                    "status": "critical" if days_left < 7 else ("warning" if days_left < 21 else "healthy"),
                }
    except Exception as e:
        return {"valid": False, "days_remaining": 0, "error": str(e), "status": "critical"}


def inspect_domain(domain):
    domain = domain.strip().lower().replace("https://", "").replace("http://", "").split("/")[0]
    dns_info = check_dns_records(domain)
    ssl_info = check_ssl(domain)

    score = 0
    if dns_info["a_records"]:
        score += 25
    if ssl_info["valid"] and ssl_info["days_remaining"] >= 7:
        score += 30
    if dns_info["spf"]["status"] == "valid":
        score += 15
    if dns_info["dmarc"]["status"] == "valid":
        score += 15
    if dns_info["dkim"]["status"] == "valid":
        score += 15

    return {
        "domain": domain,
        "health_score": score,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "dns": dns_info,
        "ssl": ssl_info,
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/domains", methods=["GET", "POST", "DELETE"])
def manage_domains():
    domains = load_domains()
    if request.method == "POST":
        data = request.get_json() or {}
        new_domain = data.get("domain", "").strip().lower()
        if new_domain and new_domain not in domains:
            domains.append(new_domain)
            save_domains(domains)
    elif request.method == "DELETE":
        data = request.get_json() or {}
        target = data.get("domain", "").strip().lower()
        domains = [d for d in domains if d != target]
        save_domains(domains)
    return jsonify({"domains": domains})


@app.route("/api/check/<domain>")
def check_single(domain):
    return jsonify(inspect_domain(domain))


@app.route("/api/status")
def api_status():
    """Correlation endpoint consumed by App #8 (Unified Command Center)."""
    domains = load_domains()
    results = [inspect_domain(d) for d in domains]
    critical_count = sum(
        1 for r in results if r["ssl"]["status"] == "critical" or not r["dns"]["a_records"]
    )
    avg_score = round(sum(r["health_score"] for r in results) / len(results), 1) if results else 0
    return jsonify({
        "service": "dns-ssl-sentinel",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_monitored": len(results),
            "critical_alerts": critical_count,
            "average_health_score": avg_score,
        },
        "items": results,
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5001, debug=True)