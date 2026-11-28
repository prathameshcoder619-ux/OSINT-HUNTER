from __future__ import annotations
import hashlib, json, socket, ssl, ipaddress, re
from datetime import datetime, timezone
from urllib.parse import urlparse
from pathlib import Path
from typing import Any
import requests

USER_AGENT = "OSINTHunter/0.1 (+local authorized research)"

def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()

def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def validate_public_host(host: str) -> None:
    """Reject localhost/private/reserved destinations before making outbound requests."""
    if not host or host.lower() in {"localhost", "localhost.localdomain"}:
        raise ValueError("A public internet hostname is required.")
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ValueError(f"DNS lookup failed for {host}: {e}") from e
    addresses = {ipaddress.ip_address(info[4][0].split("%")[0]) for info in infos}
    if not addresses or any(not ip.is_global for ip in addresses):
        raise ValueError("Private, loopback, link-local, and reserved network targets are blocked.")

def normalize_domain(value: str) -> str:
    value = value.strip()
    if "://" in value:
        parsed = urlparse(value)
        host = parsed.hostname
    else:
        host = value.split("/")[0].split(":")[0]
    if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
        raise ValueError("Enter a valid public domain, e.g. example.org")
    host = host.encode("idna").decode("ascii").lower().strip(".")
    if "." not in host:
        raise ValueError("A fully qualified public domain is required.")
    return host

def collect_domain(domain_input: str, timeout: float = 8.0) -> dict[str, Any]:
    domain = normalize_domain(domain_input)
    validate_public_host(domain)
    result: dict[str, Any] = {
        "kind": "organization_domain_audit", "target": domain,
        "collected_at": now_iso(), "sources": [], "findings": [], "errors": []
    }
    # DNS A/AAAA
    try:
        records = sorted({info[4][0] for info in socket.getaddrinfo(domain, None)})
        result["dns"] = records
        result["sources"].append({"type": "DNS resolver", "reference": domain})
        result["findings"].append({"title": "Public DNS addresses", "value": records, "severity": "info"})
    except Exception as e:
        result["errors"].append(f"DNS: {e}")
    # TLS certificate metadata
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter")
        result["tls"] = {
            "subject": cert.get("subject", []), "issuer": cert.get("issuer", []),
            "not_after": not_after, "subject_alt_name": cert.get("subjectAltName", [])[:30]
        }
        result["sources"].append({"type": "TLS certificate", "reference": f"{domain}:443"})
        result["findings"].append({"title": "TLS certificate expiry", "value": not_after or "Not supplied", "severity": "info"})
    except Exception as e:
        result["errors"].append(f"TLS: {e}")
    # HTTP response headers, redirects constrained to public hosts
    try:
        url = f"https://{domain}/"
        with requests.Session() as session:
            session.headers["User-Agent"] = USER_AGENT
            response = session.get(url, timeout=timeout, allow_redirects=False, stream=True)
        result["http"] = {
            "status_code": response.status_code,
            "headers": {k: v for k, v in response.headers.items() if k.lower() in {
                "server", "content-type", "strict-transport-security", "content-security-policy",
                "x-content-type-options", "x-frame-options", "referrer-policy", "permissions-policy"
            }},
        }
        response.close()
        result["sources"].append({"type": "HTTPS response headers", "reference": url})
        security_headers = {k.lower() for k in result["http"]["headers"]}
        checks = [
            ("strict-transport-security", "HSTS header"),
            ("content-security-policy", "Content Security Policy"),
            ("x-content-type-options", "X-Content-Type-Options"),
            ("x-frame-options", "X-Frame-Options"),
        ]
        for key, label in checks:
            present = key in security_headers
            result["findings"].append({
                "title": label, "value": "Present" if present else "Not observed",
                "severity": "info" if present else "review"
            })
    except Exception as e:
        result["errors"].append(f"HTTPS headers: {e}")
    result["evidence_hash"] = hashlib.sha256(json.dumps(result, sort_keys=True, default=str).encode()).hexdigest()
    return result

def save_case(case_dir: str | Path, record: dict[str, Any]) -> Path:
    directory = Path(case_dir)
    directory.mkdir(parents=True, exist_ok=True)
    record = dict(record)
    record.setdefault("recorded_at", now_iso())
    filename = f"{record.get('kind','record')}_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.json"
    path = directory / filename
    path.write_text(json.dumps(record, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    return path

def add_public_reference(url: str, label: str = "") -> dict[str, Any]:
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"https", "http"} or not parsed.hostname:
        raise ValueError("Provide a complete http(s) URL.")
    validate_public_host(parsed.hostname)
    return {
        "kind": "public_reference", "url": url.strip(), "label": label.strip(),
        "collected_at": now_iso(),
        "note": "User-supplied reference; OSINT HUNTER does not scrape or infer private identity data."
    }
