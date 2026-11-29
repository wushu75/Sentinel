"""Sentinel UK — Demo API.

Provides a curated live threat scan for the interactive demo.
Pulls real data from free threat intelligence APIs and formats it
for the front-end alert feed.
"""

from __future__ import annotations
import asyncio
from datetime import datetime

from fastapi import APIRouter, Query
from app.services import threat_intel
from app.models.threats import Severity, ThreatType, ActionTaken, ThreatIndicator

router = APIRouter(prefix="/api/v1/demo", tags=["Demo"])


# IPs and URLs to scan during the demo — mix of known-bad and clean
# to show both detection and clearance
DEMO_TARGETS = {
    "ips": [
        "185.220.101.1",   # Known Tor exit node
        "91.215.85.209",   # Commonly reported
        "45.33.32.156",    # Scanme (Nmap test host)
        "1.1.1.1",         # Cloudflare — should be clean
        "8.8.8.8",         # Google DNS — should be clean
    ],
    "urls": [
        "https://example.com",
        "http://testphishing.com",
    ],
    "hashes": [
        "7c27f1f1bea82f7dad50ff65e7b15964",  # Known malware hash
        "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6",  # Unlikely to match — clean
    ],
    "dependencies": [
        {"package": "lodash", "version": "4.17.20", "ecosystem": "npm"},
        {"package": "log4j-core", "version": "2.14.1", "ecosystem": "Maven"},
    ],
}


@router.get("/scan", summary="Run live demo scan")
async def run_demo_scan(
    include_feed: bool = Query(default=True, description="Include recent ThreatFox IOCs"),
    ip_count: int = Query(default=3, ge=1, le=5, description="Number of IPs to scan"),
    feed_limit: int = Query(default=5, ge=1, le=20, description="Number of feed items"),
):
    """Run a live threat scan for the interactive demo.

    Scans a curated set of IPs, URLs, and hashes against real threat
    intelligence APIs. Returns results formatted for the front-end
    alert feed.
    """
    results: list[dict] = []
    scan_start = datetime.utcnow()

    # Run all scans in parallel
    tasks = []

    # IP scans
    for ip in DEMO_TARGETS["ips"][:ip_count]:
        tasks.append(("ip", ip, threat_intel.check_ip(ip)))

    # URL scans
    for url in DEMO_TARGETS["urls"]:
        tasks.append(("url", url, threat_intel.check_url(url)))

    # Hash lookups
    for h in DEMO_TARGETS["hashes"]:
        tasks.append(("hash", h, threat_intel.check_hash(h)))

    # Dependency checks
    for dep in DEMO_TARGETS["dependencies"]:
        tasks.append((
            "dependency",
            f"{dep['package']}@{dep['version']}",
            threat_intel.check_dependency(dep["package"], dep["version"], dep["ecosystem"]),
        ))

    # Recent IOC feed
    if include_feed:
        tasks.append(("feed", "threatfox", threat_intel.get_recent_iocs(days=1, limit=feed_limit)))

    # Execute all in parallel
    raw_results = await asyncio.gather(*[t[2] for t in tasks], return_exceptions=True)

    # Format results into demo alerts
    alert_id = 0
    for (scan_type, target, _), result in zip(tasks, raw_results):
        if isinstance(result, Exception):
            continue

        if scan_type == "ip" and result:
            alert_id += 1
            ip_report = result
            sev = "low"
            if ip_report.risk_score >= 80:
                sev = "critical"
            elif ip_report.risk_score >= 60:
                sev = "high"
            elif ip_report.risk_score >= 40:
                sev = "medium"

            action = "blocked" if ip_report.is_malicious else "clear"
            action_label = "Blocked" if ip_report.is_malicious else "Clear"

            results.append({
                "id": alert_id,
                "type": "ip_scan",
                "sev": sev,
                "title": f"IP scan: {ip_report.ip}" + (" — threats detected" if ip_report.is_malicious else " — clean"),
                "meta": f"Risk: {ip_report.risk_score}/100 · {ip_report.country or 'Unknown'}" +
                        (f" · {len(ip_report.vulnerabilities)} CVEs" if ip_report.vulnerabilities else ""),
                "action": action,
                "actionLabel": action_label,
                "detail": {
                    "type": "IP Reputation",
                    "source": f"{ip_report.isp or 'Unknown ISP'} · {ip_report.country or 'Unknown'}",
                    "target": ip_report.ip,
                    "confidence": ip_report.abuse_confidence or ip_report.risk_score,
                    "mitre": "T1090 — Proxy" if ip_report.is_malicious else "N/A",
                    "summary": ip_report.summary,
                    "ports": ip_report.open_ports[:10],
                    "vulns": ip_report.vulnerabilities[:5],
                    "hostnames": ip_report.hostnames[:5],
                },
                "timestamp": ip_report.checked_at.isoformat(),
            })

        elif scan_type == "url" and result:
            alert_id += 1
            url_report = result
            sev = "low"
            if url_report.risk_score >= 80:
                sev = "critical"
            elif url_report.risk_score >= 60:
                sev = "high"
            elif url_report.risk_score >= 40:
                sev = "medium"

            results.append({
                "id": alert_id,
                "type": "url_scan",
                "sev": sev,
                "title": f"URL scan: {target[:40]}…" if len(target) > 40 else f"URL scan: {target}" +
                         (" — MALICIOUS" if url_report.is_malicious else " — clean"),
                "meta": f"Risk: {url_report.risk_score}/100" +
                        (f" · {', '.join(url_report.tags[:3])}" if url_report.tags else ""),
                "action": "blocked" if url_report.is_malicious else "clear",
                "actionLabel": "Blocked" if url_report.is_malicious else "Clear",
                "detail": {
                    "type": "URL Analysis",
                    "source": target,
                    "target": "Network perimeter",
                    "confidence": url_report.risk_score,
                    "mitre": "T1566.002 — Spearphishing Link" if url_report.phishing else
                             "T1105 — Ingress Tool Transfer" if url_report.malware_distribution else "N/A",
                    "summary": url_report.summary,
                },
                "timestamp": url_report.checked_at.isoformat(),
            })

        elif scan_type == "hash" and result:
            alert_id += 1
            results.append({
                "id": alert_id,
                "type": "hash_scan",
                "sev": "critical",
                "title": f"Malware detected: {target[:16]}…",
                "meta": result.summary[:60],
                "action": "quarantined",
                "actionLabel": "Quarantined",
                "detail": {
                    "type": "Malware Hash",
                    "source": "File upload scan",
                    "target": target,
                    "confidence": result.confidence,
                    "mitre": result.mitre_att_ck or "T1204 — User Execution",
                    "summary": result.summary,
                },
                "timestamp": result.timestamp.isoformat(),
            })

        elif scan_type == "dependency" and result:
            if result.is_vulnerable:
                alert_id += 1
                results.append({
                    "id": alert_id,
                    "type": "dependency_scan",
                    "sev": "high",
                    "title": f"Vulnerable dependency: {result.package}@{result.version}",
                    "meta": f"{len(result.vulnerabilities)} CVE(s) · {result.ecosystem}",
                    "action": "critical-a",
                    "actionLabel": "Patching",
                    "detail": {
                        "type": "Supply Chain",
                        "source": f"{result.ecosystem} · {result.package}@{result.version}",
                        "target": "Application dependencies",
                        "confidence": 95,
                        "mitre": "T1195.002 — Compromise Software Supply Chain",
                        "summary": result.summary,
                        "vulnerabilities": result.vulnerabilities[:5],
                    },
                    "timestamp": result.checked_at.isoformat(),
                })

        elif scan_type == "feed" and result:
            for ioc in result:
                alert_id += 1
                results.append({
                    "id": alert_id,
                    "type": "threat_feed",
                    "sev": ioc.severity.value,
                    "title": f"IOC: {ioc.indicator[:40]}",
                    "meta": ioc.summary[:60],
                    "action": ioc.action.value,
                    "actionLabel": ioc.action.value.replace("_", " ").title(),
                    "detail": {
                        "type": ioc.threat_type.value.replace("_", " ").title(),
                        "source": "ThreatFox Intelligence Feed",
                        "target": ioc.indicator,
                        "confidence": ioc.confidence,
                        "mitre": ioc.mitre_att_ck or "N/A",
                        "summary": ioc.summary,
                    },
                    "timestamp": ioc.timestamp.isoformat(),
                })

    scan_end = datetime.utcnow()

    return {
        "status": "complete",
        "scan_duration_ms": int((scan_end - scan_start).total_seconds() * 1000),
        "total_alerts": len(results),
        "threats_found": sum(1 for r in results if r["action"] in ("blocked", "quarantined", "critical-a")),
        "clean": sum(1 for r in results if r["action"] == "clear"),
        "alerts": results,
    }


@router.get("/status", summary="Demo API status")
async def demo_status():
    """Check which threat intelligence sources are available."""
    settings = threat_intel.get_settings()
    return {
        "mode": "live",
        "sources": {
            "abuseipdb": bool(settings.abuseipdb_api_key),
            "shodan_internetdb": True,
            "urlhaus": True,
            "threatfox": True,
            "malwarebazaar": True,
            "osv_dev": True,
        },
        "note": "Sources marked True require no API key. AbuseIPDB needs a free key for IP reputation scoring.",
    }
