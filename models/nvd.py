import os
import requests

NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cves(keyword: str) -> list[dict]:
    params = {"keywordSearch": keyword, "resultsPerPage": 50}
    api_key = os.getenv("NVD_API_KEY")
    headers = {"apiKey": api_key} if api_key else {}

    try:
        resp = requests.get(NVD_BASE, params=params, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException:
        return []

    results = []
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        metrics = cve.get("metrics", {})

        score = None
        severity = "UNKNOWN"
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                m = metrics[key][0]
                if "cvssData" in m:
                    score = m["cvssData"].get("baseScore")
                    severity = m["cvssData"].get("baseSeverity", "UNKNOWN")
                break

        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break

        results.append({
            "cve_id": cve["id"],
            "description": desc[:500],
            "severity": severity.upper(),
            "cvss_score": score,
            "published": cve.get("published", "")[:10],
            "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
        })

    return results
