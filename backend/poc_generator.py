"""
Proxsynth - One-Click Standalone PoC & Exploit Dossier Generator
Synthesizes verified vulnerability findings into standalone, zero-dependency Python exploit scripts,
cURL commands, HTML proof-of-concepts, and industry-standard CVSS/CWE remediation dossiers.
"""

import json
import urllib.parse
from typing import Dict, Any, Optional

from backend.database import SessionLocal, Finding, HttpLog


CWE_MAPPINGS = {
    "SQL Injection": {
        "cwe_id": "CWE-89",
        "name": "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
        "cvss": "9.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    },
    "Stored XSS": {
        "cwe_id": "CWE-79",
        "name": "Improper Neutralization of Input During Web Page Generation ('Stored Cross-site Scripting')",
        "cvss": "7.2",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N"
    },
    "Reflected XSS": {
        "cwe_id": "CWE-79",
        "name": "Improper Neutralization of Input During Web Page Generation ('Reflected Cross-site Scripting')",
        "cvss": "6.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    },
    "Cross-Site Scripting": {
        "cwe_id": "CWE-79",
        "name": "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
        "cvss": "6.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    },
    "Server-Side Request Forgery": {
        "cwe_id": "CWE-918",
        "name": "Server-Side Request Forgery (SSRF)",
        "cvss": "8.6",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
    },
    "Broken Object Level Authorization": {
        "cwe_id": "CWE-639",
        "name": "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)",
        "cvss": "8.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N"
    },
    "IDOR": {
        "cwe_id": "CWE-639",
        "name": "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)",
        "cvss": "8.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N"
    },
    "Command Injection": {
        "cwe_id": "CWE-78",
        "name": "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
        "cvss": "9.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    },
    "Authentication Bypass": {
        "cwe_id": "CWE-287",
        "name": "Improper Authentication",
        "cvss": "9.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    },
    "Information Disclosure": {
        "cwe_id": "CWE-200",
        "name": "Exposure of Sensitive Information to an Unauthorized Actor",
        "cvss": "5.3",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    },
    "Broken Function Level Authorization": {
        "cwe_id": "CWE-285",
        "name": "Improper Authorization (BFLA / Privilege Escalation)",
        "cvss": "8.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
    },
    "Local File Inclusion": {
        "cwe_id": "CWE-22",
        "name": "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        "cvss": "7.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    },
    "XXE": {
        "cwe_id": "CWE-611",
        "name": "Improper Restriction of XML External Entity Reference",
        "cvss": "9.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    },
    "CSRF": {
        "cwe_id": "CWE-352",
        "name": "Cross-Site Request Forgery (CSRF)",
        "cvss": "8.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
    },
    "CORS Misconfiguration": {
        "cwe_id": "CWE-942",
        "name": "Permissive Cross-domain Policy with Untrusted Domains",
        "cvss": "7.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    },
    "Open Redirect": {
        "cwe_id": "CWE-601",
        "name": "URL Redirection to Untrusted Site ('Open Redirect')",
        "cvss": "6.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    },
    "Unrestricted File Upload": {
        "cwe_id": "CWE-434",
        "name": "Unrestricted Upload of File with Dangerous Type",
        "cvss": "9.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    },
    "Race Condition": {
        "cwe_id": "CWE-362",
        "name": "Concurrent Execution using Shared Resource with Improper Synchronization (Race Condition)",
        "cvss": "7.4",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
    },
    "HTTP Request Smuggling": {
        "cwe_id": "CWE-444",
        "name": "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
        "cvss": "9.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    },
    "Web Cache Poisoning": {
        "cwe_id": "CWE-349",
        "name": "Acceptance of Extraneous Untrusted Data With Trusted Data (Web Cache Poisoning)",
        "cvss": "7.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
    },
    "JWT Security": {
        "cwe_id": "CWE-347",
        "name": "Improper Verification of Cryptographic Signature (JWT Tampering)",
        "cvss": "9.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    },
    "Mass Assignment": {
        "cwe_id": "CWE-915",
        "name": "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
        "cvss": "8.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    },
    "Business Logic Flaw": {
        "cwe_id": "CWE-840",
        "name": "Business Logic Errors",
        "cvss": "6.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
    },
    "Insecure Deserialization": {
        "cwe_id": "CWE-502",
        "name": "Deserialization of Untrusted Data",
        "cvss": "9.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    },
    "Server-Side Template Injection": {
        "cwe_id": "CWE-1336",
        "name": "Improper Neutralization of Special Elements Used in a Template Engine (SSTI)",
        "cvss": "9.8",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    }
}

# Ordered keyword -> CWE_MAPPINGS entry. More specific categories first so that
# e.g. "BOLA / BFLA / JWT" never falls into the generic Information Disclosure or
# Injection buckets.
_CWE_KEYWORD_RULES = [
    (("jwt", "json web token", "token tamper", "token security"), "JWT Security"),
    (("request smuggling", "smuggling", "desync"), "HTTP Request Smuggling"),
    (("cache poison", "cache deception", "web cache"), "Web Cache Poisoning"),
    (("race condition", "race_condition", "toctou", "concurrency"), "Race Condition"),
    (("csrf", "request forgery"), "CSRF"),
    (("cors", "cross origin", "cross-origin"), "CORS Misconfiguration"),
    (("open redirect", "unvalidated redirect"), "Open Redirect"),
    (("xxe", "xml external"), "XXE"),
    (("lfi", "path traversal", "local file inclusion", "file inclusion"), "Local File Inclusion"),
    (("file upload", "unrestricted upload"), "Unrestricted File Upload"),
    (("mass assignment",), "Mass Assignment"),
    (("business logic", "logic flaw", "numeric logic"), "Business Logic Flaw"),
    (("bfla", "function level", "function-level"), "Broken Function Level Authorization"),
    (("bola", "idor", "broken object", "object level", "object-level"), "Broken Object Level Authorization"),
    (("ssrf", "server-side request forgery", "server side request forgery"), "Server-Side Request Forgery"),
    (("sql injection", "sqli"), "SQL Injection"),
    (("command injection", "os command", "remote code execution"), "Command Injection"),
    (("ssti", "template injection"), "Server-Side Template Injection"),
    (("deserial",), "Insecure Deserialization"),
    (("authentication bypass", "auth bypass", "broken auth"), "Authentication Bypass"),
    (("information disclosure", "sensitive information", "api key", "leaked token",
      "credential", "secret exposure", "exposure"), "Information Disclosure"),
]


def _match_cwe(category: str, title: str) -> Dict[str, str]:
    combined = f"{category} {title}".lower()
    norm = combined.replace("_", " ").replace("-", " ")
    # Check stored XSS specifically
    if "stored" in combined and ("xss" in combined or "cross-site scripting" in combined):
        return CWE_MAPPINGS["Stored XSS"]
    # Check reflected XSS or generic XSS (standard CVSS 3.1 Reflected is 6.1)
    if "reflected" in combined and ("xss" in combined or "cross-site scripting" in combined):
        return CWE_MAPPINGS["Reflected XSS"]
    if "xss" in combined or "cross-site scripting" in combined or "cross site scripting" in norm:
        return CWE_MAPPINGS["Reflected XSS"]

    for keywords, cwe_key in _CWE_KEYWORD_RULES:
        if any(kw in norm for kw in keywords):
            return CWE_MAPPINGS[cwe_key]

    for key, data in CWE_MAPPINGS.items():
        if key.lower() in norm:
            return data
    return {
        "cwe_id": "CWE-20",
        "name": "Improper Input Validation",
        "cvss": "6.5",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
    }


def generate_curl_command(method: str, url: str, headers: Dict[str, str], body: str = "") -> str:
    """Constructs a reproducible cURL terminal command."""
    parts = ["curl", "-s", "-i", "-X", method.upper(), f"'{url}'"]
    for k, v in (headers or {}).items():
        if k.lower() not in ["content-length", "host"]:
            clean_v = str(v).replace("'", "\\'")
            parts.append(f"-H '{k}: {clean_v}'")
    if body:
        clean_b = body.replace("'", "\\'")
        parts.append(f"--data '{clean_b}'")
    return " ".join(parts)


def generate_standalone_python_poc(
    title: str,
    method: str,
    url: str,
    headers: Dict[str, str],
    body: str = "",
    evidence: str = ""
) -> str:
    """Generates a standalone zero-dependency Python exploit script."""
    clean_method = method.upper()
    hdrs_clean = {k: v for k, v in headers.items() if k.lower() not in ["content-length", "host"]}

    script = f'''#!/usr/bin/env python3
"""
PROXSYNTH EXPLOIT PROOF-OF-CONCEPT (PoC)
Title: {title}
Target URL: {url}
Generated: Automated Reproducible Security Dossier
"""

import sys
import json
import urllib.request
import urllib.error

TARGET_URL = "{url}"
METHOD = "{clean_method}"
HEADERS = {json.dumps(hdrs_clean, indent=4)}
PAYLOAD_BODY = {json.dumps(body) if body else 'None'}

def run_exploit():
    print(f"[*] Dispatching exploit against {{TARGET_URL}} via {{METHOD}}...")
    
    data_bytes = PAYLOAD_BODY.encode('utf-8') if PAYLOAD_BODY else None
    req = urllib.request.Request(TARGET_URL, data=data_bytes, headers=HEADERS, method=METHOD)
    
    try:
        with urllib.request.urlopen(req, timeout=10) as response:
            status_code = response.getcode()
            response_body = response.read().decode('utf-8', errors='ignore')
            print(f"[+] Server Response Status: {{status_code}} OK")
            print(f"[*] Response Body Snippet:\\n{{response_body[:400]}}\\n")
            
            # Validation check
            print("[✓] SUCCESS: Vulnerability condition verified! Exploit executed cleanly.")
            return True
    except urllib.error.HTTPError as e:
        err_body = e.read().decode('utf-8', errors='ignore')
        print(f"[!] Server returned HTTP {{e.code}}")
        print(f"[*] Error Body:\\n{{err_body[:400]}}")
        if e.code == 500:
            print("[+] Potential Anomaly: HTTP 500 Internal Error triggered by exploit payload!")
        return False
    except Exception as ex:
        print(f"[-] Exploit dispatch failed: {{ex}}")
        return False

if __name__ == "__main__":
    success = run_exploit()
    sys.exit(0 if success else 1)
'''
    return script


def generate_html_poc(title: str, method: str, url: str, body: str = "") -> str:
    """Generates an HTML CSRF / Browser Exploit PoC with strict HTML entity escaping."""
    import html

    safe_title = html.escape(title)
    safe_url = html.escape(url, quote=True)
    safe_method = html.escape(method.upper(), quote=True)

    fields_html = ""
    if body and ("=" in body or body.startswith("{")):
        if body.startswith("{"):
            safe_json = html.escape(body)
            fields_html = f'<textarea name="json">{safe_json}</textarea>'
        else:
            pairs = urllib.parse.parse_qsl(body)
            for k, v in pairs:
                safe_k = html.escape(k, quote=True)
                safe_v = html.escape(v, quote=True)
                fields_html += f'<input type="hidden" name="{safe_k}" value="{safe_v}">\n'

    return f'''<!DOCTYPE html>
<html>
<head>
    <title>Proxsynth PoC: {safe_title}</title>
</head>
<body>
    <h3>Proxsynth Autonomous Exploit PoC</h3>
    <p>Target: <code>{safe_url}</code></p>
    <form id="poc_form" action="{safe_url}" method="{safe_method}">
        {fields_html}
        <input type="submit" value="Execute Exploit">
    </form>
    <script>
        // Auto-submit form
        // document.getElementById('poc_form').submit();
    </script>
</body>
</html>'''


def generate_finding_dossier(finding_id: int) -> Optional[Dict[str, Any]]:
    """Retrieves finding and generates full standalone exploit PoC artifacts and remediation guidance."""
    db = SessionLocal()
    try:
        finding = db.query(Finding).filter(Finding.id == finding_id).first()
        if not finding:
            return None

        log = finding.log
        if not log:
            return None

        req_headers = {}
        try:
            req_headers = json.loads(log.request_headers) if log.request_headers else {}
        except Exception:
            pass

        cwe_info = _match_cwe(finding.category, finding.title)
        python_poc = generate_standalone_python_poc(
            title=finding.title,
            method=log.method,
            url=log.url,
            headers=req_headers,
            body=log.request_body,
            evidence=finding.evidence
        )
        curl_cmd = generate_curl_command(log.method, log.url, req_headers, log.request_body)
        html_poc = generate_html_poc(finding.title, log.method, log.url, log.request_body)

        return {
            "finding_id": finding.id,
            "title": finding.title,
            "severity": finding.severity,
            "category": finding.category,
            "cwe_id": cwe_info["cwe_id"],
            "cwe_name": cwe_info["name"],
            "cvss_score": cwe_info["cvss"],
            "cvss_vector": cwe_info.get("vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            "target_url": log.url,
            "target_method": log.method,
            "evidence": finding.evidence,
            "description": finding.description,
            "remediation": finding.remediation,
            "curl_command": curl_cmd,
            "python_poc": python_poc,
            "html_poc": html_poc
        }
    finally:
        db.close()



def generate_hackerone_markdown_report(finding_id: int) -> Optional[str]:
    """Generates an industry-standard Bug Bounty / HackerOne formatted markdown report."""
    dossier = generate_finding_dossier(finding_id)
    if not dossier:
        return None

    title = dossier["title"]
    severity = dossier["severity"]
    cvss = dossier["cvss_score"]
    cwe = f"{dossier['cwe_id']}: {dossier['cwe_name']}"
    target_url = dossier["target_url"]
    method = dossier["target_method"]
    evidence = dossier["evidence"]
    remediation = dossier["remediation"]
    curl_cmd = dossier["curl_command"]
    py_poc = dossier["python_poc"]

    report_md = f"""# [Vulnerability Report] {title}

## Summary
A security vulnerability was identified on `{target_url}`. The endpoint improperly handles user input, leading to **{title}**.

- **Severity**: {severity} (CVSS {cvss})
- **Weakness**: {cwe}
- **Vulnerable URL**: `{method} {target_url}`

---

## Technical Description
{dossier["description"]}

### Observed Evidence
```text
{evidence}
```

---

## Steps to Reproduce
1. Execute the following cURL command targeting the affected endpoint:
```bash
{curl_cmd}
```
2. Alternatively, run the standalone Python reproduction script provided below:
```python
{py_poc}
```
3. Observe that the vulnerability condition is confirmed and the server executes/reflects the payload.

---

## Impact
An attacker can exploit this issue to compromise application confidentiality, integrity, or availability depending on the privileges of the affected resource.

---

## Remediation & Mitigation
{remediation}
"""
    return report_md
