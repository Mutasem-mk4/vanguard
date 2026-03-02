"""
Compliance Mapping Module for Vanguard.

Maps each vulnerability type to the specific compliance frameworks it violates,
the exact article/section breached, and the potential regulatory fine.

Frameworks covered:
- GDPR (EU General Data Protection Regulation)
- PCI-DSS v4.0 (Payment Card Industry Data Security Standard)
- ISO/IEC 27001:2022
- HIPAA (Health Insurance Portability and Accountability Act)
- NIST SP 800-53 Rev. 5
"""

COMPLIANCE_MAP = {
    "SQL": {
        "vuln_name": "SQL Injection",
        "frameworks": [
            {
                "name": "PCI-DSS v4.0",
                "section": "Requirement 6.2.4",
                "description": "All software development practices must address prevention of injection attacks.",
                "fine_min": 5000,
                "fine_max": 100000,
                "fine_period": "per month of non-compliance"
            },
            {
                "name": "GDPR",
                "section": "Article 32 – Security of Processing",
                "description": "Organizations must implement 'appropriate technical measures' to protect personal data. SQL Injection is classified as a failure to do so.",
                "fine_min": 0,
                "fine_max": 20000000,
                "fine_period": "or 4% of global annual turnover (whichever is higher)"
            },
            {
                "name": "ISO 27001:2022",
                "section": "Control A.8.28 – Secure Coding",
                "description": "Secure coding principles must be applied to software development, including protection from injection vulnerabilities.",
                "fine_min": None,
                "fine_max": None,
                "fine_period": "Loss of certification + audit fees"
            },
            {
                "name": "NIST SP 800-53",
                "section": "SI-10: Information Input Validation",
                "description": "The information system must check the validity of information inputs to detect attacks such as SQL Injection.",
                "fine_min": None,
                "fine_max": None,
                "fine_period": "Loss of federal contracts"
            }
        ]
    },
    "XSS": {
        "vuln_name": "Cross-Site Scripting (XSS)",
        "frameworks": [
            {
                "name": "PCI-DSS v4.0",
                "section": "Requirement 6.2.4",
                "description": "Application code must prevent XSS attacks. Any system processing cardholder data is immediately in scope.",
                "fine_min": 5000,
                "fine_max": 100000,
                "fine_period": "per month of non-compliance"
            },
            {
                "name": "GDPR",
                "section": "Article 25 – Data Protection by Design",
                "description": "XSS can lead to session hijacking and unauthorized access to personal data, directly violating data minimization and integrity principles.",
                "fine_min": 0,
                "fine_max": 10000000,
                "fine_period": "or 2% of global annual turnover"
            },
            {
                "name": "NIST SP 800-53",
                "section": "SI-3: Malicious Code Protection",
                "description": "XSS enables malicious script execution in the user's browser, violating output encoding requirements.",
                "fine_min": None,
                "fine_max": None,
                "fine_period": "Loss of federal contracts / ATO revocation"
            }
        ]
    },
    "SENSITIVE": {
        "vuln_name": "Sensitive Data Exposure",
        "frameworks": [
            {
                "name": "GDPR",
                "section": "Article 5(1)(f) – Integrity & Confidentiality",
                "description": "Personal data must be protected against unauthorized access. Exposed .git or .env files containing personal data constitutes a reportable data breach.",
                "fine_min": 0,
                "fine_max": 20000000,
                "fine_period": "or 4% of global annual turnover + mandatory breach notification within 72 hours"
            },
            {
                "name": "PCI-DSS v4.0",
                "section": "Requirement 3.4 – Protection of Stored Account Data",
                "description": "Cardholder data must never be stored in plaintext in web-accessible files.",
                "fine_min": 5000,
                "fine_max": 500000,
                "fine_period": "per breach incident"
            },
            {
                "name": "HIPAA",
                "section": "§164.312(a)(1) – Access Control",
                "description": "Covered entities must implement technical policies to restrict access to electronic Protected Health Information (ePHI).",
                "fine_min": 100,
                "fine_max": 50000,
                "fine_period": "per violation, up to $1.9M per category per year"
            },
            {
                "name": "ISO 27001:2022",
                "section": "Control A.8.10 – Information Deletion",
                "description": "Information stored in systems must be protected and inaccessible to unauthorized parties. Exposed backups violate this control directly.",
                "fine_min": None,
                "fine_max": None,
                "fine_period": "Loss of certification"
            }
        ]
    },
    "ENTROPY": {
        "vuln_name": "Hardcoded / Exposed Secrets",
        "frameworks": [
            {
                "name": "GDPR",
                "section": "Article 32 – Security of Processing",
                "description": "Exposure of API keys or credentials is treated as a personal data breach if those credentials provide access to personal data. Requires mandatatory 72-hour notification to DPA.",
                "fine_min": 0,
                "fine_max": 20000000,
                "fine_period": "or 4% of global annual turnover"
            },
            {
                "name": "PCI-DSS v4.0",
                "section": "Requirement 8.3.2 – Strong Cryptography for Credentials",
                "description": "Hardcoded credentials in source code are explicitly prohibited for any system in the cardholder data environment.",
                "fine_min": 5000,
                "fine_max": 100000,
                "fine_period": "per month"
            },
            {
                "name": "NIST SP 800-53",
                "section": "IA-5: Authenticator Management",
                "description": "Organizations must define and enforce policies for managing authenticators (passwords, keys) including prohibiting hardcoded credentials.",
                "fine_min": None,
                "fine_max": None,
                "fine_period": "Loss of federal contracts / ATO revocation"
            }
        ]
    },
    "INTROSPECTION": {
        "vuln_name": "GraphQL Introspection Exposed",
        "frameworks": [
            {
                "name": "PCI-DSS v4.0",
                "section": "Requirement 6.2.6 – Query Language Protections",
                "description": "Applications using query languages must implement controls to prevent disclosure of system information, including disabling introspection in production.",
                "fine_min": 5000,
                "fine_max": 50000,
                "fine_period": "per month of non-compliance"
            },
            {
                "name": "ISO 27001:2022",
                "section": "Control A.8.9 – Configuration Management",
                "description": "Systems must be configured securely. Leaving debug-mode endpoints (like introspection) enabled in production is a configuration management failure.",
                "fine_min": None,
                "fine_max": None,
                "fine_period": "Loss of certification"
            }
        ]
    }
}

def get_compliance_for_finding(finding_type: str):
    """Returns the best matching compliance mapping for a given finding type."""
    f_upper = finding_type.upper()
    if any(k in f_upper for k in ["SQL", "SQLI", "INJECTION"]):
        return COMPLIANCE_MAP["SQL"]
    if any(k in f_upper for k in ["XSS", "CROSS-SITE", "SCRIPTING"]):
        return COMPLIANCE_MAP["XSS"]
    if any(k in f_upper for k in ["ENTROPY", "SECRET", "KEY", "TOKEN", "CREDENTIAL"]):
        return COMPLIANCE_MAP["ENTROPY"]
    if any(k in f_upper for k in ["INTROSPECT", "GRAPHQL"]):
        return COMPLIANCE_MAP["INTROSPECTION"]
    if any(k in f_upper for k in ["SENSITIVE", "DISCLOSURE", "EXPOSED", "GIT", "ENV", "BACKUP"]):
        return COMPLIANCE_MAP["SENSITIVE"]
    return None


def build_compliance_report(findings: list) -> dict:
    """
    Builds a compliance report from findings.
    Returns: violated frameworks, max potential fines, and a summary table.
    """
    seen_vulns = {}
    framework_exposure = {}

    for f in findings:
        mapping = get_compliance_for_finding(f.get("plugin", ""))
        if not mapping:
            continue

        vuln_name = mapping["vuln_name"]
        if vuln_name not in seen_vulns:
            seen_vulns[vuln_name] = 0
        seen_vulns[vuln_name] += 1

        for fw in mapping["frameworks"]:
            fw_name = fw["name"]
            if fw_name not in framework_exposure:
                framework_exposure[fw_name] = {
                    "name": fw_name,
                    "violations": [],
                    "max_fine": 0
                }
            # Add violation if not already present
            viol_key = f"{vuln_name}|{fw['section']}"
            existing_violations = [v["key"] for v in framework_exposure[fw_name]["violations"]]
            if viol_key not in existing_violations:
                framework_exposure[fw_name]["violations"].append({
                    "key": viol_key,
                    "vuln": vuln_name,
                    "section": fw["section"],
                    "description": fw["description"],
                    "fine_text": fw["fine_period"],
                    "fine_max": fw.get("fine_max") or 0
                })
                if fw.get("fine_max"):
                    framework_exposure[fw_name]["max_fine"] += fw["fine_max"]

    # Sort frameworks by max fine descending
    sorted_frameworks = sorted(
        framework_exposure.values(),
        key=lambda x: x["max_fine"],
        reverse=True
    )

    total_max_fine = sum(f["max_fine"] for f in sorted_frameworks)

    return {
        "total_regulatory_exposure": total_max_fine,
        "frameworks_violated": len(sorted_frameworks),
        "violations_by_framework": sorted_frameworks,
        "vuln_summary": [
            {"vuln": k, "count": v} for k, v in
            sorted(seen_vulns.items(), key=lambda x: x[1], reverse=True)
        ]
    }
