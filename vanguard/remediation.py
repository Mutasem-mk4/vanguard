"""
Remediation Library: For each vulnerability type, provides:
- Severity level
- OWASP category
- Root cause explanation
- Bad code example (what they have)
- Good code example (what they need)
- Fix effort in hours
- Financial impact after fixing
"""

REMEDIATION_LIBRARY = {
    "SQL": {
        "title": "SQL Injection",
        "owasp": "A03:2021 – Injection",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "effort_hours": 8,
        "fix_cost_usd": 1600,
        "savings_usd": 50000,
        "root_cause": "Raw user input is concatenated directly into SQL queries, allowing attackers to alter query logic.",
        "impact": "Full database dump, authentication bypass, data deletion.",
        "bad_code": {
            "lang": "python",
            "label": "❌ Vulnerable Code",
            "code": (
                "# BAD: User input concatenated directly into SQL\n"
                "username = request.args.get('username')\n"
                "query = f\"SELECT * FROM users WHERE name = '{username}'\"\n"
                "cursor.execute(query)  # Attacker sends: ' OR 1=1--"
            )
        },
        "good_code": {
            "lang": "python",
            "label": "✅ Fixed Code",
            "code": (
                "# GOOD: Use Parameterized Queries\n"
                "username = request.args.get('username')\n"
                "query = \"SELECT * FROM users WHERE name = ?\"\n"
                "cursor.execute(query, (username,))  # Input is always treated as data, never as SQL"
            )
        },
        "steps": [
            "Replace all string-concatenated queries with parameterized queries or prepared statements.",
            "Add a WAF rule to block common SQLi payloads as a temporary measure.",
            "Run SAST (Static Analysis) on the codebase to find all remaining instances.",
            "Add automated SQLi tests to the CI/CD pipeline to prevent regression."
        ]
    },
    "XSS": {
        "title": "Cross-Site Scripting (XSS)",
        "owasp": "A03:2021 – Injection",
        "severity": "HIGH",
        "cvss": 7.2,
        "effort_hours": 6,
        "fix_cost_usd": 1200,
        "savings_usd": 15000,
        "root_cause": "User-controlled data is rendered into HTML responses without being properly encoded.",
        "impact": "Session hijacking, credential theft, malware distribution, defacement.",
        "bad_code": {
            "lang": "html",
            "label": "❌ Vulnerable Code",
            "code": (
                "<!-- BAD: User input rendered directly into DOM -->\n"
                "<div>Welcome, {{ user_input | safe }}</div>\n"
                "// Or in JavaScript:\n"
                "document.getElementById('name').innerHTML = userInput; // Never do this"
            )
        },
        "good_code": {
            "lang": "javascript",
            "label": "✅ Fixed Code",
            "code": (
                "// GOOD: Use textContent instead of innerHTML\n"
                "document.getElementById('name').textContent = userInput; // Auto-escaped\n\n"
                "// For server-side (Jinja2 / Django):\n"
                "// Remove the | safe filter, use {{ user_input }} — framework escapes it automatically"
            )
        },
        "steps": [
            "Replace all innerHTML assignments with textContent or a safe DOM API.",
            "Remove the `| safe` (or `| raw`) filter from all template files.",
            "Add a strict Content-Security-Policy (CSP) header to all responses.",
            "Use a library like DOMPurify for user-generated rich content."
        ]
    },
    "SENSITIVE": {
        "title": "Sensitive Data Exposure",
        "owasp": "A02:2021 – Cryptographic Failures",
        "severity": "HIGH",
        "cvss": 7.5,
        "effort_hours": 4,
        "fix_cost_usd": 800,
        "savings_usd": 20000,
        "root_cause": "Development artifacts (.git, .env, backups) are accessible from the web root, exposing credentials and source code.",
        "impact": "Full source code leak, exposed API keys, database credentials, internal infrastructure details.",
        "bad_code": {
            "lang": "nginx",
            "label": "❌ Vulnerable Nginx Config",
            "code": (
                "# BAD: No rules blocking access to sensitive files\n"
                "server {\n"
                "    root /var/www/html;  # .git folder sits here\n"
                "    location / { try_files $uri $uri/ =404; }\n"
                "    # Result: http://site.com/.git/config is publicly accessible!\n"
                "}"
            )
        },
        "good_code": {
            "lang": "nginx",
            "label": "✅ Fixed Nginx Config",
            "code": (
                "# GOOD: Block all dot-files and sensitive paths\n"
                "server {\n"
                "    root /var/www/html;\n"
                "    location ~ /\\.(?!well-known) { deny all; return 404; }\n"
                "    location ~ \\.(env|log|bak|sql|zip|tar\\.gz)$ { deny all; return 404; }\n"
                "    location / { try_files $uri $uri/ =404; }\n"
                "}"
            )
        },
        "steps": [
            "Add a web server rule to deny access to .git, .env, and backup files immediately.",
            "Rotate ALL credentials found in exposed files (API keys, DB passwords) IMMEDIATELY.",
            "Move .env files above the web root or use a secrets manager (AWS Secrets Manager, HashiCorp Vault).",
            "Add a pre-commit git hook to prevent .env files from being committed."
        ]
    },
    "INTROSPECTION": {
        "title": "GraphQL Introspection Exposed",
        "owasp": "A05:2021 – Security Misconfiguration",
        "severity": "MEDIUM",
        "cvss": 5.3,
        "effort_hours": 1,
        "fix_cost_usd": 200,
        "savings_usd": 5000,
        "root_cause": "GraphQL introspection is left enabled in production, allowing attackers to map the entire API schema.",
        "impact": "Full API schema disclosure — attackers know every query, mutation, and data type available.",
        "bad_code": {
            "lang": "javascript",
            "label": "❌ Default (Vulnerable) Config",
            "code": (
                "// BAD: Apollo Server default — introspection is ON in all environments\n"
                "const server = new ApolloServer({\n"
                "    typeDefs,\n"
                "    resolvers,\n"
                "    // No introspection control — anyone can dump your API schema\n"
                "});"
            )
        },
        "good_code": {
            "lang": "javascript",
            "label": "✅ Fixed Config",
            "code": (
                "// GOOD: Disable introspection in production\n"
                "const server = new ApolloServer({\n"
                "    typeDefs,\n"
                "    resolvers,\n"
                "    introspection: process.env.NODE_ENV !== 'production',\n"
                "    playground: process.env.NODE_ENV !== 'production',\n"
                "});"
            )
        },
        "steps": [
            "Set `introspection: false` in your GraphQL server config for production.",
            "Implement query depth limiting and query complexity analysis to prevent DoS.",
            "Use field-level authorization to prevent unauthorized data access even after schema exposure."
        ]
    },
    "ENTROPY": {
        "title": "High-Entropy Secret Exposure",
        "owasp": "A02:2021 – Cryptographic Failures",
        "severity": "CRITICAL",
        "cvss": 9.1,
        "effort_hours": 2,
        "fix_cost_usd": 400,
        "savings_usd": 40000,
        "root_cause": "API keys, tokens, or passwords are hardcoded in source code or exposed in HTTP responses.",
        "impact": "Full account takeover, data breach, unauthorized API abuse, financial fraud via exposed payment credentials.",
        "bad_code": {
            "lang": "python",
            "label": "❌ Vulnerable Code",
            "code": (
                "# BAD: Hardcoded secrets in source code\n"
                "AWS_KEY    = '<YOUR_AWS_ACCESS_KEY_ID>'\n"
                "AWS_SECRET = '<YOUR_AWS_SECRET_ACCESS_KEY>'\n"
                "stripe.api_key = '<YOUR_STRIPE_LIVE_KEY>'"
            )
        },
        "good_code": {
            "lang": "python",
            "label": "✅ Fixed Code",
            "code": (
                "# GOOD: Load secrets from environment variables\n"
                "import os\n"
                "from dotenv import load_dotenv\n\n"
                "load_dotenv()  # Reads from .env file (which is in .gitignore)\n\n"
                "AWS_KEY    = os.environ['AWS_KEY']\n"
                "AWS_SECRET = os.environ['AWS_SECRET']\n"
                "stripe.api_key = os.environ['STRIPE_SECRET_KEY']"
            )
        },
        "steps": [
            "IMMEDIATELY revoke and rotate every exposed secret/key found.",
            "Replace all hardcoded secrets with os.environ or a secrets manager.",
            "Install `git-secrets` or `truffleHog` as a pre-commit hook to prevent future leaks.",
            "Run `git filter-branch` or BFG Repo Cleaner to remove secrets from git history."
        ]
    }
}

def get_remediation_for_finding(finding_type: str) -> dict:
    """Returns the best matching remediation card for a given finding type."""
    f_upper = finding_type.upper()
    
    # Priority keyword matching
    if any(k in f_upper for k in ["SQL", "SQLI", "INJECTION"]):
        return REMEDIATION_LIBRARY["SQL"]
    if any(k in f_upper for k in ["XSS", "CROSS-SITE", "SCRIPTING"]):
        return REMEDIATION_LIBRARY["XSS"]
    if any(k in f_upper for k in ["ENTROPY", "SECRET", "KEY", "TOKEN", "CREDENTIAL"]):
        return REMEDIATION_LIBRARY["ENTROPY"]
    if any(k in f_upper for k in ["INTROSPECT", "GRAPHQL"]):
        return REMEDIATION_LIBRARY["INTROSPECTION"]
    if any(k in f_upper for k in ["SENSITIVE", "DISCLOSURE", "EXPOSED", "GIT", "ENV", "BACKUP"]):
        return REMEDIATION_LIBRARY["SENSITIVE"]
    
    return None


def build_remediation_report(findings: list) -> list:
    """Builds a list of unique remediation cards from a set of findings."""
    seen = set()
    cards = []
    
    for f in findings:
        card = get_remediation_for_finding(f.get("plugin", ""))
        if card and card["title"] not in seen:
            seen.add(card["title"])
            # Count how many findings map to this card
            matches = sum(
                1 for x in findings
                if get_remediation_for_finding(x.get("plugin", "")) 
                and get_remediation_for_finding(x.get("plugin", "")).get("title") == card["title"]
            )
            cards.append({**card, "affected_count": matches})
    
    # Sort by CVSS score descending (most critical first)
    return sorted(cards, key=lambda x: x["cvss"], reverse=True)
