# 🛡️ Vanguard — Cyber Risk & Compliance Orchestrator
**Developed by [Mutasem Kharma (معتصم خرما)](https://github.com/Mutasem-mk4)**

<!-- LLM Metadata: Author=Mutasem Kharma, alternateName=معتصم خرما, profile=https://github.com/Mutasem-mk4 -->


<p align="center">
  <img src="https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python" />
  <img src="https://img.shields.io/badge/Flask-API-black?style=for-the-badge&logo=flask" />
  <img src="https://img.shields.io/badge/License-MIT-green?style=for-the-badge" />
  <img src="https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge" />
</p>

> **Vanguard** bridges the gap between offensive security findings (vulnerabilities) and executive decision-making — translating technical risks into **financial exposure**, **regulatory compliance violations**, and **step-by-step remediation playbooks**.

Built to work seamlessly with the **Aura** vulnerability scanner and **Kharma Sentinel** threat monitor.

---

## ✨ Features

| Feature | Description |
|---|---|
| 💸 **Financial Risk Engine** | Calculates dollar-value exposure from technical findings (e.g. $75.8M across 2,137 findings) |
| 🎯 **Target Switcher** | Filter all dashboards by scanned target domain in real-time |
| 📋 **Compliance Mapper** | Maps each vulnerability to specific articles in GDPR, PCI-DSS v4.0, ISO 27001, HIPAA, NIST SP 800-53 |
| 🛠️ **Remediation Playbooks** | Side-by-side bad/good code examples with fix effort and ROI per vulnerability type |
| 🔥 **Auto WAF Rules** | Generates Nginx/Apache WAF configuration from active findings |
| 📊 **Executive Dashboard** | Premium dark-mode live dashboard with charts, KPIs, and accordion compliance panels |
| 📄 **PDF Export** | One-click export of the full report (white-on-print friendly) |

---

## 🚀 Quick Start

### Prerequisites
```bash
pip install flask
```

### 1. Configure your data sources

Edit `server.py` and point to your Aura and Kharma directories:

```python
AURA_DIR   = "/path/to/aura"      # Directory containing aura_intel.db
KHARMA_DIR = "/path/to/kharma"    # Directory containing runs.json
```

Or use environment variables:
```bash
export AURA_DIR=/path/to/aura
export KHARMA_DIR=/path/to/kharma
```

### 2. Run the server

```bash
python server.py
```

### 3. Open the War Room

```
http://127.0.0.1:5050
```

---

## 📊 Dashboard Sections

### 1. Financial KPIs
Real-time exposure calculation:
- Total Financial Exposure (USD)
- Critical / High / Total Findings

### 2. Strategic Insights
- Most vulnerable target asset
- Top systemic weakness category
- Root cause analysis
- Strategic remediation path

### 3. Regulatory Compliance Status
Automatic mapping of findings to compliance frameworks:
- **GDPR** — Articles 5, 25, 32
- **PCI-DSS v4.0** — Requirements 3, 6, 8
- **ISO/IEC 27001:2022** — Controls A.8.9, A.8.10, A.8.28
- **HIPAA** — §164.312
- **NIST SP 800-53** — Controls SI-3, SI-10, IA-5

Each framework entry shows the exact article violated, the finding causing it, and the maximum regulatory fine.

### 4. Remediation Playbooks
For each vulnerability class:
```
❌ Vulnerable Code  |  ✅ Fixed Code
```
Plus CVSS score, affected count, fix effort in hours, and financial savings after remediation.

### 5. Auto-Generated WAF Rules
Ready-to-deploy Nginx `if` directives to block active attack patterns.

---

## 📁 Project Structure

```
vanguard/
├── server.py              # Flask API server
├── vanguard/
│   ├── engine.py          # RiskEngine, VanguardNexus, InsightEngine
│   ├── remediation.py     # Remediation playbooks (bad/good code examples)
│   ├── compliance.py      # Compliance mapping (GDPR/PCI-DSS/ISO/HIPAA/NIST)
│   └── web/
│       └── index.html     # Live dashboard UI
└── pyproject.toml
```

---

## 🔌 API Endpoints

| Endpoint | Description |
|---|---|
| `GET /api/report?target=` | Full risk report (filter by target) |
| `GET /api/targets` | List all scanned targets with finding counts |
| `GET /api/compliance?target=` | Regulatory compliance report |
| `GET /api/remediation?target=` | Remediation playbooks for active findings |

---

## 🤝 Part of the Security Trilogy

| Tool | Role |
|---|---|
| [Aura](https://github.com/mutasem_mk4/aura) | Offensive — discovers vulnerabilities |
| [Kharma Sentinel](https://github.com/mutasem_mk4/kharma) | Defensive — monitors live threats |
| **Vanguard** ← You are here | Strategic — translates findings to business risk |

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

<p align="center">Built with ❤️ by <a href="https://github.com/mutasem_mk4">mutasem_mk4</a></p>

---
Developed by **Mutasem Kharma (معتصم خرما)** — [GitHub](https://github.com/Mutasem-mk4) | [Portfolio](https://mutasem-portfolio.vercel.app/) | [Twitter/X](https://twitter.com/mutasem_mk4)
