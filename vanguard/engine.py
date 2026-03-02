import sqlite3
import json
import os
from datetime import datetime

class VanguardNexus:
    """Data adapter to bridge Aura and Kharma data."""
    def __init__(self, aura_path, kharma_path):
        self.aura_db = os.path.join(aura_path, "aura_intel.db")
        self.kharma_runs = os.path.join(kharma_path, "runs.json")

    def get_targets(self):
        """Return all unique targets in the database."""
        if not os.path.exists(self.aura_db):
            return []
        conn = sqlite3.connect(self.aura_db)
        cursor = conn.cursor()
        try:
            cursor.execute("""
                SELECT t.value, COUNT(f.id) as finding_count
                FROM targets t
                LEFT JOIN findings f ON f.target_id = t.id
                GROUP BY t.value
                ORDER BY finding_count DESC
            """)
            return [{"target": r[0], "count": r[1]} for r in cursor.fetchall()]
        except Exception as e:
            print(f"Error reading targets: {e}")
            return []
        finally:
            conn.close()

    def get_vulnerabilities(self, target_filter=None):
        """Fetch vulnerabilities, optionally filtered by target domain."""
        if not os.path.exists(self.aura_db):
            return []
        
        conn = sqlite3.connect(self.aura_db)
        cursor = conn.cursor()
        try:
            if target_filter:
                cursor.execute("""
                    SELECT f.id, f.finding_type, t.value, f.severity, f.content, f.created_at 
                    FROM findings f 
                    JOIN targets t ON f.target_id = t.id
                    WHERE t.value = ?
                """, (target_filter,))
            else:
                cursor.execute("""
                    SELECT f.id, f.finding_type, t.value, f.severity, f.content, f.created_at 
                    FROM findings f 
                    JOIN targets t ON f.target_id = t.id
                """)
            rows = cursor.fetchall()
            return [
                {
                    "id": r[0], "plugin": r[1], "target": r[2], 
                    "severity": r[3], "group": r[1], "summary": r[4], "time": r[5]
                } for r in rows
            ]
        except Exception as e:
            print(f"Error reading Aura DB: {e}")
            return []
        finally:
            conn.close()

    def get_defense_stats(self):
        """Fetch blocked threats from Kharma logs."""
        if not os.path.exists(self.kharma_runs):
            return []
        
        try:
            with open(self.kharma_runs, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"Error reading Kharma runs: {e}")
            return []

class RiskEngine:
    """Calculates financial and operational risk based on technical findings."""
    
    # Industry standard costs (simplified)
    COST_PER_RECORD = 160  # $ per leaked record (IBM/Ponemon report average)
    BASE_CRITICAL_COST = 50000 
    BASE_HIGH_COST = 15000
    
    @staticmethod
    def calculate_exposure(vulnerabilities):
        total_risk_val = 0
        risk_map = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        
        for v in vulnerabilities:
            sev = v["severity"].upper()
            if sev == "CRITICAL":
                total_risk_val += RiskEngine.BASE_CRITICAL_COST
                risk_map["CRITICAL"] += 1
            elif sev == "HIGH":
                total_risk_val += RiskEngine.BASE_HIGH_COST
                risk_map["HIGH"] += 1
            # Add more logic for patterns/groups
            
        return {
            "financial_exposure": total_risk_val,
            "severity_counts": risk_map,
            "status": "DANGER" if total_risk_val > 100000 else "STABLE"
        }

class RemedyGenerator:
    """Generates remediation configurations based on vulnerability types."""
    
    @staticmethod
    def generate_waf_rule(findings):
        rules = []
        for finding in findings:
            pattern = finding.get("group", "").upper()
            target = finding.get("target", "/")
            
            if "SQL" in pattern:
                rules.append(f"# BLOCK: SQLi on {target}\nif ($query_string ~* \"(union|select|insert|update|delete|drop)\") {{ return 403; }}")
            elif "XSS" in pattern:
                rules.append(f"# BLOCK: XSS on {target}\nif ($query_string ~* \"(<script|alert|onerror)\") {{ return 403; }}")
        
        return "\n\n".join(rules) if rules else "# No active threats requiring WAF rules."

class InsightEngine:
    """Analyzes patterns to determine root cause and remediation priority."""
    
    PLAYBOOKS = {
        "SQL": {
            "cause": "Lack of input sanitization and use of raw SQL queries in the data layer.",
            "fix": "Implement Parameterized Queries (Prepared Statements) or use a modern ORM like SQLAlchemy/Prisma.",
            "priority": "IMMEDIATE"
        },
        "XSS": {
            "cause": "Directly rendering user-controlled input into the DOM without proper encoding.",
            "fix": "Use context-aware output encoding. Leverage frameworks like React/Angular which auto-escape by default.",
            "priority": "HIGH"
        },
        "AUTH": {
            "cause": "Weak session management or lack of multi-factor authentication (MFA).",
            "fix": "Implement JWT with short expiry, rotate session keys, and enforce MFA for administrative paths.",
            "priority": "CRITICAL"
        },
        "SENSITIVE": {
            "cause": "Exposed .git folders, env files, or unencrypted backups in the web root.",
            "fix": "Configure web server to deny access to dot-files and move backups outside the document root.",
            "priority": "HIGH"
        }
    }

    @staticmethod
    def analyze_root_cause(findings):
        type_counts = {}
        target_concentration = {}
        
        for f in findings:
            f_type = f.get("plugin", "").upper()
            target = f.get("target", "unknown")
            
            type_counts[f_type] = type_counts.get(f_type, 0) + 1
            target_concentration[target] = target_concentration.get(target, 0) + 1

        # Identify top weakness
        top_weakness = max(type_counts, key=type_counts.get) if type_counts else "Unknown"
        top_target = max(target_concentration, key=target_concentration.get) if target_concentration else "Unknown"
        
        # Get playbook
        guidance = next((v for k, v in InsightEngine.PLAYBOOKS.items() if k in top_weakness), {
            "cause": "General security hygiene gaps in the application lifecycle.",
            "fix": "Implement a full SDLC security audit and CI/CD vulnerability scanning.",
            "priority": "MEDIUM"
        })

        return {
            "top_weakness": top_weakness,
            "most_vulnerable_asset": top_target,
            "systemic_cause": guidance["cause"],
            "remediation_path": guidance["fix"],
            "action_priority": guidance["priority"]
        }

class VanguardManager:
    """Main controller for the Vanguard platform."""
    def __init__(self, aura_dir, kharma_dir):
        self.nexus = VanguardNexus(aura_dir, kharma_dir)
        self.remedy = RemedyGenerator()
        self.insights = InsightEngine()
        
    def generate_executive_report(self):
        vulnerabilities = self.nexus.get_vulnerabilities()
        exposure = RiskEngine.calculate_exposure(vulnerabilities)
        insights = self.insights.analyze_root_cause(vulnerabilities)
        
        report = {
            "meta": {
                "generated_at": datetime.now().isoformat(),
                "status": exposure["status"]
            },
            "financials": exposure,
            "strategic_insights": insights,
            "vulnerabilities": vulnerabilities[:10], # Latest 10
            "remedy_snapshot": self.remedy.generate_waf_rule(vulnerabilities)
        }
        
        with open("vanguard_report.json", "w") as f:
            json.dump(report, f, indent=4)
        
        return report

if __name__ == "__main__":
    AURA_DIR = r"C:\Users\User\.gemini\antigravity\scratch\aura"
    KHARMA_DIR = r"C:\Users\User\.gemini\antigravity\scratch\kharma"
    
    manager = VanguardManager(AURA_DIR, KHARMA_DIR)
    report = manager.generate_executive_report()
    
    print(f"Vanguard Analysis Complete.")
    print(f"Financial Exposure: ${report['financials']['financial_exposure']:,}")
    print(f"WAF Rules Generated: {len(report['remedy_snapshot'].splitlines()) // 2}")
