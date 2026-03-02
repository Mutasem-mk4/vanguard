import json, os, subprocess, sys
from flask import Flask, jsonify, send_from_directory, request
from vanguard.engine import VanguardNexus, RiskEngine, InsightEngine, RemedyGenerator
from vanguard.remediation import build_remediation_report
from vanguard.compliance import build_compliance_report

# Configure via environment variables or edit these defaults
AURA_DIR   = os.environ.get("AURA_DIR",   os.path.join(os.path.dirname(__file__), "..", "aura"))
KHARMA_DIR = os.environ.get("KHARMA_DIR", os.path.join(os.path.dirname(__file__), "..", "kharma"))

app = Flask(__name__, static_folder="vanguard/web")

nexus   = VanguardNexus(AURA_DIR, KHARMA_DIR)
remedy  = RemedyGenerator()
insight = InsightEngine()

def _build_report(target_filter=None):
    vulns    = nexus.get_vulnerabilities(target_filter)
    exposure = RiskEngine.calculate_exposure(vulns)
    insights = InsightEngine.analyze_root_cause(vulns)

    label = target_filter if target_filter else "ALL TARGETS"
    return {
        "meta": {
            "generated_at": __import__("datetime").datetime.now().isoformat(),
            "status": exposure["status"],
            "scope": label
        },
        "financials": exposure,
        "strategic_insights": insights,
        "vulnerabilities": vulns[:20],
        "remedy_snapshot": remedy.generate_waf_rule(vulns)
    }

@app.route("/api/targets")
def api_targets():
    return jsonify(nexus.get_targets())

@app.route("/api/compliance")
def api_compliance():
    target = request.args.get("target", None)
    vulns = nexus.get_vulnerabilities(target)
    return jsonify(build_compliance_report(vulns))

@app.route("/api/remediation")
def api_remediation():
    target = request.args.get("target", None)
    vulns = nexus.get_vulnerabilities(target)
    cards = build_remediation_report(vulns)
    return jsonify(cards)

@app.route("/api/report")
def api_report():
    target = request.args.get("target", None)
    return jsonify(_build_report(target))

@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve(path):
    return send_from_directory(app.static_folder, "index.html")

if __name__ == "__main__":
    print("Vanguard War Room running at http://127.0.0.1:5050")
    app.run(port=5050, debug=False)

