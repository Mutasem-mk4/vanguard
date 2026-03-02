import argparse
import os
import sys
from vanguard.engine import VanguardManager

def main():
    parser = argparse.ArgumentParser(description="Vanguard: Cyber Risk & Automation Orchestrator")
    parser.add_argument("--aura", help="Path to Aura directory", default=os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "scratch", "aura"))
    parser.add_argument("--kharma", help="Path to Kharma directory", default=os.path.join(os.path.expanduser("~"), ".gemini", "antigravity", "scratch", "kharma"))
    parser.add_argument("--report", action="store_true", help="Generate an executive risk report")
    
    args = parser.parse_args()
    
    if args.report:
        print("Vanguard: Running Risk Analysis...")
        manager = VanguardManager(args.aura, args.kharma)
        report = manager.generate_executive_report()
        print(f"Analysis Complete. Financial Exposure: ${report['financials']['financial_exposure']:,}")
        print("Report saved to vanguard_report.json")
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
