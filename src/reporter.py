import csv
import json
from datetime import datetime

def generate_csv(findings, output_path):
    """Write findings to CSV report"""
    if not findings:
        print("No findings to report.")
        return
    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['control', 'severity', 'user', 'detail'])
        writer.writeheader()
        writer.writerows(findings)
    print(f"CSV report saved: {output_path}")

def generate_markdown(findings, account_id, output_path):
    """Write findings to Markdown report"""
    now = datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')
    severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
    findings_sorted = sorted(findings, key=lambda x: severity_order.get(x['severity'], 4))

    lines = []
    lines.append(f"# IAM Security Audit Report")
    lines.append(f"**Account:** {account_id}")
    lines.append(f"**Generated:** {now}")
    lines.append(f"**Total Findings:** {len(findings)}")
    lines.append("")

    counts = {}
    for f in findings:
        counts[f['severity']] = counts.get(f['severity'], 0) + 1

    lines.append("## Summary")
    for sev in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
        if sev in counts:
            lines.append(f"- **{sev}:** {counts[sev]}")
    lines.append("")

    lines.append("## Findings")
    lines.append("| Severity | Control | User | Detail |")
    lines.append("|----------|---------|------|--------|")
    for f in findings_sorted:
        lines.append(f"| {f['severity']} | {f['control']} | {f['user']} | {f['detail']} |")

    lines.append("")
    lines.append("## Recommendations")
    lines.append("- Enable MFA for all IAM users immediately")
    lines.append("- Disable or delete inactive users after 90 days")
    lines.append("- Rotate access keys every 90 days")
    lines.append("- Set a strong account password policy")

    with open(output_path, 'w') as f:
        f.write('\n'.join(lines))
    print(f"Markdown report saved: {output_path}")
