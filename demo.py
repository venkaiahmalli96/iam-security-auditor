"""
Demo mode - runs without AWS credentials
Shows realistic mock findings
"""
from datetime import datetime
from src.reporter import generate_csv, generate_markdown
import os

os.makedirs('reports', exist_ok=True)

mock_findings = [
    {
        'control': 'MFA Compliance',
        'severity': 'CRITICAL',
        'user': 'john.doe',
        'detail': 'User john.doe has no MFA device enabled'
    },
    {
        'control': 'MFA Compliance',
        'severity': 'CRITICAL',
        'user': 'jane.smith',
        'detail': 'User jane.smith has no MFA device enabled'
    },
    {
        'control': 'Inactive Users',
        'severity': 'HIGH',
        'user': 'old.admin',
        'detail': 'User old.admin last logged in 120 days ago'
    },
    {
        'control': 'Access Key Rotation',
        'severity': 'HIGH',
        'user': 'deploy.user',
        'detail': 'Access key AKIAIOSFODNN7EXAMPLE is 95 days old'
    },
    {
        'control': 'Password Policy',
        'severity': 'MEDIUM',
        'user': 'Account',
        'detail': 'Password minimum length is less than 14 characters'
    }
]

timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')
account_id = '123456789012'

print("\n=== AWS IAM Security Auditor — DEMO MODE ===")
print(f"Account: {account_id}")
print(f"Total findings: {len(mock_findings)}\n")

for f in mock_findings:
    print(f"  [{f['severity']}] {f['control']} - {f['user']}")

generate_csv(mock_findings, f"reports/iam_audit_{timestamp}.csv")
generate_markdown(mock_findings, account_id, f"reports/iam_audit_{timestamp}.md")

print("\nReports saved to reports/")
