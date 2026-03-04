import boto3
import argparse
from datetime import datetime
from src.iam_checker import run_all_checks, get_account_id
from src.reporter import generate_csv, generate_markdown

def main():
    parser = argparse.ArgumentParser(description='AWS IAM Security Auditor')
    parser.add_argument('--region', default='eu-west-1', help='AWS region')
    parser.add_argument('--output', choices=['csv', 'markdown', 'both'], default='both')
    args = parser.parse_args()

    print("\n=== AWS IAM Security Auditor ===")
    print("Connecting to AWS...\n")

    iam = boto3.client('iam', region_name=args.region)
    account_id = get_account_id()
    print(f"Account: {account_id}")

    print("Running checks...\n")
    findings = run_all_checks(iam)

    timestamp = datetime.utcnow().strftime('%Y%m%d_%H%M%S')

    if args.output in ('csv', 'both'):
        generate_csv(findings, f"reports/iam_audit_{timestamp}.csv")

    if args.output in ('markdown', 'both'):
        generate_markdown(findings, account_id, f"reports/iam_audit_{timestamp}.md")

    print(f"\nTotal findings: {len(findings)}")
    for f in findings:
        print(f"  [{f['severity']}] {f['control']} - {f['user']}: {f['detail']}")

if __name__ == '__main__':
    main()
