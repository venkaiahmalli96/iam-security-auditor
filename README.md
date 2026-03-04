# IAM Security Auditor

Automated AWS IAM security audit tool that checks 5 CIS Benchmark controls and generates structured reports in CSV and Markdown format.

## What It Does

| Control | Severity | What It Checks |
|---------|----------|---------------|
| MFA Compliance | CRITICAL | IAM users with MFA disabled |
| Inactive Users | HIGH | Users with no login in 90+ days |
| Access Key Rotation | HIGH | Keys older than 90 days |
| Password Policy | MEDIUM | Account password policy vs CIS standards |

## Quick Start — No AWS Credentials Needed
```bash
git clone https://github.com/venkaiahmalli96/iam-security-auditor
cd iam-security-auditor
pip3 install -r requirements.txt
python3 demo.py
```

## Live AWS Scan
```bash
aws configure
python3 main.py
```

## Sample Output
```
=== AWS IAM Security Auditor ===
[CRITICAL] MFA Compliance - john.doe: User has no MFA device enabled
[HIGH]     Inactive Users - old.admin: Last logged in 120 days ago
[HIGH]     Access Key Rotation - deploy.user: Key is 95 days old
[MEDIUM]   Password Policy - Account: Minimum length less than 14 characters
```

## Reports

Each run generates two reports in the `reports/` folder:
- `iam_audit_TIMESTAMP.csv` — for importing into Excel or SIEM tools
- `iam_audit_TIMESTAMP.md` — human readable with summary and recommendations

## Tech Stack

- Python 3.10+
- boto3 / AWS SDK
- AWS IAM, STS APIs

## Author

Venkaiah Malli — AWS Certified Security Specialty | Cloud Platform Support Engineer
