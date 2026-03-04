import boto3
from datetime import datetime, timezone

def get_account_id():
    sts = boto3.client('sts')
    return sts.get_caller_identity()['Account']

def check_mfa_compliance(iam):
    """Check which IAM users have MFA disabled"""
    findings = []
    users = iam.list_users()['Users']
    for user in users:
        mfa = iam.list_mfa_devices(UserName=user['UserName'])['MFADevices']
        if not mfa:
            findings.append({
                'control': 'MFA Compliance',
                'severity': 'CRITICAL',
                'user': user['UserName'],
                'detail': f"User {user['UserName']} has no MFA device enabled"
            })
    return findings

def check_inactive_users(iam, days=90):
    """Check for users with no login in 90+ days"""
    findings = []
    users = iam.list_users()['Users']
    now = datetime.now(timezone.utc)
    for user in users:
        if 'PasswordLastUsed' in user:
            delta = (now - user['PasswordLastUsed']).days
            if delta > days:
                findings.append({
                    'control': 'Inactive Users',
                    'severity': 'HIGH',
                    'user': user['UserName'],
                    'detail': f"User {user['UserName']} last logged in {delta} days ago"
                })
    return findings

def check_access_key_rotation(iam, days=90):
    """Check for access keys older than 90 days"""
    findings = []
    users = iam.list_users()['Users']
    now = datetime.now(timezone.utc)
    for user in users:
        keys = iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']
        for key in keys:
            if key['Status'] == 'Active':
                age = (now - key['CreateDate']).days
                if age > days:
                    findings.append({
                        'control': 'Access Key Rotation',
                        'severity': 'HIGH',
                        'user': user['UserName'],
                        'detail': f"Access key {key['AccessKeyId']} is {age} days old"
                    })
    return findings

def check_password_policy(iam):
    """Check account password policy meets CIS standards"""
    findings = []
    try:
        policy = iam.get_account_password_policy()['PasswordPolicy']
        if policy.get('MinimumPasswordLength', 0) < 14:
            findings.append({
                'control': 'Password Policy',
                'severity': 'MEDIUM',
                'user': 'Account',
                'detail': "Password minimum length is less than 14 characters"
            })
        if not policy.get('RequireSymbols', False):
            findings.append({
                'control': 'Password Policy',
                'severity': 'MEDIUM',
                'user': 'Account',
                'detail': "Password policy does not require symbols"
            })
    except iam.exceptions.NoSuchEntityException:
        findings.append({
            'control': 'Password Policy',
            'severity': 'HIGH',
            'user': 'Account',
            'detail': "No account password policy is set"
        })
    return findings

def run_all_checks(iam):
    findings = []
    findings += check_mfa_compliance(iam)
    findings += check_inactive_users(iam)
    findings += check_access_key_rotation(iam)
    findings += check_password_policy(iam)
    return findings
