"""Event-driven auto-remediation: CloudTrail -> EventBridge -> this Lambda.

Bundled into the Lambda zip together with ``cloudlab/__init__.py``,
``cloudlab/iam_policy.py`` and ``cloudlab/fixes/``. Everything in here may import only
the standard library, boto3/botocore and those modules - never ``cloudlab.core`` or
anything that needs third-party packages.

Flow per event (handler.py):
  routes.py    which resource did the API call touch, and which fix applies?
  tags.py      read the resource's tags
  policy.py    in scope (lab=true)? valid, unexpired exception tag?
  fixes/*      idempotent fix (or a dry-run of it)
  audit.py     one structured JSON record per decision -> CloudWatch Logs
  alerts.py    SNS email for anything a human should look at
"""
