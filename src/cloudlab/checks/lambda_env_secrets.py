from __future__ import annotations

import itertools
import math
import re
from collections import Counter
from collections.abc import Iterator

from botocore.exceptions import ClientError

from cloudlab.core import inventory as inv
from cloudlab.core.check import Check
from cloudlab.core.context import ScanContext
from cloudlab.core.models import Finding, Severity

# Values that are secrets no matter what the variable is called.
VALUE_PATTERNS = {
    "aws_access_key_id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "private_key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "github_token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack_token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    "jwt": re.compile(r"\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}"),
    "url_with_password": re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@", re.I),
}
SECRET_TOKENS = {
    "PASSWORD",
    "PASSWD",
    "PWD",
    "SECRET",
    "TOKEN",
    "CREDENTIAL",
    "CREDENTIALS",
    "PASSPHRASE",
    "APIKEY",
    "ACCESSKEY",
    "PRIVATEKEY",
    "AUTHTOKEN",
    "DSN",
}
SECRET_PAIRS = {
    ("API", "KEY"),
    ("PRIVATE", "KEY"),
    ("ACCESS", "KEY"),
    ("SECRET", "KEY"),
    ("CLIENT", "SECRET"),
    ("AUTH", "KEY"),
    ("CONNECTION", "STRING"),
}
# References to a secret store are the *fix*, not a leak.
REFERENCE = re.compile(r"^(arn:aws[a-z-]*:(secretsmanager|ssm|kms):|\{\{resolve:|ssm:/|/aws/reference/)")
# Any ARN is an identifier, not a credential (an SNS topic ARN has high entropy too).
ARN = re.compile(r"^arn:aws[a-z-]*:[a-z0-9-]+:")
NOT_A_SECRET = re.compile(r"^(-?\d+(\.\d+)?|true|false|yes|no|on|off|none|null|enabled|disabled)$", re.I)


def _name_looks_secret(name: str) -> bool:
    tokens = [t for t in re.split(r"[^A-Za-z0-9]+", name.upper()) if t]
    if any(t in SECRET_TOKENS for t in tokens):
        return True
    return any(pair in SECRET_PAIRS for pair in itertools.pairwise(tokens))


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum(c / len(value) * math.log2(c / len(value)) for c in counts.values())


def classify(name: str, value: str) -> str | None:
    """Return why ``name=value`` looks like a secret, or None. Never returns the value."""
    value = value.strip()
    for label, pattern in VALUE_PATTERNS.items():
        if pattern.search(value):
            return f"value matches {label} pattern"
    if not value or REFERENCE.match(value) or ARN.match(value) or NOT_A_SECRET.match(value):
        return None
    if _name_looks_secret(name) and len(value) >= 8:
        return "secret-like name with a literal value"
    if len(value) >= 32 and _entropy(value) >= 4.2 and not value.startswith(("http://", "https://")):
        return "high-entropy literal value"
    return None


class LambdaEnvSecrets(Check):
    id = "lambda_env_secrets"
    title = "Lambda environment variables must not contain plaintext secrets"
    service = "lambda"
    resource_type = "AWS::Lambda::Function"
    severity = Severity.HIGH
    references = ("Prowler awslambda_function_no_secrets_in_variables", "CWE-798")
    rationale = (
        "Environment variables are returned in plaintext by GetFunctionConfiguration to "
        "anyone with read access - including read-only audit roles like this scanner's - and "
        "end up in Terraform state, CI logs and console screenshots."
    )
    recommendation = (
        "Store the secret in Secrets Manager or SSM Parameter Store (SecureString), pass only "
        "its name/ARN in the environment, and fetch it at runtime with a scoped IAM permission."
    )

    def detect(self, ctx: ScanContext) -> Iterator[Finding]:
        for region in ctx.regions:
            try:
                functions = inv.functions(ctx, region)
            except ClientError as exc:
                yield self.errored(f"functions/{region}", exc, region=region)
                continue
            for fn in functions:
                name = fn["FunctionName"]
                common = {"region": region, "arn": fn.get("FunctionArn"), "name": name}
                variables = (fn.get("Environment") or {}).get("Variables") or {}
                # Only variable NAMES and reasons go into the finding - never values.
                hits = {k: why for k, v in variables.items() if (why := classify(k, str(v)))}
                if hits:
                    yield self.failed(
                        name,
                        f"Possible secret(s) in {', '.join(sorted(hits))}",
                        variables=hits,
                        **common,
                    )
                else:
                    yield self.passed(name, f"{len(variables)} variable(s), none secret-like", **common)
