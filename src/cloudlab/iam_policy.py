"""Dependency-free helpers for reading IAM policy documents.

Used by the scanner checks, the shared fixes and the remediation Lambda, so this
module may only import the standard library.

These helpers are deliberately an *approximation* of IAM's evaluation logic. They
answer narrow questions ("does any statement grant Principal * without a
restricting condition?", "is iam:PassRole allowed on this role ARN?") and do not
model SCPs, permission boundaries, session policies or most condition keys.
Every check that relies on them says so in its explanation, and the S3 public
check prefers AWS's own answer (GetBucketPolicyStatus) when it is available.
"""

from __future__ import annotations

import functools
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

Statement = Mapping[str, Any]
PolicyDocument = Mapping[str, Any]

# Condition keys that pin a request to a known network, account, org or caller.
# A public-looking statement carrying one of these (with a concrete value, using a
# positive operator) is treated as *not* public. This mirrors the spirit of how S3
# decides whether a bucket policy is "public".
RESTRICTING_CONDITION_KEYS = frozenset(
    {
        "aws:sourceip",
        "aws:sourcevpc",
        "aws:sourcevpce",
        "aws:sourcearn",
        "aws:sourceaccount",
        "aws:sourceowner",
        "aws:sourceorgid",
        "aws:sourceorgpaths",
        "aws:principalarn",
        "aws:principalaccount",
        "aws:principalorgid",
        "aws:principalorgpaths",
        "aws:userid",
        "aws:username",
        "s3:dataaccesspointaccount",
        "s3:dataaccesspointarn",
    }
)
_OPEN_CIDRS = frozenset({"0.0.0.0/0", "::/0"})
ADMIN_MANAGED_POLICY_SUFFIX = ":iam::aws:policy/AdministratorAccess"


def as_list(value: Any) -> list[Any]:
    """IAM allows a single value or a list almost everywhere; normalise to a list."""
    if value is None:
        return []
    if isinstance(value, list | tuple | set | frozenset):
        return list(value)
    return [value]


def load_document(document: str | Mapping[str, Any]) -> dict[str, Any]:
    """Return a policy document as a dict.

    botocore already decodes most IAM policy documents, but some code paths (and
    CloudTrail ``requestParameters``) hand back URL-encoded JSON strings.
    """
    if isinstance(document, Mapping):
        return dict(document)
    text = document.strip()
    if text.startswith("%7B") or text.startswith("%7b"):
        text = unquote(text)
    loaded = json.loads(text)
    if not isinstance(loaded, dict):
        raise ValueError("policy document must be a JSON object")
    return loaded


def statements(document: PolicyDocument | None) -> list[Statement]:
    if not document:
        return []
    return [s for s in as_list(document.get("Statement")) if isinstance(s, Mapping)]


@functools.lru_cache(maxsize=4096)
def _glob(pattern: str, case_sensitive: bool) -> re.Pattern[str]:
    # IAM wildcards are only '*' (any run of characters) and '?' (one character).
    body = "".join(".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern)
    flags = re.DOTALL if case_sensitive else re.DOTALL | re.IGNORECASE
    return re.compile(f"^{body}$", flags)


def glob_match(pattern: str, value: str, *, case_sensitive: bool = False) -> bool:
    return bool(_glob(str(pattern), case_sensitive).match(value))


def is_allow(statement: Statement) -> bool:
    return str(statement.get("Effect", "")).lower() == "allow"


def action_matches(statement: Statement, action: str) -> bool:
    """True if the statement's Action (or NotAction) covers ``action``. Case-insensitive."""
    if "Action" in statement:
        return any(glob_match(p, action) for p in as_list(statement["Action"]))
    if "NotAction" in statement:
        return not any(glob_match(p, action) for p in as_list(statement["NotAction"]))
    return False


def resource_matches(statement: Statement, resource: str) -> bool:
    """True if Resource/NotResource covers ``resource`` (ARN matching is case-sensitive)."""
    if "Resource" in statement:
        return any(glob_match(p, resource, case_sensitive=True) for p in as_list(statement["Resource"]))
    if "NotResource" in statement:
        return not any(
            glob_match(p, resource, case_sensitive=True) for p in as_list(statement["NotResource"])
        )
    return True  # trust policies and resource policies may omit Resource


# --------------------------------------------------------------------------- admin


def is_full_admin_statement(statement: Statement) -> bool:
    """CIS 1.16's definition: Effect Allow, Action "*" (or "*:*"), Resource "*"."""
    if not is_allow(statement) or "Action" not in statement:
        return False
    actions = {str(a).strip() for a in as_list(statement["Action"])}
    resources = {str(r).strip() for r in as_list(statement.get("Resource"))}
    return bool(actions & {"*", "*:*"}) and "*" in resources


def is_full_admin(document: PolicyDocument | None) -> bool:
    return any(is_full_admin_statement(s) for s in statements(document))


def is_admin_managed_policy_arn(arn: str) -> bool:
    return str(arn).endswith(ADMIN_MANAGED_POLICY_SUFFIX)


# ----------------------------------------------------------------------- evaluation


@dataclass(frozen=True, slots=True)
class Decision:
    allowed: bool
    conditional: bool = False  # True if any matching Allow carried a Condition we did not evaluate
    denied_explicitly: bool = False


def evaluate(
    documents: Iterable[PolicyDocument],
    action: str,
    resource: str = "*",
) -> Decision:
    """Tiny evaluator: unconditional explicit Deny beats Allow beats implicit deny.

    Conditional Denies are ignored (we cannot know if they apply), which makes the
    answer lean towards "allowed" - the safe direction for a detector.
    """
    allowed = False
    conditional = False
    for document in documents:
        for statement in statements(document):
            if not action_matches(statement, action) or not resource_matches(statement, resource):
                continue
            if not is_allow(statement):
                if "Condition" not in statement:
                    return Decision(allowed=False, denied_explicitly=True)
                continue
            allowed = True
            conditional = conditional or "Condition" in statement
    return Decision(allowed=allowed, conditional=conditional)


def allows_action_somewhere(documents: Iterable[PolicyDocument], action: str) -> bool:
    """True if some Allow grants ``action`` on at least one resource and no unconditional
    Deny on Resource "*" blocks it. Used for actions like lambda:CreateFunction, where
    being able to create *any* function is enough for an escalation path."""
    docs = list(documents)
    for document in docs:
        for statement in statements(document):
            if (
                not is_allow(statement)
                and "Condition" not in statement
                and action_matches(statement, action)
                and resource_matches(statement, "*")
                and "*" in [str(r) for r in as_list(statement.get("Resource", "*"))]
            ):
                return False
    return any(is_allow(s) and action_matches(s, action) for d in docs for s in statements(d))


def _condition_values(condition: Mapping[str, Any], key: str) -> list[str] | None:
    """Return the values of condition ``key`` under any operator, or None if absent."""
    found: list[str] | None = None
    for block in condition.values():
        if not isinstance(block, Mapping):
            continue
        for k, v in block.items():
            if str(k).lower() == key.lower():
                found = (found or []) + [str(x) for x in as_list(v)]
    return found


def passrole_allows_service(statement: Statement, service_principal: str) -> bool:
    """False only when an iam:PassedToService condition excludes ``service_principal``."""
    values = _condition_values(statement.get("Condition") or {}, "iam:PassedToService")
    if values is None:
        return True
    return any(glob_match(v, service_principal) for v in values)


def can_pass_role_to_service(
    documents: Iterable[PolicyDocument], role_arn: str, service_principal: str
) -> bool:
    docs = list(documents)
    for document in docs:
        for statement in statements(document):
            if (
                not is_allow(statement)
                and "Condition" not in statement
                and action_matches(statement, "iam:PassRole")
                and resource_matches(statement, role_arn)
            ):
                return False
    return any(
        is_allow(s)
        and action_matches(s, "iam:PassRole")
        and resource_matches(s, role_arn)
        and passrole_allows_service(s, service_principal)
        for d in docs
        for s in statements(d)
    )


# ------------------------------------------------------------------------ principals


def principal_is_wildcard(principal: Any) -> bool:
    if principal is None:
        return False
    if principal == "*":
        return True
    if isinstance(principal, Mapping):
        for key in ("AWS", "CanonicalUser"):
            if "*" in [str(v).strip() for v in as_list(principal.get(key))]:
                return True
    return False


def principal_services(principal: Any) -> list[str]:
    if isinstance(principal, Mapping):
        return [str(s) for s in as_list(principal.get("Service"))]
    return []


def condition_restricts(condition: Mapping[str, Any] | None) -> bool:
    """True if a condition block pins the caller to a known account/org/network/source.

    Negated operators (StringNotEquals...) and ...IfExists operators do not count:
    an anonymous request simply does not carry aws:PrincipalAccount, so an IfExists
    test would let it through.
    """
    if not condition:
        return False
    for operator, block in condition.items():
        op = str(operator).lower()
        if "not" in op or op.endswith("ifexists") or not isinstance(block, Mapping):
            continue
        for key, raw in block.items():
            k = str(key).lower()
            if k not in RESTRICTING_CONDITION_KEYS:
                continue
            values = [str(v).strip() for v in as_list(raw)]
            if not values:
                continue
            if k == "aws:sourceip":
                if all(v not in _OPEN_CIDRS for v in values):
                    return True
            elif all(v not in {"*", ""} for v in values):
                return True
    return False


def statement_is_public(statement: Statement) -> bool:
    return (
        is_allow(statement)
        and principal_is_wildcard(statement.get("Principal"))
        and not condition_restricts(statement.get("Condition"))
    )


def public_statements(document: PolicyDocument | None) -> list[Statement]:
    return [s for s in statements(document) if statement_is_public(s)]


def statement_label(statement: Statement, index: int) -> str:
    return str(statement.get("Sid") or f"statement[{index}]")


# ---------------------------------------------------------------------------- trust


def public_trust_statements(document: PolicyDocument | None) -> list[Statement]:
    """Trust-policy statements that let *any* AWS principal assume the role."""
    return [
        s
        for s in public_statements(document)
        if action_matches(s, "sts:AssumeRole")
        or action_matches(s, "sts:AssumeRoleWithWebIdentity")
        or action_matches(s, "sts:AssumeRoleWithSAML")
    ]


def trusts_service(document: PolicyDocument | None, service_principal: str) -> bool:
    return any(
        is_allow(s)
        and action_matches(s, "sts:AssumeRole")
        and service_principal in principal_services(s.get("Principal"))
        for s in statements(document)
    )


# -------------------------------------------------------------------- S3 transport


def denies_insecure_transport(document: PolicyDocument | None, bucket_arn: str) -> bool:
    """CIS 2.1.1: a Deny on s3:* for Principal * when aws:SecureTransport is false,
    covering both the bucket and its objects."""
    for statement in statements(document):
        if is_allow(statement) or not principal_is_wildcard(statement.get("Principal")):
            continue
        if not action_matches(statement, "s3:*"):
            continue
        values = _condition_values(statement.get("Condition") or {}, "aws:SecureTransport")
        if not values or "false" not in [v.lower() for v in values]:
            continue
        if resource_matches(statement, bucket_arn) and resource_matches(
            statement, f"{bucket_arn}/any-object"
        ):
            return True
    return False
