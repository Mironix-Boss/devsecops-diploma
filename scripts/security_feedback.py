"""Generate sanitized Security Gateway feedback."""

import argparse
import json
import re
from pathlib import Path


RECOMMENDATIONS = {
    "gitleaks": (
        "Revoke and rotate the exposed secret. "
        "Remove it from source code and review Git history."
    ),
    "semgrep": (
        "Review the detected rule and fix the unsafe code pattern."
    ),
    "codeql-javascript": (
        "Review the affected data flow and fix the vulnerable code."
    ),
    "codeql-actions": (
        "Review workflow permissions, inputs and action references."
    ),
    "codeql-python": (
        "Review the affected Python code and unsafe data flows."
    ),
    "trivy-fs": (
        "Upgrade the affected dependency to a fixed version "
        "and verify dependency compatibility."
    ),
    "trivy-image": (
        "Upgrade the affected package or base image. "
        "Check the vendor security advisory for available fixes."
    ),
    "checkov": (
        "Review the configuration rule and apply secure settings."
    ),
    "hadolint": (
        "Correct the Dockerfile instruction and rebuild the image."
    ),
    "zap": (
        "Review the affected HTTP endpoint and fix the "
        "server-side security control."
    ),
    "shellcheck": (
        "Correct the reported shell script construction."
    ),
}

SEVERITIES = {
    "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"
}

REASONS = {
    "baseline_exceptions_disabled",
    "new_blocking_finding",
    "severity_escalation",
    "blocking_count_increase",
    "security_classification_changed",
}


def safe_identifier(value):
    if not isinstance(value, str):
        raise ValueError("Invalid identifier")

    if not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", value):
        raise ValueError("Unsafe identifier")

    return value


def render_feedback(result):
    if result.get("schema_version") != 1:
        raise ValueError("Unsupported schema")

    decision = result.get("decision")

    if decision not in {"PASS", "FAIL"}:
        raise ValueError("Invalid decision")

    summary = result["summary"]
    violations = result["violations"]

    if not isinstance(violations, list):
        raise ValueError("Invalid violations")

    if (decision == "FAIL") != bool(violations):
        raise ValueError("Inconsistent decision")

    lines = [
        "# Security Gateway Feedback",
        "",
        f"**Decision: {decision}**",
        "",
        "| Metric | Count |",
        "|---|---:|",
    ]

    for key in (
        "new", "existing", "resolved", "regressions",
        "violations", "baseline_exceptions", "non_blocking",
    ):
        value = summary[key]

        if type(value) is not int or value < 0:
            raise ValueError("Invalid summary")

        lines.append(f"| {key} | {value} |")

    if summary["violations"] != len(violations):
        raise ValueError("Invalid violation count")

    lines.extend(["", "## Remediation recommendations", ""])

    if not violations:
        lines.append("No blocking findings under the current policy.")

    for item in violations:
        scanner = safe_identifier(item["scanner"])
        rule = safe_identifier(item["rule_id"])
        severity = item["severity"]
        reason = item["reason"]
        status = item["status"]

        if severity not in SEVERITIES:
            raise ValueError("Invalid severity")

        if reason not in REASONS:
            raise ValueError("Invalid reason")

        if status not in {"NEW", "EXISTING", "REGRESSION"}:
            raise ValueError("Invalid status")

        recommendation = RECOMMENDATIONS.get(
            scanner,
            "Review the scanner report and remediate the finding."
        )

        lines.extend([
            f"### {scanner}: {rule}",
            "",
            f"- Severity: {severity}",
            f"- Status: {status}",
            f"- Reason: {reason}",
            f"- Recommendation: {recommendation}",
            "",
        ])

    lines.extend([
        "",
        "Review the original scanner artifacts for technical details.",
        "A PASS decision does not mean the application is vulnerability-free.",
        "",
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--result", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    try:
        if args.result.stat().st_size > 5_000_000:
            raise ValueError("Report too large")

        result = json.loads(
            args.result.read_text(encoding="utf-8-sig")
        )

        content = render_feedback(result)

    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        content = (
            "# Security Gateway Feedback\n\n"
            "**Decision unavailable.**\n\n"
            "The Gateway result is missing or invalid. "
            "Review the CI/CD job logs before proceeding.\n"
        )

    args.output.write_text(content, encoding="utf-8")


if __name__ == "__main__":
    main()
