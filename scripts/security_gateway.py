#!/usr/bin/env python3
"""Security Gateway for the DevSecOps diploma project."""

import argparse
import hashlib
import json
import sys
from pathlib import Path
from collections import Counter
from urllib.parse import urlsplit


SCHEMA_VERSION = 1

REPORTS = {
    "gitleaks": "gitleaks-report/gitleaks.sarif",
    "semgrep": "semgrep-report/semgrep.sarif",
    "codeql-javascript": "codeql-report-javascript-typescript/javascript.sarif",
    "codeql-actions": "codeql-report-actions/actions.sarif",
    "codeql-python": "codeql-report-python/python.sarif",
    "checkov": "checkov-report/results_sarif.sarif",
    "hadolint": "hadolint-report/hadolint.sarif",
    "trivy-fs": "trivy-fs-report/trivy-fs.sarif",
    "trivy-image": "trivy-image-report/trivy-image.sarif",
    "zap": "dast-baseline/baseline.json",
    "shellcheck": "shellcheck-report/shellcheck.json",
}


class GatewayError(Exception):
    """Security Gateway processing error."""


def load_json(path):
    """Load a mandatory JSON or SARIF report."""
    if not path.is_file():
        raise GatewayError(f"Required report missing: {path.name}")

    try:
        with path.open("r", encoding="utf-8-sig") as file:
            return json.load(file)
    except (OSError, ValueError):
        raise GatewayError(
            f"Cannot read or parse report: {path.name}"
        ) from None


def fingerprint(scanner, *parts):
    """Generate a deterministic SHA-256 finding identifier."""
    payload = json.dumps(
        [SCHEMA_VERSION, scanner, *parts],
        sort_keys=True,
        ensure_ascii=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_reports(reports_dir):
    """Load all mandatory security reports."""
    reports = {}

    for scanner, relative_path in REPORTS.items():
        reports[scanner] = load_json(
            reports_dir / relative_path
        )

    return reports


def normalize_sarif(scanner, report):
    """Normalize SARIF findings into a common format."""
    if not isinstance(report, dict):
        raise GatewayError(f"{scanner}: invalid SARIF root")

    if report.get("version") != "2.1.0":
        raise GatewayError(f"{scanner}: unsupported SARIF version")

    runs = report.get("runs")

    if not isinstance(runs, list) or not runs:
        raise GatewayError(f"{scanner}: missing SARIF runs")

    findings = []

    for run in runs:
        results = run.get("results")

        if not isinstance(results, list):
            raise GatewayError(f"{scanner}: invalid SARIF results")

        for result in results:
            rule_id = result.get("ruleId")

            if not rule_id:
                raise GatewayError(f"{scanner}: missing rule ID")

            locations = result.get("locations") or []

            if not locations:
                raise GatewayError(f"{scanner}: missing location")

            physical = locations[0].get("physicalLocation", {})
            artifact = physical.get("artifactLocation", {})
            region = physical.get("region", {})

            path = artifact.get("uri")
            line = region.get("startLine")
            column = region.get("startColumn")

            if not path:
                raise GatewayError(f"{scanner}: missing artifact URI")

            path = path.replace("\\", "/")

            level = result.get("level", "undefined")

            severity = {
                "error": "HIGH",
                "warning": "MEDIUM",
                "note": "LOW",
                "none": "INFO",
            }.get(level, "UNKNOWN")

            is_security = True

            if scanner == "semgrep" or scanner.startswith("codeql-"):
                severity, is_security = resolve_sarif_severity(
                    scanner, run, result
                )

            if scanner.startswith("codeql-"):
                partial = result.get("partialFingerprints") or {}

                if not partial:
                    raise GatewayError(
                        f"{scanner}: missing fingerprint"
                    )

                identity = [rule_id, path, partial]

            elif scanner == "gitleaks":
                partial = result.get("partialFingerprints") or {}
                commit = partial.get("commitSha")

                if not commit or line is None:
                    raise GatewayError(
                        f"{scanner}: incomplete secret identity"
                    )

                identity = [
                    rule_id, commit, path, line, column
                ]

                severity = "HIGH"

            elif scanner == "semgrep":
                fingerprints = result.get("fingerprints") or {}

                if not fingerprints or line is None:
                    raise GatewayError(
                        f"{scanner}: incomplete finding identity"
                    )

                identity = [
                    rule_id, fingerprints, path, line, column
                ]

            elif scanner.startswith("trivy-"):
                message = result.get("message", {}).get("text", "")

                fields = {}

                for item in message.splitlines():
                    key, separator, value = item.partition(":")

                    if separator:
                        fields[key.strip()] = value.strip()

                package = fields.get("Package")
                version = fields.get("Installed Version")
                severity = fields.get("Severity", "").upper()

                if not package or not version:
                    raise GatewayError(
                        f"{scanner}: incomplete package identity"
                    )

                if severity not in {
                    "CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"
                }:
                    raise GatewayError(
                        f"{scanner}: invalid vulnerability severity"
                    )

                identity = [
                    rule_id, path, package, version
                ]

            elif scanner == "checkov":
                snippet = region.get("snippet", {}).get("text", "")

                context_hash = hashlib.sha256(
                    snippet.encode("utf-8")
                ).hexdigest()

                identity = [
                    rule_id, path, line, column,
                    region.get("endLine"), context_hash
                ]

            elif scanner == "hadolint":
                identity = [
                    rule_id, path, line, column
                ]

            else:
                raise GatewayError(
                    f"Unsupported SARIF scanner: {scanner}"
                )

            findings.append({
                "id": fingerprint(scanner, *identity),
                "scanner": scanner,
                "rule_id": rule_id,
                "severity": severity,
                "is_security": is_security,
                "location": path,
            })

    return findings


def resolve_sarif_rule(run, result):
    """Resolve rule metadata from SARIF tool components."""
    tool = run.get("tool", {})
    driver = tool.get("driver", {})
    extensions = tool.get("extensions", [])

    reference = result.get("rule") or {}
    component = reference.get("toolComponent") or {}
    component_index = component.get("index")

    rule_id = result.get("ruleId")

    if component_index is not None and component_index != -1:
        if not isinstance(component_index, int):
            raise GatewayError("Invalid SARIF component index")

        if not 0 <= component_index < len(extensions):
            raise GatewayError("Invalid SARIF component reference")

        components = [extensions[component_index]]
    elif component_index == -1:
        components = [driver]
    else:
        components = [driver, *extensions]

    matches = [
        rule
        for item in components
        for rule in item.get("rules", [])
        if rule.get("id") == rule_id
    ]

    if len(matches) != 1:
        raise GatewayError(
            "Missing or ambiguous SARIF rule metadata"
        )

    return matches[0]


def score_to_severity(value):
    """Convert a numeric security score to a severity."""
    try:
        score = float(value)
    except (TypeError, ValueError):
        raise GatewayError("Invalid security score") from None

    if not 0 <= score <= 10:
        raise GatewayError("Security score out of range")

    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"

    return "INFO"


def resolve_sarif_severity(scanner, run, result):
    """Resolve severity using result and rule metadata."""
    rule = resolve_sarif_rule(run, result)
    properties = rule.get("properties", {})
    tags = properties.get("tags", [])

    is_security = "security" in tags

    if scanner.startswith("codeql-"):
        score = properties.get("security-severity")

        if score is not None:
            return score_to_severity(score), True

    level = result.get("level")

    if level is None:
        level = rule.get(
            "defaultConfiguration", {}
        ).get("level")

    severity = {
        "error": "HIGH",
        "warning": "MEDIUM",
        "note": "LOW",
        "none": "INFO",
    }.get(level, "UNKNOWN")

    return severity, is_security


def normalize_zap(report):
    """Normalize OWASP ZAP alert instances."""
    if not isinstance(report, dict):
        raise GatewayError("zap: invalid report root")

    sites = report.get("site")

    if not isinstance(sites, list) or not sites:
        raise GatewayError("zap: missing sites")

    findings = []

    for site in sites:
        alerts = site.get("alerts")

        if not isinstance(alerts, list):
            raise GatewayError("zap: invalid alerts")

        for alert in alerts:
            rule_id = alert.get("alertRef")
            risk = str(alert.get("riskcode"))

            severity = {
                "3": "HIGH",
                "2": "MEDIUM",
                "1": "LOW",
                "0": "INFO",
            }.get(risk)

            if not rule_id or severity is None:
                raise GatewayError("zap: invalid alert metadata")

            instances = alert.get("instances")

            if not isinstance(instances, list) or not instances:
                raise GatewayError("zap: missing alert instances")

            for instance in instances:
                uri = instance.get("uri")
                method = instance.get("method")
                param = instance.get("param")

                if not uri or not method or not isinstance(param, str):
                    raise GatewayError(
                        "zap: incomplete instance identity"
                    )

                parsed = urlsplit(uri)

                if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                    raise GatewayError("zap: invalid instance URI")

                path = parsed.path or "/"

                query_names = sorted(
                    item.partition("=")[0]
                    for item in parsed.query.split("&")
                    if item
                )

                findings.append({
                    "id": fingerprint(
                        "zap", rule_id, path,
                        query_names, method.upper(), param
                    ),
                    "scanner": "zap",
                    "rule_id": rule_id,
                    "severity": severity,
                    "is_security": True,
                    "location": path,
                })

    return findings


def normalize_shellcheck(report):
    """Normalize ShellCheck JSON findings."""
    if not isinstance(report, list):
        raise GatewayError("shellcheck: invalid report root")

    findings = []

    for result in report:
        code = result.get("code")
        path = result.get("file")
        line = result.get("line")
        column = result.get("column")
        level = result.get("level")

        if (
            not isinstance(code, int)
            or not path
            or not isinstance(line, int)
            or not isinstance(column, int)
        ):
            raise GatewayError(
                "shellcheck: incomplete finding identity"
            )

        path = path.replace("\\", "/")
        rule_id = f"SC{code}"

        severity = {
            "error": "HIGH",
            "warning": "MEDIUM",
            "info": "LOW",
            "style": "INFO",
        }.get(level, "UNKNOWN")

        findings.append({
            "id": fingerprint(
                "shellcheck", rule_id, path, line, column
            ),
            "scanner": "shellcheck",
            "rule_id": rule_id,
            "severity": severity,
            "is_security": True,
            "location": path,
        })

    return findings


def normalize_reports(reports):
    """Normalize all mandatory security reports."""
    findings = []

    if set(reports) != set(REPORTS):
        raise GatewayError("Incomplete or unexpected report set")

    for scanner, report in reports.items():
        if scanner == "zap":
            findings.extend(normalize_zap(report))
        elif scanner == "shellcheck":
            findings.extend(normalize_shellcheck(report))
        else:
            findings.extend(normalize_sarif(scanner, report))

    return findings


def build_baseline(findings, source):
    """Build a deterministic security baseline."""
    entries = {}

    severity_rank = {
        "INFO": 0,
        "LOW": 1,
        "MEDIUM": 2,
        "HIGH": 3,
        "CRITICAL": 4,
        "UNKNOWN": 5,
    }

    for finding in findings:
        finding_id = finding["id"]

        if finding_id not in entries:
            entries[finding_id] = {
                **finding,
                "count": 1,
            }
            continue

        entry = entries[finding_id]

        for field in ("scanner", "rule_id", "location"):
            if entry[field] != finding[field]:
                raise GatewayError(
                    "Conflicting finding identity"
                )

        entry["count"] += 1

        if (
            severity_rank[finding["severity"]]
            > severity_rank[entry["severity"]]
        ):
            entry["severity"] = finding["severity"]

        entry["is_security"] = (
            entry["is_security"]
            or finding["is_security"]
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "reports": sorted(REPORTS),
        "summary": {
            "total_findings": len(findings),
            "unique_findings": len(entries),
            "duplicate_findings": len(findings) - len(entries),
        },
        "findings": [
            entries[key]
            for key in sorted(entries)
        ],
    }



def validate_policy(policy):
    """Validate security policy using fail-closed rules."""
    from datetime import date, datetime, timezone

    required_keys = {
        "schema_version",
        "name",
        "mode",
        "fail_closed",
        "baseline_exceptions",
        "block_new_unknown_severity",
        "block_severity_escalation",
        "block_count_increase",
        "scanners",
    }

    if not isinstance(policy, dict):
        raise GatewayError("Policy must be an object")

    if set(policy) != required_keys:
        raise GatewayError("Invalid policy fields")

    if type(policy["schema_version"]) is not int:
        raise GatewayError("Invalid policy schema version")

    if policy["schema_version"] != SCHEMA_VERSION:
        raise GatewayError("Unsupported policy schema")

    if not isinstance(policy["name"], str) or not policy["name"].strip():
        raise GatewayError("Invalid policy name")

    if policy["mode"] != "baseline":
        raise GatewayError("Unsupported policy mode")

    for key in (
        "fail_closed",
        "block_new_unknown_severity",
        "block_severity_escalation",
        "block_count_increase",
    ):
        if policy[key] is not True:
            raise GatewayError(f"Required policy control: {key}")

    exceptions = policy["baseline_exceptions"]

    if not isinstance(exceptions, dict) or set(exceptions) != {
        "enabled", "scope", "reason", "expires_on"
    }:
        raise GatewayError("Invalid baseline exceptions")

    if type(exceptions["enabled"]) is not bool:
        raise GatewayError("Invalid exception status")

    if exceptions["scope"] != "educational-environment-only":
        raise GatewayError("Invalid exception scope")

    if not isinstance(exceptions["reason"], str) or not exceptions["reason"].strip():
        raise GatewayError("Missing exception justification")

    try:
        expiry = date.fromisoformat(exceptions["expires_on"])
    except (TypeError, ValueError):
        raise GatewayError("Invalid exception expiration date")

    if exceptions["enabled"]:
        today = datetime.now(timezone.utc).date()

        if today >= expiry:
            raise GatewayError("Baseline exceptions expired")

    scanners = policy["scanners"]

    if not isinstance(scanners, dict) or set(scanners) != set(REPORTS):
        raise GatewayError("Policy scanner coverage mismatch")

    security_only_scanners = {
        "semgrep",
        "codeql-javascript",
        "codeql-actions",
        "codeql-python",
    }

    for scanner, rules in scanners.items():
        if not isinstance(rules, dict):
            raise GatewayError(f"Invalid rules: {scanner}")

        if scanner == "gitleaks":
            if set(rules) != {"block_all_new"} or rules["block_all_new"] is not True:
                raise GatewayError("Invalid Gitleaks policy")
            continue

        expected_keys = {"block_severities"}

        if scanner in security_only_scanners:
            expected_keys.add("security_only")

        if set(rules) != expected_keys:
            raise GatewayError(f"Invalid policy fields: {scanner}")

        severities = rules["block_severities"]

        if (
            not isinstance(severities, list)
            or len(severities) != 2
            or sorted(str(s) for s in severities) != ["CRITICAL", "HIGH"]
        ):
            raise GatewayError(f"Invalid severity thresholds: {scanner}")

        if scanner in security_only_scanners:
            if rules["security_only"] is not True:
                raise GatewayError(f"Invalid security filter: {scanner}")

    return policy



SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
    "UNKNOWN": 5,
}


def is_hex_id(value, length):
    """Check hexadecimal identifier format."""
    return (
        isinstance(value, str)
        and len(value) == length
        and all(c in "0123456789abcdef" for c in value)
    )


def validate_baseline(baseline):
    """Validate baseline structure and consistency."""
    import re

    if not isinstance(baseline, dict) or set(baseline) != {
        "schema_version",
        "source",
        "reports",
        "summary",
        "findings",
    }:
        raise GatewayError("Invalid baseline fields")

    if (
        type(baseline["schema_version"]) is not int
        or baseline["schema_version"] != SCHEMA_VERSION
    ):
        raise GatewayError("Unsupported baseline schema")

    source = baseline["source"]

    if not isinstance(source, dict) or set(source) != {
        "pull_request",
        "run_id",
        "commit_sha",
        "head_sha",
    }:
        raise GatewayError("Invalid baseline source")

    if (
        type(source["pull_request"]) is not int
        or source["pull_request"] <= 0
    ):
        raise GatewayError("Invalid baseline pull request")

    if (
        not isinstance(source["run_id"], str)
        or not re.fullmatch(r"[1-9][0-9]*", source["run_id"])
    ):
        raise GatewayError("Invalid baseline run ID")

    for key in ("commit_sha", "head_sha"):
        if not is_hex_id(source[key], 40):
            raise GatewayError("Invalid baseline source SHA")

    reports = baseline["reports"]

    if reports != sorted(REPORTS):
        raise GatewayError("Baseline scanner coverage mismatch")

    findings = baseline["findings"]

    if not isinstance(findings, list):
        raise GatewayError("Invalid baseline findings")

    seen = set()
    total = 0

    for finding in findings:
        if not isinstance(finding, dict) or set(finding) != {
            "id",
            "scanner",
            "rule_id",
            "severity",
            "is_security",
            "count",
        }:
            raise GatewayError("Invalid baseline finding fields")

        finding_id = finding["id"]

        if not is_hex_id(finding_id, 64):
            raise GatewayError("Invalid baseline finding ID")

        if finding_id in seen:
            raise GatewayError("Duplicate baseline finding ID")

        seen.add(finding_id)

        scanner = finding["scanner"]

        if not isinstance(scanner, str) or scanner not in REPORTS:
            raise GatewayError("Unknown baseline scanner")

        severity = finding["severity"]

        if (
            not isinstance(severity, str)
            or severity not in SEVERITY_RANK
        ):
            raise GatewayError("Invalid baseline severity")

        rule_id = finding["rule_id"]

        if (
            not isinstance(rule_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}", rule_id)
        ):
            raise GatewayError("Invalid baseline rule ID")

        if type(finding["is_security"]) is not bool:
            raise GatewayError("Invalid baseline security flag")

        count = finding["count"]

        if type(count) is not int or count < 1:
            raise GatewayError("Invalid baseline finding count")

        total += count

    expected_summary = {
        "total_findings": total,
        "unique_findings": len(seen),
        "duplicate_findings": total - len(seen),
    }

    summary = baseline["summary"]

    if (
        not isinstance(summary, dict)
        or set(summary) != set(expected_summary)
        or any(type(v) is not int for v in summary.values())
        or summary != expected_summary
    ):
        raise GatewayError("Baseline summary mismatch")

    return baseline



def compare_findings(baseline, current):
    """Compare baseline and current security findings."""
    validate_baseline(baseline)
    validate_baseline(current)

    previous = {
        f["id"]: f for f in baseline["findings"]
    }

    actual = {
        f["id"]: f for f in current["findings"]
    }

    comparison = []

    for finding_id in sorted(set(previous) | set(actual)):
        old = previous.get(finding_id)
        new = actual.get(finding_id)
        changes = []

        if old is None:
            status = "NEW"

        elif new is None:
            status = "RESOLVED"

        else:
            for key in ("scanner", "rule_id"):
                if old[key] != new[key]:
                    raise GatewayError(
                        "Finding identity mismatch"
                    )

            if (
                SEVERITY_RANK[new["severity"]]
                > SEVERITY_RANK[old["severity"]]
            ):
                changes.append("severity_increased")

            if new["count"] > old["count"]:
                changes.append("count_increased")

            if new["is_security"] and not old["is_security"]:
                changes.append("security_classification_changed")

            status = "REGRESSION" if changes else "EXISTING"

        comparison.append({
            "id": finding_id,
            "status": status,
            "changes": changes,
            "previous": old,
            "current": new,
        })

    return comparison



def is_blocking_finding(finding, policy):
    """Determine whether a finding violates security thresholds."""
    rules = policy["scanners"][finding["scanner"]]

    if rules.get("block_all_new", False):
        return True

    if finding["severity"] == "UNKNOWN":
        return policy["block_new_unknown_severity"]

    if rules.get("security_only", False):
        if not finding["is_security"]:
            return False

    return finding["severity"] in rules["block_severities"]


def evaluate_policy(baseline, current, policy):
    """Evaluate security findings against baseline and policy."""
    validate_policy(policy)

    comparison = compare_findings(baseline, current)

    exceptions_enabled = policy["baseline_exceptions"]["enabled"]

    violations = []
    accepted = []
    non_blocking = []

    for item in comparison:
        finding = item["current"]
        status = item["status"]

        if status == "RESOLVED":
            continue

        blocking = is_blocking_finding(finding, policy)

        reason = None

        if blocking:
            if not exceptions_enabled:
                reason = "baseline_exceptions_disabled"

            elif status == "NEW":
                reason = "new_blocking_finding"

            elif status == "REGRESSION":
                changes = item["changes"]

                if (
                    "severity_increased" in changes
                    and policy["block_severity_escalation"]
                ):
                    reason = "severity_escalation"

                elif (
                    "count_increased" in changes
                    and policy["block_count_increase"]
                ):
                    reason = "blocking_count_increase"

                elif "security_classification_changed" in changes:
                    reason = "security_classification_changed"

        if reason is not None:
            violations.append({
                "id": finding["id"],
                "scanner": finding["scanner"],
                "rule_id": finding["rule_id"],
                "severity": finding["severity"],
                "status": status,
                "reason": reason,
            })

        elif blocking:
            accepted.append(finding["id"])

        else:
            non_blocking.append(finding["id"])

    statuses = Counter(
        item["status"] for item in comparison
    )

    return {
        "schema_version": SCHEMA_VERSION,
        "decision": "FAIL" if violations else "PASS",
        "summary": {
            "new": statuses["NEW"],
            "existing": statuses["EXISTING"],
            "resolved": statuses["RESOLVED"],
            "regressions": statuses["REGRESSION"],
            "violations": len(violations),
            "baseline_exceptions": len(accepted),
            "non_blocking": len(non_blocking),
        },
        "violations": violations,
    }


def write_json(path, data):
    """Write deterministic JSON output."""
    path.parent.mkdir(parents=True, exist_ok=True)

    content = json.dumps(
        data,
        indent=2,
        ensure_ascii=True,
        sort_keys=True,
    ) + "\n"

    with path.open("x", encoding="utf-8", newline="\n") as file:
        file.write(content)



def run_check(args):
    """Run Security Gateway against current scanner reports."""
    baseline = validate_baseline(load_json(args.baseline))
    policy = validate_policy(load_json(args.policy))

    reports = load_reports(args.reports_dir)
    findings = normalize_reports(reports)

    current = build_baseline(
        findings,
        baseline["source"],
    )

    for finding in current["findings"]:
        finding.pop("location", None)

    result = evaluate_policy(
        baseline,
        current,
        policy,
    )

    write_json(args.output, result)

    print("=" * 50)
    print("SECURITY GATEWAY")
    print("=" * 50)
    print("Reports:", len(reports))
    print("Current findings:", len(findings))

    for key, value in result["summary"].items():
        print(f"{key}: {value}")

    print("-" * 50)

    for violation in result["violations"]:
        print(
            f"BLOCK: {violation['scanner']} | "
            f"{violation['rule_id']} | "
            f"{violation['severity']} | "
            f"{violation['reason']}"
        )

    print("Decision:", result["decision"])
    print("Report:", args.output)

    return 0 if result["decision"] == "PASS" else 1


def main():
    """Security Gateway command-line interface."""
    parser = argparse.ArgumentParser(
        description="DevSecOps Security Gateway"
    )

    subparsers = parser.add_subparsers(
        dest="command",
        required=True,
    )

    baseline_parser = subparsers.add_parser(
        "baseline",
        help="Generate a security baseline",
    )

    baseline_parser.add_argument(
        "--reports-dir",
        type=Path,
        required=True,
    )

    baseline_parser.add_argument(
        "--output",
        type=Path,
        required=True,
    )

    baseline_parser.add_argument(
        "--run-id",
        required=True,
    )

    baseline_parser.add_argument(
        "--pull-request",
        type=int,
        required=True,
    )

    baseline_parser.add_argument(
        "--commit-sha",
        required=True,
    )

    baseline_parser.add_argument(
        "--head-sha",
        required=True,
    )


    check_parser = subparsers.add_parser(
        "check",
        help="Evaluate current security reports",
    )

    check_parser.add_argument(
        "--reports-dir", type=Path, required=True
    )

    check_parser.add_argument(
        "--baseline", type=Path, required=True
    )

    check_parser.add_argument(
        "--policy", type=Path, required=True
    )

    check_parser.add_argument(
        "--output", type=Path, required=True
    )

    args = parser.parse_args()

    try:
        if args.command == "check":
            return run_check(args)

        if args.command == "baseline":
            sha = args.commit_sha.lower()

            if len(sha) != 40 or any(
                char not in "0123456789abcdef"
                for char in sha
            ):
                raise GatewayError("Invalid source commit SHA")

            head_sha = args.head_sha.lower()

            if len(head_sha) != 40 or any(
                char not in "0123456789abcdef"
                for char in head_sha
            ):
                raise GatewayError("Invalid head SHA")

            reports = load_reports(args.reports_dir)
            findings = normalize_reports(reports)

            baseline = build_baseline(
                findings,
                {
                    "pull_request": args.pull_request,
                    "run_id": args.run_id,
                    "commit_sha": sha,
                    "head_sha": head_sha,
                },
            )

            for finding in baseline["findings"]:
                finding.pop("location", None)

            write_json(args.output, baseline)

            print("Security baseline generated")
            print("Reports:", len(reports))
            print("Findings:", len(findings))
            print(
                "Unique findings:",
                baseline["summary"]["unique_findings"],
            )
            print("Output:", args.output)

            return 0

    except (GatewayError, OSError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
