"""Automated tests for the DevSecOps Security Gateway."""

import json
import tempfile
import unittest

from copy import deepcopy
from datetime import date, timedelta
from pathlib import Path

from scripts.security_gateway import (
    REPORTS,
    SCHEMA_VERSION,
    GatewayError,
    fingerprint,
    load_json,
    load_reports,
    validate_policy,
    validate_baseline,
    compare_findings,
    evaluate_policy,
)


ROOT = Path(__file__).resolve().parents[1]


def make_finding(
    scanner="trivy-fs",
    severity="HIGH",
    is_security=True,
    count=1,
    identity="test",
):
    return {
        "id": fingerprint(scanner, identity),
        "scanner": scanner,
        "rule_id": "synthetic-test",
        "severity": severity,
        "is_security": is_security,
        "count": count,
    }


def make_baseline(findings=None):
    findings = deepcopy(findings or [])
    total = sum(f["count"] for f in findings)

    return {
        "schema_version": SCHEMA_VERSION,
        "source": {
            "pull_request": 1,
            "run_id": "1",
            "commit_sha": "a" * 40,
            "head_sha": "b" * 40,
        },
        "reports": sorted(REPORTS),
        "summary": {
            "total_findings": total,
            "unique_findings": len(findings),
            "duplicate_findings": total - len(findings),
        },
        "findings": findings,
    }


class GatewayTests(unittest.TestCase):

    def setUp(self):
        self.policy = load_json(
            ROOT / "security/policy.json"
        )

        self.policy["baseline_exceptions"]["expires_on"] = (
            date.today() + timedelta(days=30)
        ).isoformat()

        self.finding = make_finding()
        self.baseline = make_baseline([self.finding])

    def evaluate(self, findings):
        return evaluate_policy(
            self.baseline,
            make_baseline(findings),
            self.policy,
        )

    def assert_decision(self, findings, expected):
        result = self.evaluate(findings)
        self.assertEqual(result["decision"], expected)
        return result

    def test_valid_policy(self):
        validate_policy(self.policy)

    def test_fail_closed_required(self):
        self.policy["fail_closed"] = False

        with self.assertRaises(GatewayError):
            validate_policy(self.policy)

    def test_missing_policy_scanner(self):
        self.policy["scanners"].pop("gitleaks")

        with self.assertRaises(GatewayError):
            validate_policy(self.policy)

    def test_weakened_threshold(self):
        self.policy["scanners"]["trivy-fs"][
            "block_severities"
        ] = ["CRITICAL"]

        with self.assertRaises(GatewayError):
            validate_policy(self.policy)

    def test_expired_exceptions(self):
        self.policy["baseline_exceptions"][
            "expires_on"
        ] = "2020-01-01"

        with self.assertRaises(GatewayError):
            validate_policy(self.policy)

    def test_valid_baseline(self):
        validate_baseline(self.baseline)

    def test_invalid_baseline_schema(self):
        self.baseline["schema_version"] = 999

        with self.assertRaises(GatewayError):
            validate_baseline(self.baseline)

    def test_duplicate_finding_id(self):
        baseline = make_baseline([
            self.finding,
            self.finding,
        ])

        with self.assertRaises(GatewayError):
            validate_baseline(baseline)

    def test_invalid_baseline_summary(self):
        self.baseline["summary"]["total_findings"] = 0

        with self.assertRaises(GatewayError):
            validate_baseline(self.baseline)

    def test_unchanged_baseline(self):
        result = self.assert_decision(
            [self.finding], "PASS"
        )

        self.assertEqual(
            result["summary"]["existing"], 1
        )

    def test_new_gitleaks_finding(self):
        new = make_finding(
            scanner="gitleaks",
            severity="LOW",
        )

        self.assert_decision(
            [self.finding, new], "FAIL"
        )

    def test_new_critical_finding(self):
        new = make_finding(
            severity="CRITICAL",
            identity="new",
        )

        self.assert_decision(
            [self.finding, new], "FAIL"
        )

    def test_new_high_sast_finding(self):
        new = make_finding(
            scanner="semgrep",
            severity="HIGH",
        )

        self.assert_decision(
            [self.finding, new], "FAIL"
        )

    def test_new_high_dast_finding(self):
        new = make_finding(
            scanner="zap",
            severity="HIGH",
        )

        self.assert_decision(
            [self.finding, new], "FAIL"
        )

    def test_new_medium_finding(self):
        new = make_finding(
            severity="MEDIUM",
            identity="new",
        )

        self.assert_decision(
            [self.finding, new], "PASS"
        )

    def test_non_security_sast_finding(self):
        new = make_finding(
            scanner="semgrep",
            severity="HIGH",
            is_security=False,
        )

        self.assert_decision(
            [self.finding, new], "PASS"
        )

    def test_unknown_severity(self):
        new = make_finding(
            severity="UNKNOWN",
            identity="new",
        )

        self.assert_decision(
            [self.finding, new], "FAIL"
        )

    def test_severity_escalation(self):
        current = deepcopy(self.finding)
        current["severity"] = "CRITICAL"

        result = self.assert_decision(
            [current], "FAIL"
        )

        self.assertEqual(
            result["violations"][0]["reason"],
            "severity_escalation",
        )

    def test_count_increase(self):
        current = deepcopy(self.finding)
        current["count"] = 2

        result = self.assert_decision(
            [current], "FAIL"
        )

        self.assertEqual(
            result["violations"][0]["reason"],
            "blocking_count_increase",
        )

    def test_security_classification_change(self):
        previous = make_finding(
            scanner="semgrep",
            severity="HIGH",
            is_security=False,
        )

        self.baseline = make_baseline([previous])

        current = deepcopy(previous)
        current["is_security"] = True

        result = self.assert_decision(
            [current], "FAIL"
        )

        self.assertEqual(
            result["violations"][0]["reason"],
            "security_classification_changed",
        )

    def test_resolved_finding(self):
        result = self.assert_decision([], "PASS")

        self.assertEqual(
            result["summary"]["resolved"], 1
        )

    def test_disabled_exceptions(self):
        self.policy["baseline_exceptions"][
            "enabled"
        ] = False

        self.assert_decision(
            [self.finding], "FAIL"
        )

    def test_identity_mismatch(self):
        current = deepcopy(self.finding)
        current["rule_id"] = "different-rule"

        with self.assertRaises(GatewayError):
            compare_findings(
                self.baseline,
                make_baseline([current]),
            )

    def test_missing_report(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(GatewayError):
                load_reports(Path(temp))

    def test_malformed_json(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "invalid.json"
            path.write_text(
                "invalid JSON",
                encoding="utf-8",
            )

            with self.assertRaises(GatewayError):
                load_json(path)

    def test_fingerprint_deterministic(self):
        self.assertEqual(
            fingerprint("semgrep", "test"),
            fingerprint("semgrep", "test"),
        )

    def test_fingerprint_scanner_isolation(self):
        self.assertNotEqual(
            fingerprint("semgrep", "test"),
            fingerprint("gitleaks", "test"),
        )


if __name__ == "__main__":
    unittest.main()
