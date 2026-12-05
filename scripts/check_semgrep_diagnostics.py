#!/usr/bin/env python3
"""Validate Semgrep execution and known parsing warnings."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path


def validate(report, policy, exit_code):
    if exit_code not in (0, 3):
        raise ValueError(f"Unexpected Semgrep exit code: {exit_code}")

    if (
        policy["schema_version"] != 1
        or policy["scanner"] != "semgrep"
        or policy["scanner_version"] != "1.185.0"
    ):
        raise ValueError("Invalid diagnostics policy")

    allowed = policy["allowed_syntax_errors"]

    if not isinstance(allowed, dict):
        raise ValueError("Invalid diagnostic allowlist")

    for identity, count in allowed.items():
        if not re.fullmatch(r"[a-f0-9]{64}", identity):
            raise ValueError("Invalid diagnostic identity")
        if type(count) is not int or count < 1:
            raise ValueError("Invalid diagnostic count")

    if report["version"] != "2.1.0":
        raise ValueError("Unsupported SARIF version")

    runs = report["runs"]

    if not isinstance(runs, list) or not runs:
        raise ValueError("Missing SARIF runs")

    observed = Counter()
    rejected = 0

    for run in runs:
        if not isinstance(run["results"], list):
            raise ValueError("Invalid SARIF results")

        driver = run["tool"]["driver"]

        if driver["name"] != "Semgrep OSS":
            raise ValueError("Unexpected scanner")

        if driver["semanticVersion"] != policy["scanner_version"]:
            raise ValueError("Unexpected scanner version")

        invocations = run["invocations"]

        if not isinstance(invocations, list) or not invocations:
            raise ValueError("Missing scanner invocations")

        for invocation in invocations:
            if invocation["executionSuccessful"] is not True:
                raise ValueError("Unsuccessful scanner invocation")

            configuration = invocation.get(
                "toolConfigurationNotifications", []
            )

            if not isinstance(configuration, list) or configuration:
                raise ValueError("Scanner configuration diagnostics")

            notifications = invocation.get(
                "toolExecutionNotifications", []
            )

            if not isinstance(notifications, list):
                raise ValueError("Invalid execution diagnostics")

            for item in notifications:
                kind = item["descriptor"]["id"]
                level = item["level"]
                message = item["message"]["text"]

                if not isinstance(message, str) or not message:
                    raise ValueError("Invalid diagnostic message")

                if kind != "Syntax error" or level != "warning":
                    print(f"REJECTED diagnostic: {kind}")
                    rejected += 1
                    continue

                identity = hashlib.sha256(
                    message.encode("utf-8")
                ).hexdigest()

                observed[identity] += 1

                if observed[identity] > allowed.get(identity, 0):
                    print(f"REJECTED syntax diagnostic: {identity}")
                    rejected += 1

    print("Semgrep exit code:", exit_code)
    print("Syntax warnings:", sum(observed.values()))
    print("Rejected diagnostics:", rejected)

    if exit_code == 3 and not observed:
        raise ValueError("Unexplained Semgrep exit code 3")

    if rejected:
        return 1

    print("Semgrep diagnostics: PASS")
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--exit-code", type=int, required=True)
    args = parser.parse_args()

    try:
        report = json.loads(
            args.report.read_text(encoding="utf-8-sig")
        )
        policy = json.loads(
            args.policy.read_text(encoding="utf-8-sig")
        )
        return validate(report, policy, args.exit_code)

    except (
        OSError, ValueError, KeyError,
        TypeError, AttributeError
    ) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
