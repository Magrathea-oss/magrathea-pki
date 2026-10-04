#!/usr/bin/env python3
"""Summarize the `partial-acceptance` profile run (ADR 0022).

Reads the Surefire reports that the `*PartialScenario` validation-mode runners produced and
classifies what each runner observed of the `@partial` scenarios in its feature:

  PASSED          the pickle ran green under its declared glue
  FAILED          assertion failure - incomplete support observed as declared
  UNDEFINED       `UndefinedStepException` - no step definition in this glue root, so the runner
                  cannot observe the pickle
  ERROR           runner-level error (glue, Spring context, or fixture)
  FILTERED        every other pickle in the feature, which the `@partial` filter excludes

Because the filter is `@partial`, every non-skipped testcase node in these reports is a `@partial`
pickle; no name-based attribution is required. Cucumber's JSON plugin is written next to the
reports for feature/tag/line detail, but the outcome classification deliberately comes from
Surefire, which carries the failure and error records that the JSON formatter in this Cucumber
version omits.

A pass is NOT a promotion signal. `@partial` stays authoritative until the production path is
exercised: `docs/baselines/BL-PKI-X509-ISSUANCE-ADR0020-20260908-001.md` records scenarios whose
steps were satisfied by glue-side fabrication. Passed and errored observations are listed
separately so they can be reviewed rather than trusted.

Exit code is 0 unless `--fail-on-undefined` is given: the profile exists to observe, not to break
the default build.

Usage:
  mvn -B -P partial-acceptance -pl trust-engine-kms-acceptance-tests,trust-engine-x509-acceptance-tests -am test
  scripts/partial-acceptance-report.py [--fail-on-undefined]
"""

from __future__ import annotations

import glob
import os
import re
import sys
import xml.etree.ElementTree as E

UNDEFINED_TYPES = ("UndefinedStepException",)


def runner_meta() -> dict[str, dict]:
    out = {}
    for path in glob.glob("trust-engine-*-acceptance-tests/src/test/java/**/*PartialScenario.java",
                          recursive=True):
        src = open(path).read()
        module = path.split("/")[0]
        m = re.search(r'FEATURES_PROPERTY_NAME,\s*value\s*=\s*"([^"]+)"', src)
        g = re.search(r'GLUE_PROPERTY_NAME,\s*value\s*=\s*"([^"]+)"', src)
        if not m:
            continue
        out[os.path.basename(path)[:-5]] = {
            "module": module,
            "feature": os.path.normpath(os.path.join(module, m.group(1))),
            "glue": (g.group(1) if g else "?").split(".")[-1],
        }
    return out


def classify(testcase) -> str:
    err = testcase.find("error")
    failure = testcase.find("failure")
    if err is not None:
        typ = (err.get("type") or "") + " " + (err.get("message") or "")
        return "UNDEFINED" if any(t in typ for t in UNDEFINED_TYPES) else "ERROR"
    if failure is not None:
        msg = failure.get("message") or ""
        return "UNDEFINED" if "UndefinedStep" in msg or "is undefined" in msg else "FAILED"
    if testcase.find("skipped") is not None:
        return "FILTERED"
    return "PASSED"


def error_reason(testcase) -> str:
    err = testcase.find("error")
    node = err if err is not None else testcase.find("failure")
    if node is None:
        return ""
    return (node.get("message") or node.get("type") or "").replace("\n", " ")[:110]


def main() -> int:
    args = sys.argv[1:]
    fail_on_undefined = "--fail-on-undefined" in args
    meta = runner_meta()
    reports = sorted(glob.glob(
        "trust-engine-*-acceptance-tests/target/surefire-reports/TEST-*PartialScenario*.xml"))
    if not reports:
        print("no partial-acceptance Surefire reports found; run the profile first:")
        print("  mvn -B -P partial-acceptance -pl trust-engine-kms-acceptance-tests,"
              "trust-engine-x509-acceptance-tests -am test")
        return 0

    rows = []
    reasons: dict[str, list[str]] = {}
    totals = {"PASSED": 0, "FAILED": 0, "UNDEFINED": 0, "ERROR": 0, "FILTERED": 0}
    for path in reports:
        root = E.parse(path).getroot()
        runner = root.get("name", "").split(".")[-1]
        info = meta.get(runner, {"feature": "?", "glue": "?"})
        counts = {k: 0 for k in totals}
        for tc in root.iter("testcase"):
            kind = classify(tc)
            counts[kind] += 1
            totals[kind] += 1
            if kind in ("UNDEFINED", "ERROR", "FAILED"):
                bucket = reasons.setdefault(kind, [])
                reason = error_reason(tc)
                if reason and reason not in bucket:
                    bucket.append(reason)
        rows.append((runner, info, counts))

    print("== partial-acceptance observations (ADR 0022) ==")
    print(f"{'RUNNER':<46} {'PASS':>5} {'FAIL':>5} {'UNDEF':>6} {'ERROR':>6} {'FILTERED':>9}  "
          "FEATURE / GLUE")
    for runner, info, counts in sorted(rows, key=lambda r: (r[1]["feature"], r[0])):
        print(f"{runner:<46} {counts['PASSED']:>5} {counts['FAILED']:>5} {counts['UNDEFINED']:>6} "
              f"{counts['ERROR']:>6} {counts['FILTERED']:>9}  "
              f"{os.path.basename(info['feature'])} / {info['glue']}")
    print(f"{'TOTAL':<46} {totals['PASSED']:>5} {totals['FAILED']:>5} {totals['UNDEFINED']:>6} "
          f"{totals['ERROR']:>6} {totals['FILTERED']:>9}")

    for kind in ("UNDEFINED", "ERROR", "FAILED"):
        print(f"\n== distinct {kind.lower()} causes ==")
        for reason in sorted(reasons.get(kind, []))[:12]:
            print(f"  - {reason}")
        print(f"distinct={len(reasons.get(kind, []))}")

    print("\n== interpretation ==")
    print("UNDEFINED means no existing glue root can execute the @partial pickles: they mix step")
    print("definitions across packages. Registered as D-019. It is an observability gap, not a")
    print("behavior claim.")
    print("PASSED is not a promotion signal. @partial stays authoritative until the production path")
    print("is exercised - see docs/baselines/BL-PKI-X509-ISSUANCE-ADR0020-20260908-001.md on")
    print("glue-side fabrication.")

    return 1 if (fail_on_undefined and totals["UNDEFINED"]) else 0


if __name__ == "__main__":
    sys.exit(main())
