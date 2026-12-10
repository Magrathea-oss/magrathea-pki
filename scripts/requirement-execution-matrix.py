#!/usr/bin/env python3
"""Requirement execution matrix for the magrathea-pki M0 baseline receipt.

Maps every Gherkin scenario declaration to its effective status tag, its
Cucumber runner(s), and the fresh Surefire execution result. Read-only.
"""
import collections
import glob
import os
import re
import xml.etree.ElementTree as E

STATUS = {
    "implemented-and-validated",
    "implemented-not-e2e-validated",
    "partial",
    "config-only",
    "placeholder",
    "absent",
    "not-implemented",
}


def load_runners():
    runners = []
    for path in glob.glob("trust-engine-*/src/test/java/**/*.java", recursive=True):
        src = open(path).read()
        if "@Suite" not in src and "@CucumberOptions" not in src:
            continue
        m = re.search(r'FEATURES_PROPERTY_NAME,\s*value\s*=\s*"([^"]+)"', src)
        tm = re.search(r'FILTER_TAGS_PROPERTY_NAME,\s*value\s*=\s*"([^"]*)"', src)
        co = re.search(r"@CucumberOptions\(([^)]*)\)", src, re.S)
        if co:
            fm = re.search(r'features\s*=\s*"([^"]+)"', co.group(1))
            t2 = re.search(r'tags\s*=\s*"([^"]+)"', co.group(1))
            if fm:
                m = fm
                if t2:
                    tm = t2
        if not m:
            continue
        runners.append(
            {
                "cls": os.path.basename(path)[:-5],
                "module": path.split("/")[0],
                "feature": os.path.normpath(os.path.join(path.split("/")[0], m.group(1))),
                "tags": tm.group(1) if tm else "",
                # ADR 0022: @partial validation-mode runners execute only under the
                # partial-acceptance Maven profile, so they are not part of the default-reactor
                # evidence and must not be counted as dormant runners.
                "profile_only": bool(tm) and tm.group(1).replace(" ", "") == "@partial",
            }
        )
    return runners


def load_results():
    out = {}
    for path in glob.glob("trust-engine-*/target/surefire-reports/TEST-*.xml"):
        root = E.parse(path).getroot()
        cls = root.get("name", "").split(".")[-1]
        cases = list(root.iter("testcase"))
        out[cls] = {
            "exec": sum(1 for c in cases if c.find("skipped") is None),
            "skip": sum(1 for c in cases if c.find("skipped") is not None),
            "total": len(cases),
        }
    return out


def parse_feature(path):
    lines = open(path).read().splitlines()
    feature_tags = set()
    for line in lines:
        s = line.strip()
        if s and not s.startswith("@") and not s.startswith("#"):
            break
        if s.startswith("@"):
            feature_tags |= set(t.lower() for t in re.findall(r"@([\w-]+)", s))
    blocks = []
    rule_tags = set()
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if s.startswith("Rule:"):
            j = i - 1
            rule_tags = set()
            while j >= 0:
                prev = lines[j].strip()
                if prev == "":
                    j -= 1
                    continue
                if prev.startswith("@"):
                    rule_tags |= set(t.lower() for t in re.findall(r"@([\w-]+)", prev))
                    j -= 1
                    continue
                break
            i += 1
            continue
        if s.startswith("Scenario:") or s.startswith("Scenario Outline:"):
            name = s.split(":", 1)[1].strip()
            outline = s.startswith("Scenario Outline")
            j = i - 1
            tg = set()
            while j >= 0:
                prev = lines[j].strip()
                if prev == "":
                    j -= 1
                    continue
                if prev.startswith("@"):
                    tg |= set(t.lower() for t in re.findall(r"@([\w-]+)", prev))
                    j -= 1
                    continue
                break
            cases = 1
            if outline:
                k = i + 1
                rows = 0
                while k < len(lines) and not lines[k].strip().startswith("Examples") \
                        and not lines[k].strip().startswith("Scenario") \
                        and not lines[k].strip().startswith("Rule"):
                    k += 1
                hdr = False
                while k < len(lines):
                    t = lines[k].strip()
                    if t.startswith("Examples"):
                        hdr = False
                        k += 1
                        continue
                    if t.startswith("|"):
                        compact = t.replace(" ", "")
                        if set(compact) <= set("|-"):
                            k += 1
                            continue
                        if not hdr:
                            hdr = True
                            k += 1
                            continue
                        rows += 1
                        k += 1
                        continue
                    if t == "":
                        k += 1
                        continue
                    if t.startswith("Scenario") or t.startswith("Rule"):
                        break
                    k += 1
                cases = max(rows, 1)
            blocks.append(
                {
                    "name": name,
                    "outline": outline,
                    "cases": cases,
                    "tags": tg | feature_tags | rule_tags,
                }
            )
            i += 1
            continue
        i += 1
    return blocks


def expr_tags(expr):
    return [t.lstrip("@").lower() for t in re.findall(r"@[\w-]+", expr)]


def match(expr, tags):
    t = expr_tags(expr)
    if not t:
        return True
    if re.search(r"\band\b", expr.lower()):
        return all(x in tags for x in t)
    return any(x in tags for x in t)


def main():
    all_runners = load_runners()
    profile_only_runners = sorted({r["cls"] for r in all_runners if r.get("profile_only")})
    runners = [r for r in all_runners if not r.get("profile_only")]
    results = load_results()
    features = sorted(glob.glob("features/**/*.feature", recursive=True))
    summary = collections.Counter()
    defects = []
    rows = []
    per_feature = []
    expected_cases = collections.Counter()
    for feat in features:
        rel = os.path.normpath(feat)
        blocks = parse_feature(feat)
        declared_cases = sum(b["cases"] for b in blocks)
        applicable = [r for r in runners if os.path.normpath(r["feature"]) == rel]
        for b in blocks:
            reqs = sorted(t for t in b["tags"] if t.startswith("req-")) or [""]
            status = next((t for t in b["tags"] if t in STATUS), "NO-STATUS-TAG")
            matched = [r for r in applicable if match(r["tags"], b["tags"])]
            for r in matched:
                expected_cases[r["cls"]] += 1
            ran = any(results.get(r["cls"], {}).get("exec", 0) > 0 for r in matched)
            if not applicable:
                case = "NO-RUNNER"
            elif not matched:
                case = "TAG-EXCLUDED"
            elif ran:
                case = "EXECUTED"
            else:
                case = "ALL-SKIPPED"
            summary[(status, case)] += 1
            if status == "implemented-and-validated" and case != "EXECUTED":
                defects.append((rel, b["name"], reqs[0] if reqs else "?", case))
            for req in reqs:
                rows.append(
                    (
                        rel,
                        req,
                        status,
                        case,
                        b["cases"],
                        ",".join(r["cls"] for r in matched)[:60],
                    )
                )
        per_feature.append((rel, len(blocks), declared_cases, len(applicable)))

    print("== per-feature inventory ==")
    print(f"{'FEATURE':<52} {'scenarios':>10} {'cases':>7} {'runners':>8}")
    for rel, n, c, rn in per_feature:
        print(f"{rel:<52} {n:>10} {c:>7} {rn:>8}")
    print(f"{'TOTAL':<52} {sum(x[1] for x in per_feature):>10} {sum(x[2] for x in per_feature):>7}")

    unique_requirement_ids = {row[1] for row in rows if row[1]}
    requirement_case_mappings = sum(row[4] for row in rows if row[1])
    print("\n== requirement-source totals ==")
    print(f"feature files={len(features)} unique requirement IDs={len(unique_requirement_ids)} "
          f"scenario definitions={sum(item[1] for item in per_feature)} "
          f"expanded cases={sum(item[2] for item in per_feature)} "
          f"requirement-scenario mappings={sum(1 for row in rows if row[1])} "
          f"requirement-case mappings={requirement_case_mappings}")

    print("\n== summary: declared status vs execution ==")
    print(f"{'STATUS':<28} {'EXECUTION':<14} count")
    for k, v in sorted(summary.items()):
        print(f"{k[0]:<28} {k[1]:<14} {v}")

    print("\n== runner detail ==")
    print(f"{'RUNNER':<52} {'exec':>5} {'skip':>6} {'total':>6} {'matched':>8}  FEATURE / TAGS")
    for r in sorted(runners, key=lambda x: x["cls"]):
        got = results.get(r["cls"], {"exec": 0, "skip": 0, "total": 0})
        exp = expected_cases.get(r["cls"], 0)
        print(
            f"{r['cls']:<52} {got['exec']:>5} {got['skip']:>6} {got['total']:>6} {exp:>8}  "
            f"{os.path.basename(r['feature'])} / {r['tags'][:34]}"
        )

    print("\n== defects: @implemented-and-validated without executed evidence ==")
    for d in defects:
        print(d)
    print(f"count={len(defects)}")

    # A runner class that compiles but never executes is invisible unless the Surefire report is
    # checked explicitly. Baseline defect D-003: seven @Suite runners produced no report because the
    # module's include pattern matched only one naming form.
    print("\n== defects: dormant runner classes (declared @Suite, no Surefire report) ==")
    dormant = sorted({r["cls"] for r in runners if r["cls"] not in results})
    for c in dormant:
        print(f"  {c}")
    print(f"count={len(dormant)}")
    print(f"profile-only @partial validation-mode runners (ADR 0022, executed under "
          f"-P partial-acceptance): {len(profile_only_runners)}")
    for c in profile_only_runners:
        print(f"  {c}")

    print("\n== scenario requirement mappings (multi-tagged scenarios appear once per ID) ==")
    for r in rows:
        print(f"{r[0]:<46} {r[1][:32]:<33} {r[2]:<27} {r[3]:<13} cases={r[4]:<3} {r[5]}")


if __name__ == "__main__":
    main()
