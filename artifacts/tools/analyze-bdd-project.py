#!/usr/bin/env python3
"""Read-only Cucumber-JVM inventory for Java/Kotlin Story BDD projects."""
from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Iterable

EXCLUDED_PARTS = {
    ".git", ".gradle", ".idea", ".pi", "build", "target", "node_modules",
    "generated", "generated-sources", "out", "dist", "coverage",
}
STEP_ANNOTATION = re.compile(
    r'@(?:[A-Za-z_$][\w$]*\.)*(Given|When|Then|And|But)\s*\(\s*'
    r'(?:value\s*=\s*)?"((?:\\.|[^"\\])*)"',
    re.MULTILINE,
)
PACKAGE = re.compile(r"(?m)^\s*package\s+([A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)")
CONFIG_PARAMETER = re.compile(
    r"@ConfigurationParameter\s*\(\s*key\s*=\s*(?:GLUE_PROPERTY_NAME|\"cucumber\.glue\")\s*,"
    r"\s*value\s*=\s*\"([^\"]+)\"\s*\)",
    re.DOTALL,
)
CUCUMBER_OPTIONS = re.compile(r"@CucumberOptions\s*\((.*?)\)\s*(?:public\s+)?(?:class|interface|object)", re.DOTALL)
GLUE_ARGUMENT = re.compile(r"\bglue\s*=\s*(?:\{([^}]*)\}|\[([^]]*)\]|\"([^\"]+)\")", re.DOTALL)
QUOTED = re.compile(r'"([^"\\]*(?:\\.[^"\\]*)*)"')
RUNNER_MARKER = re.compile(r"Cucumber(?:Options|\.class|TestEngine)|IncludeEngines\s*\(\s*\"cucumber\"|@Suite")
FEATURE_HEADER = re.compile(r"^\s*(Feature|Ability|Business Need):", re.IGNORECASE)
SCENARIO_HEADER = re.compile(r"^\s*(Scenario(?: Outline)?|Example):\s*(.+?)\s*$", re.IGNORECASE)
STEP_LINE = re.compile(r"^\s*(Given|When|Then|And|But|\*)\s+(.+?)\s*$", re.IGNORECASE)
TAG_LINE = re.compile(r"^\s*@")
EXAMPLES_HEADER = re.compile(r"^\s*Examples?:", re.IGNORECASE)
TABLE_ROW = re.compile(r"^\s*\|.*\|\s*$")
PLACEHOLDER = re.compile(r"\{([A-Za-z][A-Za-z0-9_-]*)\}")


@dataclass(frozen=True)
class StepDefinition:
    keyword: str
    expression: str
    package: str
    path: str
    line: int
    language: str


@dataclass(frozen=True)
class Runner:
    path: str
    package: str
    glueRoots: tuple[str, ...]
    source: str


def ignored(path: Path, root: Path) -> bool:
    try:
        relative = path.relative_to(root)
    except ValueError:
        return True
    return any(part in EXCLUDED_PARTS for part in relative.parts)


def source_files(root: Path) -> Iterable[Path]:
    for suffix in ("*.java", "*.kt"):
        for path in root.rglob(suffix):
            if path.is_file() and not ignored(path, root):
                yield path


def decode_literal(value: str) -> str:
    return value.replace(r'\"', '"').replace(r"\\", "\\")


def package_name(text: str) -> str:
    match = PACKAGE.search(text)
    return match.group(1) if match else ""


def relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def scan_steps(root: Path) -> list[StepDefinition]:
    definitions: list[StepDefinition] = []
    for path in source_files(root):
        content = path.read_text(encoding="utf-8", errors="replace")
        package = package_name(content)
        language = "KOTLIN" if path.suffix == ".kt" else "JAVA"
        for match in STEP_ANNOTATION.finditer(content):
            definitions.append(StepDefinition(
                keyword=match.group(1),
                expression=decode_literal(match.group(2)),
                package=package,
                path=relative(path, root),
                line=content.count("\n", 0, match.start()) + 1,
                language=language,
            ))
    return definitions


def split_glue(value: str) -> list[str]:
    return [item.strip() for item in re.split(r"[,;\s]+", value) if item.strip()]


def scan_runners(root: Path) -> list[Runner]:
    runners: list[Runner] = []
    seen: set[tuple[str, tuple[str, ...]]] = set()
    for path in source_files(root):
        content = path.read_text(encoding="utf-8", errors="replace")
        if not RUNNER_MARKER.search(content):
            continue
        package = package_name(content)
        roots: list[str] = []
        for match in CONFIG_PARAMETER.finditer(content):
            roots.extend(split_glue(match.group(1)))
        for options in CUCUMBER_OPTIONS.finditer(content):
            glue = GLUE_ARGUMENT.search(options.group(1))
            if glue:
                value = next(group for group in glue.groups() if group is not None)
                quoted = [decode_literal(item) for item in QUOTED.findall(value)]
                roots.extend(quoted or split_glue(value))
        if not roots and package:
            roots.append(package)
        roots_tuple = tuple(dict.fromkeys(roots))
        key = (relative(path, root), roots_tuple)
        if key not in seen:
            runners.append(Runner(key[0], package, roots_tuple, "annotation"))
            seen.add(key)

    for properties in root.rglob("*.properties"):
        if ignored(properties, root) or properties.name not in {"junit-platform.properties", "cucumber.properties"}:
            continue
        for line in properties.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip().startswith("cucumber.glue") and "=" in line:
                roots = tuple(split_glue(line.split("=", 1)[1]))
                key = (relative(properties, root), roots)
                if key not in seen:
                    runners.append(Runner(key[0], "", roots, "properties"))
                    seen.add(key)
    return runners


def visible(definition: StepDefinition, runner: Runner) -> bool:
    return any(definition.package == root or definition.package.startswith(root + ".") for root in runner.glueRoots)


def cucumber_expression_regex(expression: str) -> re.Pattern[str] | None:
    try:
        if expression.startswith("^") or expression.endswith("$"):
            return re.compile(expression)
        result: list[str] = ["^"]
        cursor = 0
        substitutions = {
            "int": r"-?\d+", "long": r"-?\d+", "byte": r"-?\d+", "short": r"-?\d+",
            "float": r"-?(?:\d+(?:\.\d+)?|\.\d+)",
            "double": r"-?(?:\d+(?:\.\d+)?|\.\d+)",
            "bigdecimal": r"-?(?:\d+(?:\.\d+)?|\.\d+)",
            "biginteger": r"-?\d+", "word": r"\S+", "string": r'(?:"[^"]*"|\'[^\']*\')',
        }
        for match in PLACEHOLDER.finditer(expression):
            result.append(re.escape(expression[cursor:match.start()]))
            result.append("(?:" + substitutions.get(match.group(1).lower(), r".+") + ")")
            cursor = match.end()
        result.append(re.escape(expression[cursor:]))
        result.append("$")
        return re.compile("".join(result))
    except re.error:
        return None


def matches_step(definition: StepDefinition, text: str) -> bool:
    pattern = cucumber_expression_regex(definition.expression)
    return bool(pattern and pattern.fullmatch(text))


def scenario_slug(name: str) -> str:
    value = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return value or "scenario"


def parse_selected_scenario(feature: Path, scenario_id: str | None) -> dict | None:
    lines = feature.read_text(encoding="utf-8", errors="replace").splitlines()
    pending_tags: list[str] = []
    background_steps: list[str] = []
    current: dict | None = None
    scenarios: list[dict] = []
    current_is_background = False
    in_examples = False
    examples_table_header_seen = False
    example_rows = 0

    def finish_current() -> None:
        nonlocal current, example_rows
        if current is not None:
            current["expandedCaseCount"] = max(1, example_rows)
            scenarios.append(current)
            current = None
            example_rows = 0

    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if TAG_LINE.match(line):
            pending_tags.extend(token for token in stripped.split() if token.startswith("@"))
            continue
        if re.match(r"^\s*Background\s*:", line, re.IGNORECASE):
            finish_current()
            current_is_background = True
            pending_tags.clear()
            continue
        scenario = SCENARIO_HEADER.match(line)
        if scenario:
            finish_current()
            tags = pending_tags
            pending_tags = []
            name = scenario.group(2)
            tag_ids = [tag[1:] for tag in tags]
            requirement_ids = [tag for tag in tag_ids if tag.startswith("REQ-")]
            requirement_id = requirement_ids[0] if requirement_ids else (tag_ids[0] if tag_ids else "UNTAGGED")
            current = {
                "scenarioId": f"{requirement_id}#{scenario_slug(name)}",
                "requirementId": requirement_id,
                "scenarioName": name,
                "line": number,
                "tags": tags,
                "steps": list(background_steps),
                "expandedCaseCount": 1,
            }
            current_is_background = False
            in_examples = False
            examples_table_header_seen = False
            example_rows = 0
            continue
        step = STEP_LINE.match(line)
        if step:
            if current_is_background:
                background_steps.append(step.group(2))
            elif current is not None:
                current["steps"].append(step.group(2))
            in_examples = False
            continue
        if current is not None and EXAMPLES_HEADER.match(line):
            in_examples = True
            examples_table_header_seen = False
            continue
        if current is not None and in_examples and TABLE_ROW.match(line):
            cells = [cell.strip() for cell in stripped.strip("|").split("|")]
            if cells and not all(re.fullmatch(r"[-: ]+", cell or "-") for cell in cells):
                if not examples_table_header_seen:
                    examples_table_header_seen = True
                else:
                    example_rows += 1
            continue
        if stripped and not FEATURE_HEADER.match(line) and not stripped.startswith("#"):
            if in_examples and not TABLE_ROW.match(line):
                in_examples = False
    finish_current()

    if not scenarios:
        return None
    if scenario_id is None:
        return scenarios[0]
    exact = [item for item in scenarios if scenario_id in {item["scenarioId"], item["scenarioName"]}]
    if len(exact) == 1:
        return exact[0]
    tagged = [item for item in scenarios if scenario_id in {tag[1:] for tag in item["tags"]}]
    if len(tagged) > 1:
        choices = ", ".join(item["scenarioId"] for item in tagged)
        raise ValueError(f"scenario identifier {scenario_id!r} is ambiguous; use one of: {choices}")
    return tagged[0] if tagged else None


def definition_ref(definition: StepDefinition) -> dict:
    return {
        "expression": definition.expression,
        "keyword": definition.keyword,
        "package": definition.package,
        "path": definition.path,
        "line": definition.line,
        "language": definition.language,
    }


def analyze(project_root: Path, feature: Path | None, scenario_id: str | None) -> dict:
    definitions = scan_steps(project_root)
    runners = scan_runners(project_root)
    by_expression: dict[str, list[StepDefinition]] = defaultdict(list)
    for definition in definitions:
        by_expression[definition.expression].append(definition)

    duplicate_groups = []
    for expression, group in sorted(by_expression.items()):
        if len(group) > 1:
            duplicate_groups.append({
                "expression": expression,
                "occurrences": len(group),
                "definitions": [definition_ref(item) for item in group],
            })

    runner_ambiguities = []
    for runner in runners:
        effective: dict[str, list[StepDefinition]] = defaultdict(list)
        for definition in definitions:
            if visible(definition, runner):
                effective[definition.expression].append(definition)
        for expression, group in effective.items():
            if len(group) > 1:
                runner_ambiguities.append({
                    "runner": asdict(runner),
                    "expression": expression,
                    "definitions": [definition_ref(item) for item in group],
                })

    selected = None
    if feature is not None:
        selected = parse_selected_scenario(feature, scenario_id)
        if selected is None:
            raise ValueError(f"scenario not found in {feature}: {scenario_id or '<first>'}")
        inventory = []
        counts = defaultdict(int)
        for text in selected["steps"]:
            global_matches = [definition for definition in definitions if matches_step(definition, text)]
            visible_by_runner = [
                (runner, [definition for definition in global_matches if visible(definition, runner)])
                for runner in runners
            ]
            ambiguous = [(runner, matches) for runner, matches in visible_by_runner if len(matches) > 1]
            exact = [(runner, matches[0]) for runner, matches in visible_by_runner if len(matches) == 1]
            if ambiguous:
                classification = "AMBIGUOUS"
            elif exact:
                classification = "EXACT_REUSE"
            elif global_matches:
                classification = "SHARED_REUSE_CANDIDATE"
            else:
                classification = "NEW_REQUIRED"
            counts[classification] += 1
            inventory.append({
                "step": text,
                "classification": classification,
                "matches": [definition_ref(item) for item in global_matches],
                "visibleRunners": [asdict(runner) for runner, _ in exact],
                "ambiguousRunners": [asdict(runner) for runner, _ in ambiguous],
            })
        selected["inventory"] = inventory
        selected["inventoryCounts"] = {
            "exactReuse": counts["EXACT_REUSE"],
            "sharedReuseCandidates": counts["SHARED_REUSE_CANDIDATE"],
            "newRequired": counts["NEW_REQUIRED"],
            "ambiguous": counts["AMBIGUOUS"],
        }
        selected["featurePath"] = relative(feature, project_root)
        selected["featureSha256"] = hashlib.sha256(feature.read_bytes()).hexdigest()

    languages = defaultdict(int)
    for definition in definitions:
        languages[definition.language] += 1
    glue_roots = sorted({root for runner in runners for root in runner.glueRoots})
    return {
        "schemaVersion": "bdd-jvm-project-analysis-v1",
        "projectRoot": ".",
        "summary": {
            "stepDefinitionCount": len(definitions),
            "uniqueExpressionCount": len(by_expression),
            "duplicatedExpressionCount": len(duplicate_groups),
            "duplicateOccurrenceCount": sum(item["occurrences"] for item in duplicate_groups),
            "runnerCount": len(runners),
            "glueRootCount": len(glue_roots),
            "runnerAmbiguityCount": len(runner_ambiguities),
            "javaStepDefinitionCount": languages["JAVA"],
            "kotlinStepDefinitionCount": languages["KOTLIN"],
        },
        "glueRoots": glue_roots,
        "runners": [asdict(runner) for runner in runners],
        "duplicateExpressionGroups": duplicate_groups,
        "runnerAmbiguities": runner_ambiguities,
        "selectedScenario": selected,
        "recommendations": [
            "Reuse compatible effective glue before creating a step definition.",
            "Move stateless/common vocabulary behind explicit shared glue roots and scenario-scoped context.",
            "Resolve every effective-runner ambiguity before implementation.",
            "Do not create a runner or leaf glue package solely to isolate one scenario.",
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, required=True)
    parser.add_argument("--feature", type=Path)
    parser.add_argument("--scenario-id")
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--fail-on-ambiguity", action="store_true")
    args = parser.parse_args()

    root = args.project_root.resolve()
    if not root.is_dir():
        parser.error(f"project root does not exist: {root}")
    feature = args.feature
    if feature is not None:
        feature = feature if feature.is_absolute() else root / feature
        feature = feature.resolve()
        try:
            feature.relative_to(root)
        except ValueError:
            parser.error("feature must stay inside project root")
        if not feature.is_file():
            parser.error(f"feature does not exist: {feature}")

    try:
        report = analyze(root, feature, args.scenario_id)
    except ValueError as error:
        print(f"analyze-bdd-project: FAIL\n- {error}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if args.json_out:
        output = args.json_out if args.json_out.is_absolute() else root / args.json_out
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
        print(f"analyze-bdd-project: PASS\nreport: {relative(output, root)}")
    else:
        sys.stdout.write(rendered)

    selected_ambiguity = bool(report.get("selectedScenario") and report["selectedScenario"]["inventoryCounts"]["ambiguous"])
    if args.fail_on_ambiguity and (report["runnerAmbiguities"] or selected_ambiguity):
        print("analyze-bdd-project: AMBIGUITY", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
