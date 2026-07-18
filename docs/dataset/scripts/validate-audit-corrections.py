#!/usr/bin/env python3
"""Validate dataset audit corrections without requiring machine-local trajectories.

Pass --sealed-traces to additionally resolve trajectory:// references from
MULTI_AGENT_TRAJECTORY_DIR (default: ~/.pi/agent/trajectories), verify their
hashes/sizes/seals, and validate assistant/tool start/end pairing.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
DATASET = ROOT / "docs/dataset"
TRAJECTORY_ROOT = Path(os.environ.get("MULTI_AGENT_TRAJECTORY_DIR", Path.home() / ".pi/agent/trajectories"))
failures: list[str] = []


def require(condition: bool, message: str) -> None:
    if not condition:
        failures.append(message)


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        failures.append(f"cannot load {path.relative_to(ROOT)}: {exc}")
        return {}


_EXIT_CODE_TERMINAL = re.compile(r"(?:^|\n)Command exited with code ([0-9]+)\s*$")


def raw_exit_code_contradictions(episode: dict) -> list[dict]:
    """Find structured raw exit codes that disagree with exact terminal output."""
    contradictions = []
    for index, event in enumerate(episode.get("rawObservableEvents", [])):
        result = event.get("result")
        if not isinstance(result, str):
            continue
        match = _EXIT_CODE_TERMINAL.search(result)
        if not match:
            continue
        sealed_exit_code = int(match.group(1))
        if event.get("exitCode") != sealed_exit_code:
            contradictions.append({
                "jsonPointer": f"/rawObservableEvents/{index}/exitCode",
                "sourceSequence": event.get("sequence"),
                "recordedExitCode": event.get("exitCode"),
                "sealedExitCode": sealed_exit_code,
                "exactTerminalLine": f"Command exited with code {sealed_exit_code}",
                "resultSha256": hashlib.sha256(result.encode("utf-8")).hexdigest(),
                "resultByteSize": len(result.encode("utf-8")),
            })
    return contradictions


def local_ref(ref: dict, owner: str) -> None:
    raw = ref.get("path")
    require(isinstance(raw, str) and raw.startswith("docs/dataset/"), f"{owner}: invalid local path {raw!r}")
    if not isinstance(raw, str):
        return
    path = ROOT / raw
    require(path.is_file(), f"{owner}: missing {raw}")
    if path.is_file():
        require(ref.get("sha256") == digest(path), f"{owner}: SHA-256 mismatch {raw}")
        require(ref.get("byteSize") == path.stat().st_size, f"{owner}: size mismatch {raw}")


def trace_ref(ref: dict, owner: str, audit: bool) -> Path | None:
    raw = ref.get("path")
    require(isinstance(raw, str) and raw.startswith("trajectory://"), f"{owner}: non-portable trace URI {raw!r}")
    require(isinstance(ref.get("sha256"), str) and len(ref["sha256"]) == 64, f"{owner}: missing trace SHA-256")
    require(isinstance(ref.get("byteSize"), int) and ref["byteSize"] > 0, f"{owner}: missing trace size")
    if not audit or not isinstance(raw, str) or not raw.startswith("trajectory://"):
        return None
    path = TRAJECTORY_ROOT / raw.removeprefix("trajectory://")
    require(path.is_file(), f"{owner}: unavailable trace {raw}")
    if path.is_file():
        require(digest(path) == ref.get("sha256"), f"{owner}: trace SHA-256 mismatch {raw}")
        require(path.stat().st_size == ref.get("byteSize"), f"{owner}: trace size mismatch {raw}")
        return path
    return None


def audit_event_chain(events_path: Path, seal: dict, owner: str) -> None:
    previous = "0" * 64
    count = 0
    for number, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            envelope = json.loads(line)
        except json.JSONDecodeError as exc:
            failures.append(f"{owner}: invalid event line {number}: {exc}")
            continue
        require(envelope.get("sequence") == number - 1, f"{owner}: non-canonical sequence at line {number}")
        require(envelope.get("previousHash") == previous, f"{owner}: previous-hash mismatch at line {number}")
        canonical = {key: value for key, value in envelope.items() if key != "hash"}
        calculated = hashlib.sha256(
            json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        require(envelope.get("hash") == calculated, f"{owner}: event-hash mismatch at line {number}")
        previous = envelope.get("hash", "")
        count = number
    require(count == seal.get("eventCount"), f"{owner}: event-count mismatch")
    require(previous == seal.get("finalEventHash"), f"{owner}: final-event-hash mismatch")


def runtime_tool_registry_fingerprint(events_path: Path, owner: str) -> str | None:
    """Read the authoritative fingerprint from the first sealed runtime-metadata event.

    A harness extension diagnostic may precede ``multi_agent_trace_metadata`` on stderr,
    so event sequence 0 is not universally the metadata envelope.
    """
    try:
        lines = events_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        failures.append(f"{owner}: cannot read runtime metadata: {exc}")
        return None
    for number, line in enumerate(lines, 1):
        try:
            envelope = json.loads(line)
            event = envelope.get("event", {})
        except (json.JSONDecodeError, TypeError):
            continue
        if event.get("type") != "process_stderr":
            continue
        for stderr_line in event.get("text", "").splitlines():
            try:
                runtime_metadata = json.loads(stderr_line)
            except (json.JSONDecodeError, TypeError):
                continue
            if runtime_metadata.get("type") != "multi_agent_trace_metadata":
                continue
            fingerprint = runtime_metadata.get("toolRegistryFingerprint")
            require(isinstance(fingerprint, str) and len(fingerprint) == 64,
                    f"{owner}: runtime tool-registry fingerprint missing at event line {number}")
            return fingerprint if isinstance(fingerprint, str) else None
    failures.append(f"{owner}: sealed multi_agent_trace_metadata event not found")
    return None


def audit_event_pairs(events_path: Path, owner: str, allowed_unstarted_assistant_calls: int = 0) -> tuple[int, int, int]:
    starts: dict[str, dict] = {}
    ends: dict[str, dict] = {}
    assistant_calls: dict[str, dict] = {}
    for number, line in enumerate(events_path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            event = json.loads(line).get("event", {})
        except json.JSONDecodeError as exc:
            failures.append(f"{owner}: invalid event line {number}: {exc}")
            continue
        kind = event.get("type")
        call_id = event.get("toolCallId")
        if kind == "tool_execution_start" and call_id:
            require(call_id not in starts, f"{owner}: duplicate tool start {call_id}")
            starts[call_id] = event
        elif kind == "tool_execution_end" and call_id:
            require(call_id not in ends, f"{owner}: duplicate tool end {call_id}")
            ends[call_id] = event
        if kind in {"message_end", "turn_end"}:
            message = event.get("message", {})
            if message.get("role") == "assistant":
                for item in message.get("content", []):
                    if item.get("type") == "toolCall" and item.get("id"):
                        assistant_calls[item["id"]] = item
    require(set(starts) == set(ends), f"{owner}: assistant/start/end tool IDs differ (start/end)")
    if allowed_unstarted_assistant_calls:
        require(set(starts) <= set(assistant_calls), f"{owner}: started tool lacks assistant call")
        require(len(set(assistant_calls) - set(starts)) == allowed_unstarted_assistant_calls,
                f"{owner}: unexpected unstarted assistant tool-call count")
    else:
        require(set(starts) == set(assistant_calls), f"{owner}: assistant/start/end tool IDs differ (assistant/start)")
    for call_id in set(starts) & set(ends):
        require(starts[call_id].get("toolName") == ends[call_id].get("toolName"), f"{owner}: tool name mismatch {call_id}")
    return len(assistant_calls), len(starts), len(ends)


def has_sft_tool_structure(view: dict) -> bool:
    """Require linked structured calls/observations and explicit patch + RED/GREEN actions."""
    messages = view.get("messages", [])
    call_ids: set[str] = set()
    observations: set[str] = set()
    searchable = json.dumps(messages).lower()
    for message in messages:
        if message.get("role") == "assistant":
            for call in message.get("tool_calls", []):
                fn = call.get("function", {})
                try:
                    json.loads(fn.get("arguments", ""))
                except (TypeError, json.JSONDecodeError):
                    return False
                if not call.get("id") or not fn.get("name"):
                    return False
                call_ids.add(call["id"])
        elif message.get("role") == "tool":
            if not message.get("tool_call_id"):
                return False
            observations.add(message["tool_call_id"])
    return bool(call_ids) and call_ids == observations and "red" in searchable and "green" in searchable and ("patch" in searchable or '"name": "edit"' in searchable)


def validate_quarantined_sft_view(path: Path) -> None:
    view = load(path)
    require(view.get("curationStatus") == "QUARANTINED", f"{path.name}: quarantined SFT view status mismatch")
    require(view.get("quarantine", {}).get("promotionBlocked") is True, f"{path.name}: SFT promotion not blocked")
    allowed_blocking_dispositions = {
        "NEEDS_HUMAN_REVIEW",
        "NEEDS_INDEPENDENT_CURATOR_REVIEW",
        "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW",
    }
    require(view.get("quarantine", {}).get("disposition") in allowed_blocking_dispositions,
            f"{path.name}: blocking review disposition missing")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sealed-traces", action="store_true", help="resolve and audit external sealed trajectories")
    args = parser.parse_args()

    entries = [json.loads(line) for line in (DATASET / "manifest.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    by_id = {entry.get("episodeId") or entry.get("incidentId"): entry for entry in entries}

    active_views = sorted((DATASET / "curated/sft-candidates").glob("*.json"))
    for path in active_views:
        require(has_sft_tool_structure(load(path)), f"{path.name}: active SFT view lacks faithful structured tool/observation/patch/RED/GREEN evidence")
    require(not active_views, "active SFT candidate directory must remain empty until independent re-derivation review")
    promoted_views = sorted((DATASET / "curated/sft").glob("*.json"))
    expected_promoted = [
        DATASET / "curated/sft/0020-pending-audit-lifecycle-identity.json",
        DATASET / "curated/sft/0021-key-lifecycle-cryptographic-usability.json",
        DATASET / "curated/sft/0022-key-lifecycle-audit-backed-activation.json",
        DATASET / "curated/sft/0023-key-metadata-audit-backed-activation.json",
        DATASET / "curated/sft/0024-disabled-lifecycle-vocabulary.json",
        DATASET / "curated/sft/0025-operator-disable-transition.json",
        DATASET / "curated/sft/0026-keymetadata-operator-disable.json",
        DATASET / "curated/sft/0027-destruction-lifecycle-vocabulary.json",
        DATASET / "curated/sft/0028-begin-terminal-destruction.json",
        DATASET / "curated/sft/0029-complete-terminal-destruction.json",
        DATASET / "curated/sft/0030-keymetadata-begin-terminal-destruction.json",
        DATASET / "curated/sft/0031-keymetadata-complete-terminal-destruction.json",
        DATASET / "curated/sft/0032-destruction-operation-id-opaque-token.json",
        DATASET / "curated/sft/0033-keymetadata-permits-content-signing.json",
        DATASET / "curated/sft/0034-sha256-prehashed-digest.json",
        DATASET / "curated/sft/0035-signing-operation-id-canonical-base64url.json",
        DATASET / "curated/sft/0036-signing-operation-kind-sign-content.json",
        DATASET / "curated/sft/0037-signing-request-fingerprint-opaque-32-byte.json",
        DATASET / "curated/sft/0038-signing-scheme-stable-vocabulary.json",
        DATASET / "curated/sft/0039-signing-request-binding-exact-identity.json",
        DATASET / "curated/sft/0040-signing-terminal-outcome-stable-vocabulary.json",
        DATASET / "curated/sft/0041-signing-success-result-exact-p256-der.json",
        DATASET / "curated/sft/0042-signing-failure-result-code-only.json",
        DATASET / "curated/sft/0043-signing-uncertain-result-code-only.json",
        DATASET / "curated/sft/0044-signing-terminal-result-closed-union.json",
        DATASET / "curated/sft/0045-signing-operation-state-release-gate.json",
        DATASET / "curated/sft/0046-signing-request-binding-relation.json",
        DATASET / "curated/sft/0047-signing-audit-event-id.json",
        DATASET / "curated/sft/0048-signing-audit-event-type.json",
        DATASET / "curated/sft/0049-signing-operation-kind-sign-prehashed.json",
        DATASET / "curated/sft/0050-policy-id-canonical-base64url.messages.json",
        DATASET / "curated/sft/0051-policy-version-canonical-unsigned-decimal.messages.json",
        DATASET / "curated/sft/0052-policy-rule-id-canonical-base64url.messages.json",
        DATASET / "curated/sft/0053-policy-evaluation-id-canonical-base64url.messages.json",
        DATASET / "curated/sft/0054-policy-operation-effect-closed-vocabulary.messages.json",
        DATASET / "curated/sft/0055-policy-rule-typed-immutable.messages.json",
        DATASET / "curated/sft/0056-policy-snapshot-bounded-immutable.messages.json",
        DATASET / "curated/sft/0057-policy-decision-immutable-distinct-effect.messages.json",
        DATASET / "curated/sft/0058-policy-evaluator-deterministic-composition.messages.json",
        DATASET / "curated/sft/0059-key-handle-utf8-byte-bound.messages.json",
        DATASET / "curated/sft/0060-policy-denial-event-canonical-secret-minimized.messages.json",
        DATASET / "curated/sft/0061-policy-denial-event-strict-malformed-utf16-rejection.messages.json",
        DATASET / "curated/sft/0062-key-handle-strict-malformed-utf16-rejection.messages.json",
        DATASET / "curated/sft/0063-closed-adr0013-aes-vocabulary.messages.json",
        DATASET / "curated/sft/0064-keymetadata-aes-compatibility-eligibility.messages.json",
        DATASET / "curated/sft/0065-nonce-fixed-field-immutable-eight-byte.messages.json",
        DATASET / "curated/sft/0066-nonce-high-water-reservation.messages.json",
        DATASET / "curated/sft/0067-magraead-v1-envelope.messages.json",
        DATASET / "curated/sft/0068-aes-key-use-audit-event.messages.json",
        DATASET / "curated/sft/0069-aes-operation-failure-code-vocabulary.messages.json",
        DATASET / "curated/sft/0070-keymetadata-empty-usages-least-capability.messages.json",
        DATASET / "curated/sft/0071-magnonce-authority-canonical-encoding.messages.json",
        DATASET / "curated/sft/0072-magnonce-authority-strict-parsing.messages.json",
        DATASET / "curated/sft/0073-magnonce-directory-basename.messages.json",
        DATASET / "curated/sft/0074-magnonce-authority-state-basename.messages.json",
        DATASET / "curated/sft/0075-magnonce-open-reservation-transition.messages.json",
    ]
    require(promoted_views == expected_promoted, f"expected only episodes 0020 through 0075 as CURATED_SFT, found {[path.name for path in promoted_views]}")
    for path in promoted_views:
        require(has_sft_tool_structure(load(path)), f"{path.name}: promoted SFT lacks faithful structured tool/observation/patch/RED/GREEN evidence")
    quarantined_views = sorted((DATASET / "curated/quarantine").glob("*.json"))
    reduced_0061_quarantine = DATASET / (
        "curated/quarantine/0061-policy-denial-event-strict-malformed-utf16-rejection."
        "reduced-a464a332.messages.json"
    )
    chronology_0066_quarantine = DATASET / (
        "curated/quarantine/0066-nonce-high-water-reservation."
        "chronology-a3b043d7.messages.json"
    )
    minimized_0072_quarantine = DATASET / (
        "curated/quarantine/0072-magnonce-authority-strict-parsing."
        "minimized-6cb92688.messages.json"
    )
    minimized_0073_quarantine = DATASET / (
        "curated/quarantine/0073-magnonce-directory-basename."
        "minimized-f89ec0bc.messages.json"
    )
    minimized_0074_quarantine = DATASET / (
        "curated/quarantine/0074-magnonce-authority-state-basename."
        "minimized-656b2558.messages.json"
    )
    correction_quarantined_views = {
        reduced_0061_quarantine, chronology_0066_quarantine,
        minimized_0072_quarantine, minimized_0073_quarantine,
        minimized_0074_quarantine}
    original_quarantined_views = [path for path in quarantined_views
                                  if path not in correction_quarantined_views]
    expected_original_quarantined = len(list((DATASET / "raw/v2").glob("*.json")))
    require(len(original_quarantined_views) == expected_original_quarantined,
            f"expected {expected_original_quarantined} original per-episode quarantine views, "
            f"found {len(original_quarantined_views)}")
    require(correction_quarantined_views <= set(quarantined_views) and
            len(quarantined_views) == expected_original_quarantined + 5,
            "expected exactly five additional episode 0061/0066/0072/0073/0074 correction candidates")
    for path in original_quarantined_views:
        validate_quarantined_sft_view(path)
    for path in correction_quarantined_views:
        validate_quarantined_sft_view(path)

    require(not list((DATASET / "rl/v1/sidecars").glob("*.json")), "active RL sidecar directory must be empty")
    rl_quarantine = sorted((DATASET / "rl/v1/quarantine").glob("*.json"))
    require(len(rl_quarantine) == 2, f"expected two quarantined RL sidecars, found {len(rl_quarantine)}")
    for path in rl_quarantine:
        sidecar = load(path)
        require(sidecar.get("admission", {}).get("status") == "QUARANTINED", f"{path.name}: RL admission not quarantined")
        snapshots = [step.get("state", {}).get("snapshot", {}).get("path") for step in sidecar.get("steps", [])]
        observations = [step.get("observation", {}).get("artifact", {}).get("path") for step in sidecar.get("steps", [])]
        shared = {value for value in snapshots if value and snapshots.count(value) > 1}
        leaked = any(value in shared for value in observations)
        require(leaked, f"{path.name}: quarantine reason lacks reproducible shared-boundaries leakage")
        require("future" in sidecar.get("admission", {}).get("reason", "").lower(), f"{path.name}: quarantine reason must identify future-state leakage")

    raw = {load(path).get("episodeId"): load(path) for path in sorted((DATASET / "raw/v2").glob("*.json"))}
    for episode_id, episode in raw.items():
        entry = by_id.get(episode_id, {})
        promoted = episode_id in {
            "0020-pending-audit-lifecycle-identity",
            "0021-key-lifecycle-cryptographic-usability",
            "0022-key-lifecycle-audit-backed-activation",
            "0023-key-metadata-audit-backed-activation",
            "0024-disabled-lifecycle-vocabulary",
            "0025-operator-disable-transition",
            "0026-keymetadata-operator-disable",
            "0027-destruction-lifecycle-vocabulary",
            "0028-begin-terminal-destruction",
            "0029-complete-terminal-destruction",
            "0030-keymetadata-begin-terminal-destruction",
            "0031-keymetadata-complete-terminal-destruction",
            "0032-destruction-operation-id-opaque-token",
            "0033-keymetadata-permits-content-signing",
            "0034-sha256-prehashed-digest",
            "0035-signing-operation-id-canonical-base64url",
            "0036-signing-operation-kind-sign-content",
            "0037-signing-request-fingerprint-opaque-32-byte",
            "0038-signing-scheme-stable-vocabulary",
            "0039-signing-request-binding-exact-identity",
            "0040-signing-terminal-outcome-stable-vocabulary",
            "0041-signing-success-result-exact-p256-der",
            "0042-signing-failure-result-code-only",
            "0043-signing-uncertain-result-code-only",
            "0044-signing-terminal-result-closed-union",
            "0045-signing-operation-state-release-gate",
            "0046-signing-request-binding-relation",
            "0047-signing-audit-event-id",
            "0048-signing-audit-event-type",
            "0049-signing-operation-kind-sign-prehashed",
            "0050-policy-id-canonical-base64url",
            "0051-policy-version-canonical-unsigned-decimal",
            "0052-policy-rule-id-canonical-base64url",
            "0053-policy-evaluation-id-canonical-base64url",
            "0054-policy-operation-effect-closed-vocabulary",
            "0055-policy-rule-typed-immutable",
            "0056-policy-snapshot-bounded-immutable",
            "0057-policy-decision-immutable-distinct-effect",
            "0058-policy-evaluator-deterministic-composition",
            "0059-key-handle-utf8-byte-bound",
            "0060-policy-denial-event-canonical-secret-minimized",
            "0061-policy-denial-event-strict-malformed-utf16-rejection",
            "0062-key-handle-strict-malformed-utf16-rejection",
            "0063-closed-adr0013-aes-vocabulary",
            "0064-keymetadata-aes-compatibility-eligibility",
            "0065-nonce-fixed-field-immutable-eight-byte",
            "0066-nonce-high-water-reservation",
            "0067-magraead-v1-envelope",
            "0068-aes-key-use-audit-event",
            "0069-aes-operation-failure-code-vocabulary",
            "0070-keymetadata-empty-usages-least-capability",
            "0071-magnonce-authority-canonical-encoding",
            "0072-magnonce-authority-strict-parsing",
            "0073-magnonce-directory-basename",
        }
        expected_status = "CURATED_SFT" if promoted else "BEHAVIOR_VERIFIED"
        require(entry.get("effectiveCurationStatus") == expected_status, f"{episode_id}: effective curation status mismatch")
        require(entry.get("promotionBlocked") is (not promoted), f"{episode_id}: promotion block mismatch")
        allowed_sft_statuses = {"APPROVED"} if promoted else {"NEEDS_HUMAN_REVIEW", "NOT_ELIGIBLE_CURRENTLY"}
        require(entry.get("sftEligibility", {}).get("status") in allowed_sft_statuses, f"{episode_id}: SFT eligibility mismatch")
        derived_ref = entry.get("derivedSftView", {})
        expected_derived_status = (
            "CURATED_SFT" if promoted else
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW"
            if episode_id in {"0066-nonce-high-water-reservation",
                              "0073-magnonce-directory-basename"} else
            "QUARANTINED"
        )
        require(derived_ref.get("status") == expected_derived_status, f"{episode_id}: manifest SFT view status mismatch")
        local_ref(derived_ref, f"{episode_id} derived SFT view")
        rl_ref = entry.get("rlSidecar", {})
        if rl_ref.get("path"):
            local_ref(rl_ref, f"{episode_id} RL sidecar")
            require(rl_ref.get("status") == "QUARANTINED", f"{episode_id}: referenced RL sidecar is not quarantined")
        family = entry.get("continuationFamily")
        child_families = {item.get("continuationId") for item in raw.values() if item.get("parentEpisodeId") == episode_id and item.get("continuationId")}
        expected_families = child_families or {episode.get("continuationId") or episode_id}
        require(family in expected_families, f"{episode_id}: continuation-family mismatch")
        parent = episode.get("parentEpisodeId")
        if parent:
            require(parent in raw, f"{episode_id}: missing parent {parent}")
            require(by_id.get(parent, {}).get("continuationFamily") == family, f"{episode_id}: parent outside continuation family")
        correction = entry.get("requirementReferenceCorrection", {})
        for requirement_id in correction.get("canonicalRequirementIds", []):
            require(not requirement_id.endswith("-PARTIAL"), f"{episode_id}: invented -PARTIAL requirement remains canonical")
        if any(value.endswith("-PARTIAL") for value in episode.get("task", {}).get("requirementIds", [])):
            require(correction.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE", f"{episode_id}: partial coverage correction missing")

        # Local patch/artifact references must agree exactly wherever repeated.
        refs: dict[str, set[tuple[str, int]]] = {}
        all_refs = episode.get("artifacts", []) + episode.get("patches", []) + episode.get("verification", {}).get("evidence", [])
        for ref in all_refs:
            local_ref(ref, episode_id)
            refs.setdefault(ref.get("path", ""), set()).add((ref.get("sha256"), ref.get("byteSize")))
        for path, values in refs.items():
            require(len(values) == 1, f"{episode_id}: cross-reference hash/size disagreement for {path}")

    incident = load(DATASET / "incidents/incident-0002-javaspec-boolean-record-component-generation.json")
    evidence = incident.get("evidence", {})
    require(incident.get("admission", {}).get("decision") == "QUARANTINED", "incident-0002 must be quarantined")
    require(evidence.get("generatedFilesRemoved") is False, "incident-0002 must not claim generated files were removed")
    require(evidence.get("headAndTreeUnchanged") is True, "incident-0002 commit/tree fact must be retained")
    require(evidence.get("finalWorktreeClean") is False, "incident-0002 final worktree must be dirty")
    require(len(evidence.get("changedFiles", [])) == 3, "incident-0002 must list three final untracked slice files")

    incident_0005_id = "incident-0005-terminal-destruction-source-state-conflict"
    incident_0005 = load(DATASET / f"incidents/{incident_0005_id}.json")
    incident_0005_entry = by_id.get(incident_0005_id, {})
    local_ref(incident_0005_entry, "incident-0005 record")
    require(incident_0005.get("termination", {}).get("type") == "DOMAIN_MODEL_INCONSISTENCY",
            "incident-0005 termination mismatch")
    require(incident_0005.get("admission", {}).get("decision") == "ACCEPTED_INCIDENT",
            "incident-0005 must be accepted as incident-only evidence")
    require(incident_0005.get("admission", {}).get("datasetWriterStatus") == "INCIDENT_ONLY",
            "incident-0005 dataset-writer status mismatch")
    require(incident_0005.get("admission", {}).get("trainingEligibility") is False,
            "incident-0005 must not be training eligible")
    require(incident_0005.get("evidence", {}).get("baselineOutcome") == "NOT_RUN_ADMISSION_STOP",
            "incident-0005 must retain the pre-baseline stop boundary")
    require(incident_0005.get("evidence", {}).get("changedFiles") == [],
            "incident-0005 must not contain implementation changes")
    require(incident_0005.get("derivedOutputs") == {
        "numberedBehaviorEpisode": "NOT_EMITTED",
        "sft": "NOT_EMITTED",
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }, "incident-0005 emitted an unauthorized derived output")
    expected_incident_0005_partition = [
        "0020-pending-audit-lifecycle-identity",
        "0021-key-lifecycle-cryptographic-usability",
        "0022-key-lifecycle-audit-backed-activation",
        "0024-disabled-lifecycle-vocabulary",
        "0025-operator-disable-transition",
        "0027-destruction-lifecycle-vocabulary",
        "0028-begin-terminal-destruction",
    ]
    require(incident_0005_entry.get("partitionFamily") == "kms-key-lifecycle-state",
            "incident-0005 correction partition mismatch")
    require(incident_0005_entry.get("coPartitionWith") == expected_incident_0005_partition,
            "incident-0005 co-partition constraint mismatch")
    require(incident_0005_entry.get("independentCurationRelationship", {}).get("trainingEligibility") is False,
            "incident-0005 curation relationship must remain non-training")
    for artifact_ref in incident_0005.get("artifacts", []):
        local_ref(artifact_ref, "incident-0005 artifact")

    required_trace_ids = [f"{number:04d}" for number in range(1, 12)] + [
        "incident-0001",
        "incident-0002",
        "incident-0003",
        "incident-0005",
    ]
    for prefix in required_trace_ids:
        matches = [entry for key, entry in by_id.items() if key and key.startswith(prefix)]
        require(len(matches) == 1, f"{prefix}: expected one manifest entry")
        if not matches:
            continue
        entry = matches[0]
        trace = entry.get("sealedTraceArtifacts", {})
        resolved = {name: trace_ref(trace.get(name, {}), entry.get("path", prefix), args.sealed_traces) for name in ("events", "metadata", "seal")}
        if args.sealed_traces and all(resolved.values()):
            seal = load(resolved["seal"])
            require(seal.get("complete") is True, f"{prefix}: seal incomplete")
            require(seal.get("eventsSha256") == trace["events"].get("sha256"), f"{prefix}: seal/events digest mismatch")
            require(seal.get("metadataSha256") == trace["metadata"].get("sha256"), f"{prefix}: seal/metadata digest mismatch")
            counts = audit_event_pairs(resolved["events"], prefix)
            if prefix == "0005":
                require(counts == (45, 45, 45), f"episode 0005 tool proof is not 45/45/45: {counts}")
            if prefix == "incident-0005":
                audit_event_chain(resolved["events"], seal, prefix)
                require(seal.get("exitCode") == 0, "incident-0005 sealed process did not exit successfully")
                require(counts == (17, 17, 17), f"incident-0005 tool proof is not 17/17/17: {counts}")

    correction = load(DATASET / "artifacts/0005-public-key-algorithm-explicit-wire-token/tool-pair-correction.json")
    require(correction.get("assistantToolCalls") == correction.get("toolExecutionStarts") == correction.get("toolExecutionEnds") == 45,
            "episode 0005 local correction must report direct 45/45/45 proof")

    # Episode 0020 promotion is an overlay: preserve the reviewed quarantined bytes,
    # copy them exactly to the final SFT path, and retain independent curator provenance.
    promoted = DATASET / "curated/sft/0020-pending-audit-lifecycle-identity.json"
    reviewed = DATASET / "curated/quarantine/0020-pending-audit-lifecycle-identity.json"
    expected_sft_hash = "7cbc805e4dca57e12d39df8dbdc6b29f3464cbbbdd605e8826c7f7125741d065"
    require(promoted.is_file() and reviewed.is_file(), "episode 0020 promoted/reviewed artifact missing")
    if promoted.is_file() and reviewed.is_file():
        require(promoted.read_bytes() == reviewed.read_bytes(), "episode 0020 export differs from byte-reviewed artifact")
        require(digest(promoted) == expected_sft_hash, "episode 0020 promoted SFT hash differs from curator-approved hash")
    review = load(DATASET / "artifacts/final-curation/0020-independent-review.json")
    require(review.get("decision") == "CURATED_SFT", "episode 0020 independent review decision mismatch")
    require(review.get("curatorProvenance", {}).get("decisionTraceId") == "343fad50-4b16-49ec-b7a5-757f996a66e9",
            "episode 0020 curator trace provenance mismatch")
    require(review.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "79592234b39939f37d64c99c68061b80cfb8d706",
            "episode 0020 reviewed commit mismatch")
    require(review.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0020 partition family mismatch")
    require(review.get("approvedExport", {}).get("sha256") == expected_sft_hash, "episode 0020 review approved hash mismatch")
    require(not review.get("blockingFindings"), "episode 0020 review contains blocking findings")
    curator_trace = review.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator = {name: trace_ref(curator_trace.get(name, {}), "episode 0020 curator approval", args.sealed_traces)
                        for name in ("events", "metadata", "seal")}
    if args.sealed_traces and all(resolved_curator.values()):
        curator_seal = load(resolved_curator["seal"])
        require(curator_seal.get("complete") is True and curator_seal.get("exitCode") == 0,
                "episode 0020 curator trace seal is incomplete or failed")
        require(curator_seal.get("eventsSha256") == curator_trace["events"].get("sha256"),
                "episode 0020 curator seal/events digest mismatch")
        require(curator_seal.get("metadataSha256") == curator_trace["metadata"].get("sha256"),
                "episode 0020 curator seal/metadata digest mismatch")

    # Episode 0021 was independently reviewed at dataset commit 6e50265.
    promoted_0021 = DATASET / "curated/sft/0021-key-lifecycle-cryptographic-usability.json"
    reviewed_0021 = DATASET / "curated/quarantine/0021-key-lifecycle-cryptographic-usability.json"
    expected_sft_hash_0021 = "7909998065e36cb35a53f1f40cd8fba4409b787c4f840c5ca0b7c4e8d963e85e"
    require(promoted_0021.is_file() and reviewed_0021.is_file(), "episode 0021 promoted/reviewed artifact missing")
    if promoted_0021.is_file() and reviewed_0021.is_file():
        require(promoted_0021.read_bytes() == reviewed_0021.read_bytes(), "episode 0021 export differs from byte-reviewed artifact")
        require(digest(promoted_0021) == expected_sft_hash_0021, "episode 0021 promoted SFT hash differs from curator-approved hash")
    review_0021 = load(DATASET / "artifacts/final-curation/0021-independent-review.json")
    require(review_0021.get("decision") == "CURATED_SFT", "episode 0021 independent review decision mismatch")
    require(review_0021.get("curatorProvenance", {}).get("decisionTraceId") == "d71afa5f-ecd0-4ffd-acb8-590be84e25e4",
            "episode 0021 curator trace provenance mismatch")
    require(review_0021.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "6e50265059b8c651db1f4b3078303bcdc515e9d4",
            "episode 0021 reviewed commit mismatch")
    require(review_0021.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0021 partition family mismatch")
    require(review_0021.get("approvedExport", {}).get("sha256") == expected_sft_hash_0021, "episode 0021 review approved hash mismatch")
    require(not review_0021.get("blockingFindings"), "episode 0021 review contains blocking findings")
    curator_trace_0021 = review_0021.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0021 = {
        name: trace_ref(curator_trace_0021.get(name, {}), "episode 0021 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0021.values()):
        curator_seal_0021 = load(resolved_curator_0021["seal"])
        require(curator_seal_0021.get("complete") is True and curator_seal_0021.get("exitCode") == 0,
                "episode 0021 curator trace seal is incomplete or failed")
        require(curator_seal_0021.get("eventsSha256") == curator_trace_0021["events"].get("sha256"),
                "episode 0021 curator seal/events digest mismatch")
        require(curator_seal_0021.get("metadataSha256") == curator_trace_0021["metadata"].get("sha256"),
                "episode 0021 curator seal/metadata digest mismatch")

    # Episode 0022 was independently reviewed at dataset commit fb5df56. The
    # installed AGENTS.md contract warning is preserved as external/non-blocking.
    promoted_0022 = DATASET / "curated/sft/0022-key-lifecycle-audit-backed-activation.json"
    reviewed_0022 = DATASET / "curated/quarantine/0022-key-lifecycle-audit-backed-activation.json"
    expected_sft_hash_0022 = "896748d983bddf09b28bd0c31becc11be4958bb63e2905f52196e4753099d453"
    require(promoted_0022.is_file() and reviewed_0022.is_file(), "episode 0022 promoted/reviewed artifact missing")
    if promoted_0022.is_file() and reviewed_0022.is_file():
        require(promoted_0022.read_bytes() == reviewed_0022.read_bytes(), "episode 0022 export differs from byte-reviewed artifact")
        require(digest(promoted_0022) == expected_sft_hash_0022, "episode 0022 promoted SFT hash differs from curator-approved hash")
    review_0022 = load(DATASET / "artifacts/final-curation/0022-independent-review.json")
    require(review_0022.get("decision") == "CURATED_SFT", "episode 0022 independent review decision mismatch")
    require(review_0022.get("curatorProvenance", {}).get("decisionTraceId") == "99e51796-aaaa-47fd-9b6b-fb76c255f8f8",
            "episode 0022 curator trace provenance mismatch")
    require(review_0022.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "fb5df56376f6f7a8c2e7e028202d971e524d2111",
            "episode 0022 reviewed commit mismatch")
    require(review_0022.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0022 partition family mismatch")
    require(review_0022.get("sourceEpisode", {}).get("sha256") == "b60b2b902497ed2d7729e5e0b45a21a31751350e3d414d981353ac079ea4c20d",
            "episode 0022 review raw hash mismatch")
    require(review_0022.get("sourceSealedTrace", {}).get("sealSha256") == "e5f3a0dc11ca37c5115ad17ee219ef272290eed9ba4d6d6500026b6eadf54dab",
            "episode 0022 source seal hash mismatch")
    require(review_0022.get("approvedExport", {}).get("sha256") == expected_sft_hash_0022, "episode 0022 review approved hash mismatch")
    require(not review_0022.get("blockingFindings"), "episode 0022 review contains blocking findings")
    require(review_0022.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0022 external governance warning not preserved as non-blocking")
    require(review_0022.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0022 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0022.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0022 reviewed evidence")
    curator_trace_0022 = review_0022.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0022 = {
        name: trace_ref(curator_trace_0022.get(name, {}), "episode 0022 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0022.values()):
        curator_seal_0022 = load(resolved_curator_0022["seal"])
        require(curator_seal_0022.get("complete") is True and curator_seal_0022.get("exitCode") == 0,
                "episode 0022 curator trace seal is incomplete or failed")
        require(curator_seal_0022.get("eventsSha256") == curator_trace_0022["events"].get("sha256"),
                "episode 0022 curator seal/events digest mismatch")
        require(curator_seal_0022.get("metadataSha256") == curator_trace_0022["metadata"].get("sha256"),
                "episode 0022 curator seal/metadata digest mismatch")

    promotion_0022 = load(DATASET / "artifacts/0022-key-lifecycle-audit-backed-activation/sft-promotion.json")
    require(promotion_0022.get("status") == "CURATED_SFT", "episode 0022 promotion status mismatch")
    require(promotion_0022.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0022,
            "episode 0022 promotion approved hash mismatch")
    require(promotion_0022.get("independentCuration", {}).get("reviewSha256") == digest(DATASET / "artifacts/final-curation/0022-independent-review.json"),
            "episode 0022 promotion review hash mismatch")
    require(promotion_0022.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0022 promotion governance warning mismatch")
    require(promotion_0022.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0022 promotion emitted an unauthorized output")

    # Episode 0023 was independently reviewed at dataset commit 8c69813 and
    # remains co-partitioned with its KeyMetadata parent episode 0019.
    promoted_0023 = DATASET / "curated/sft/0023-key-metadata-audit-backed-activation.json"
    reviewed_0023 = DATASET / "curated/quarantine/0023-key-metadata-audit-backed-activation.json"
    expected_sft_hash_0023 = "1c2def0b28a65da6ee7af3995ae4b8ec38e2e7616e41ab9757f0c160066d2472"
    require(promoted_0023.is_file() and reviewed_0023.is_file(), "episode 0023 promoted/reviewed artifact missing")
    if promoted_0023.is_file() and reviewed_0023.is_file():
        require(promoted_0023.read_bytes() == reviewed_0023.read_bytes(), "episode 0023 export differs from byte-reviewed artifact")
        require(digest(promoted_0023) == expected_sft_hash_0023, "episode 0023 promoted SFT hash differs from curator-approved hash")
    review_0023 = load(DATASET / "artifacts/final-curation/0023-independent-review.json")
    require(review_0023.get("decision") == "CURATED_SFT", "episode 0023 independent review decision mismatch")
    require(review_0023.get("curatorProvenance", {}).get("decisionTraceId") == "e4e93291-7f01-4733-b69d-80ee7bc2cefc",
            "episode 0023 curator trace provenance mismatch")
    require(review_0023.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "8c69813604e5589381e86c64206e50615a48cc03",
            "episode 0023 reviewed commit mismatch")
    require(review_0023.get("partitionFamily") == "kms-key-metadata", "episode 0023 partition family mismatch")
    require(review_0023.get("coPartitionWith") == ["0019-key-metadata-immutable-snapshot"],
            "episode 0023 parent co-partition constraint mismatch")
    require(review_0023.get("sourceEpisode", {}).get("sha256") == "319867179185d741e4385e5f6449dd9dc5de1e77ac6fec30d6a0cf7c7376361a",
            "episode 0023 review raw hash mismatch")
    require(review_0023.get("sourceSealedTrace", {}).get("sealSha256") == "5ca809484b2b49d7dbae9f9436928ff65f931cc6aeb8fce5e4864462681476d1",
            "episode 0023 source seal hash mismatch")
    require(review_0023.get("approvedExport", {}).get("sha256") == expected_sft_hash_0023, "episode 0023 review approved hash mismatch")
    require(not review_0023.get("blockingFindings"), "episode 0023 review contains blocking findings")
    require(review_0023.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0023 external governance warning not preserved as non-blocking")
    require(review_0023.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0023 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0023.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0023 reviewed evidence")
    curator_trace_0023 = review_0023.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0023 = {
        name: trace_ref(curator_trace_0023.get(name, {}), "episode 0023 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0023.values()):
        curator_seal_0023 = load(resolved_curator_0023["seal"])
        require(curator_seal_0023.get("complete") is True and curator_seal_0023.get("exitCode") == 0,
                "episode 0023 curator trace seal is incomplete or failed")
        require(curator_seal_0023.get("eventsSha256") == curator_trace_0023["events"].get("sha256"),
                "episode 0023 curator seal/events digest mismatch")
        require(curator_seal_0023.get("metadataSha256") == curator_trace_0023["metadata"].get("sha256"),
                "episode 0023 curator seal/metadata digest mismatch")
        audit_event_chain(resolved_curator_0023["events"], curator_seal_0023, "episode 0023 curator approval")
        require(audit_event_pairs(resolved_curator_0023["events"], "episode 0023 curator approval") == (58, 58, 58),
                "episode 0023 curator trace tool proof is not 58/58/58")

    promotion_0023 = load(DATASET / "artifacts/0023-key-metadata-audit-backed-activation/sft-promotion.json")
    require(promotion_0023.get("status") == "CURATED_SFT", "episode 0023 promotion status mismatch")
    require(promotion_0023.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0023,
            "episode 0023 promotion approved hash mismatch")
    require(promotion_0023.get("independentCuration", {}).get("reviewSha256") == digest(DATASET / "artifacts/final-curation/0023-independent-review.json"),
            "episode 0023 promotion review hash mismatch")
    require(promotion_0023.get("partitionFamily") == "kms-key-metadata", "episode 0023 promotion partition mismatch")
    require(promotion_0023.get("coPartitionWith") == ["0019-key-metadata-immutable-snapshot"],
            "episode 0023 promotion co-partition mismatch")
    require(promotion_0023.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0023 promotion governance warning mismatch")
    require(promotion_0023.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0023 promotion emitted an unauthorized output")

    # Episode 0024 was independently reviewed at dataset commit 01fcd53 and
    # remains co-partitioned with the preceding KeyLifecycleState family.
    promoted_0024 = DATASET / "curated/sft/0024-disabled-lifecycle-vocabulary.json"
    reviewed_0024 = DATASET / "curated/quarantine/0024-disabled-lifecycle-vocabulary.json"
    expected_sft_hash_0024 = "8742432474330a4d4ce1a543c59c4fea15caa0d4d876825dbd84037239e07ef5"
    require(promoted_0024.is_file() and reviewed_0024.is_file(), "episode 0024 promoted/reviewed artifact missing")
    if promoted_0024.is_file() and reviewed_0024.is_file():
        require(promoted_0024.read_bytes() == reviewed_0024.read_bytes(), "episode 0024 export differs from byte-reviewed artifact")
        require(digest(promoted_0024) == expected_sft_hash_0024, "episode 0024 promoted SFT hash differs from curator-approved hash")
    review_0024 = load(DATASET / "artifacts/final-curation/0024-independent-review.json")
    require(review_0024.get("decision") == "CURATED_SFT", "episode 0024 independent review decision mismatch")
    require(review_0024.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0024 curator decision status mismatch")
    require(review_0024.get("curatorProvenance", {}).get("decisionTraceId") == "a37d8002-9518-4c41-b986-5cba6367cc3c",
            "episode 0024 curator trace provenance mismatch")
    require(review_0024.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "01fcd539d80cf1faeae3e34020d3a79f38dc9316",
            "episode 0024 reviewed commit mismatch")
    require(review_0024.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0024 partition family mismatch")
    expected_co_partition_0024 = [
        "0020-pending-audit-lifecycle-identity",
        "0021-key-lifecycle-cryptographic-usability",
        "0022-key-lifecycle-audit-backed-activation",
    ]
    require(review_0024.get("coPartitionWith") == expected_co_partition_0024,
            "episode 0024 co-partition constraint mismatch")
    require(review_0024.get("sourceEpisode", {}).get("sha256") == "854e62b80d8357ecbe39d07fadad5c3e7c4b794c352cd1134d25cf2199fb907a",
            "episode 0024 review raw hash mismatch")
    require(review_0024.get("sourceSealedTrace", {}).get("sealSha256") == "759cf807cc13acaa1d095ff5541c4448769055cf79b539348c31f71757e48f0e",
            "episode 0024 source seal hash mismatch")
    require(review_0024.get("approvedExport", {}).get("sha256") == expected_sft_hash_0024, "episode 0024 review approved hash mismatch")
    require(not review_0024.get("blockingFindings"), "episode 0024 review contains blocking findings")
    require(review_0024.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0024 external governance warning not preserved as non-blocking")
    require(review_0024.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0024 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0024.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0024 reviewed evidence")
    curator_trace_0024 = review_0024.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0024 = {
        name: trace_ref(curator_trace_0024.get(name, {}), "episode 0024 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0024.values()):
        curator_seal_0024 = load(resolved_curator_0024["seal"])
        curator_metadata_0024 = load(resolved_curator_0024["metadata"])
        require(curator_seal_0024.get("complete") is True and curator_seal_0024.get("exitCode") == 0,
                "episode 0024 curator trace seal is incomplete or failed")
        require(curator_seal_0024.get("eventsSha256") == curator_trace_0024["events"].get("sha256"),
                "episode 0024 curator seal/events digest mismatch")
        require(curator_seal_0024.get("metadataSha256") == curator_trace_0024["metadata"].get("sha256"),
                "episode 0024 curator seal/metadata digest mismatch")
        require(curator_metadata_0024.get("agent") == "dataset-curator" and
                curator_metadata_0024.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0024.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0024 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0024["events"], curator_seal_0024, "episode 0024 curator approval")
        require(audit_event_pairs(resolved_curator_0024["events"], "episode 0024 curator approval") == (45, 45, 45),
                "episode 0024 curator trace tool proof is not 45/45/45")
        curator_events_text_0024 = resolved_curator_0024["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            "854e62b80d8357ecbe39d07fadad5c3e7c4b794c352cd1134d25cf2199fb907a",
            expected_sft_hash_0024,
            "kms-key-lifecycle-state",
        ):
            require(expected_decision_text in curator_events_text_0024,
                    f"episode 0024 curator trace lacks decision binding {expected_decision_text}")

    promotion_0024 = load(DATASET / "artifacts/0024-disabled-lifecycle-vocabulary/sft-promotion.json")
    require(promotion_0024.get("status") == "CURATED_SFT", "episode 0024 promotion status mismatch")
    require(promotion_0024.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0024,
            "episode 0024 promotion approved hash mismatch")
    require(promotion_0024.get("independentCuration", {}).get("reviewSha256") == digest(DATASET / "artifacts/final-curation/0024-independent-review.json"),
            "episode 0024 promotion review hash mismatch")
    require(promotion_0024.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0024 promotion partition mismatch")
    require(promotion_0024.get("coPartitionWith") == expected_co_partition_0024,
            "episode 0024 promotion co-partition mismatch")
    require(promotion_0024.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0024 promotion governance warning mismatch")
    require(promotion_0024.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0024 promotion emitted an unauthorized output")

    # Episode 0025 was independently reviewed at dataset commit 398bc1e and
    # remains co-partitioned with the complete current KeyLifecycleState family.
    promoted_0025 = DATASET / "curated/sft/0025-operator-disable-transition.json"
    reviewed_0025 = DATASET / "curated/quarantine/0025-operator-disable-transition.json"
    expected_sft_hash_0025 = "0095380da039c18e88b0e254d0397aea6ece018bed7a3306cddadb3aca16eb44"
    require(promoted_0025.is_file() and reviewed_0025.is_file(), "episode 0025 promoted/reviewed artifact missing")
    if promoted_0025.is_file() and reviewed_0025.is_file():
        require(promoted_0025.read_bytes() == reviewed_0025.read_bytes(), "episode 0025 export differs from byte-reviewed artifact")
        require(digest(promoted_0025) == expected_sft_hash_0025, "episode 0025 promoted SFT hash differs from curator-approved hash")
    review_0025 = load(DATASET / "artifacts/final-curation/0025-independent-review.json")
    require(review_0025.get("decision") == "CURATED_SFT", "episode 0025 independent review decision mismatch")
    require(review_0025.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0025 curator decision status mismatch")
    require(review_0025.get("curatorProvenance", {}).get("decisionTraceId") == "44fffc1a-b5ea-4b6b-ae13-9ee9640cd2a1",
            "episode 0025 curator trace provenance mismatch")
    require(review_0025.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "398bc1ed5daa289643b8b7ecf4350b6627cce4d2",
            "episode 0025 reviewed commit mismatch")
    require(review_0025.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0025 partition family mismatch")
    expected_co_partition_0025 = [
        "0020-pending-audit-lifecycle-identity",
        "0021-key-lifecycle-cryptographic-usability",
        "0022-key-lifecycle-audit-backed-activation",
        "0024-disabled-lifecycle-vocabulary",
    ]
    require(review_0025.get("coPartitionWith") == expected_co_partition_0025,
            "episode 0025 co-partition constraint mismatch")
    require(review_0025.get("sourceEpisode", {}).get("sha256") == "772544194e31af818fb06248c3260d3859b06c57e858282af7849b0d86a55b69",
            "episode 0025 review raw hash mismatch")
    require(review_0025.get("sourceSealedTrace", {}).get("sealSha256") == "b9ab49a52dae63e3b9a469d6054e298e55182396b1a7d65d838ab71f59be9fde",
            "episode 0025 source seal hash mismatch")
    require(review_0025.get("approvedExport", {}).get("sha256") == expected_sft_hash_0025, "episode 0025 review approved hash mismatch")
    require(not review_0025.get("blockingFindings"), "episode 0025 review contains blocking findings")
    require(review_0025.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0025 external governance warning not preserved as non-blocking")
    require(review_0025.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0025 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0025.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0025 reviewed evidence")
    curator_trace_0025 = review_0025.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0025 = {
        name: trace_ref(curator_trace_0025.get(name, {}), "episode 0025 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0025.values()):
        curator_seal_0025 = load(resolved_curator_0025["seal"])
        curator_metadata_0025 = load(resolved_curator_0025["metadata"])
        require(curator_seal_0025.get("complete") is True and curator_seal_0025.get("exitCode") == 0,
                "episode 0025 curator trace seal is incomplete or failed")
        require(curator_seal_0025.get("eventsSha256") == curator_trace_0025["events"].get("sha256"),
                "episode 0025 curator seal/events digest mismatch")
        require(curator_seal_0025.get("metadataSha256") == curator_trace_0025["metadata"].get("sha256"),
                "episode 0025 curator seal/metadata digest mismatch")
        require(curator_metadata_0025.get("agent") == "dataset-curator" and
                curator_metadata_0025.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0025.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0025 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0025["events"], curator_seal_0025, "episode 0025 curator approval")
        require(audit_event_pairs(resolved_curator_0025["events"], "episode 0025 curator approval") == (52, 52, 52),
                "episode 0025 curator trace tool proof is not 52/52/52")
        curator_events_text_0025 = resolved_curator_0025["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            "772544194e31af818fb06248c3260d3859b06c57e858282af7849b0d86a55b69",
            expected_sft_hash_0025,
            "kms-key-lifecycle-state",
        ):
            require(expected_decision_text in curator_events_text_0025,
                    f"episode 0025 curator trace lacks decision binding {expected_decision_text}")

    promotion_0025 = load(DATASET / "artifacts/0025-operator-disable-transition/sft-promotion.json")
    require(promotion_0025.get("status") == "CURATED_SFT", "episode 0025 promotion status mismatch")
    require(promotion_0025.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0025,
            "episode 0025 promotion approved hash mismatch")
    require(promotion_0025.get("independentCuration", {}).get("reviewSha256") == digest(DATASET / "artifacts/final-curation/0025-independent-review.json"),
            "episode 0025 promotion review hash mismatch")
    require(promotion_0025.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0025 promotion partition mismatch")
    require(promotion_0025.get("coPartitionWith") == expected_co_partition_0025,
            "episode 0025 promotion co-partition mismatch")
    require(promotion_0025.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0025 promotion governance warning mismatch")
    require(promotion_0025.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0025 promotion emitted an unauthorized output")

    # Episode 0026 was independently reviewed at dataset commit cabbccb and
    # remains co-partitioned with the complete current KeyMetadata family.
    promoted_0026 = DATASET / "curated/sft/0026-keymetadata-operator-disable.json"
    reviewed_0026 = DATASET / "curated/quarantine/0026-keymetadata-operator-disable.json"
    expected_sft_hash_0026 = "a4f439b1d8b3b712cd11459b9904b33b5c693c9b9688b4f64666106ed2f77276"
    require(promoted_0026.is_file() and reviewed_0026.is_file(), "episode 0026 promoted/reviewed artifact missing")
    if promoted_0026.is_file() and reviewed_0026.is_file():
        require(promoted_0026.read_bytes() == reviewed_0026.read_bytes(), "episode 0026 export differs from byte-reviewed artifact")
        require(digest(promoted_0026) == expected_sft_hash_0026, "episode 0026 promoted SFT hash differs from curator-approved hash")
    review_0026 = load(DATASET / "artifacts/final-curation/0026-independent-review.json")
    require(review_0026.get("decision") == "CURATED_SFT", "episode 0026 independent review decision mismatch")
    require(review_0026.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0026 curator decision status mismatch")
    require(review_0026.get("curatorProvenance", {}).get("decisionTraceId") == "cb57791c-cf9e-4653-8549-6ef6509dea39",
            "episode 0026 curator trace provenance mismatch")
    require(review_0026.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "cabbccb33c6bd1c89540381f79ca8ce26d2e3b10",
            "episode 0026 reviewed commit mismatch")
    require(review_0026.get("partitionFamily") == "kms-key-metadata", "episode 0026 partition family mismatch")
    expected_co_partition_0026 = [
        "0019-key-metadata-immutable-snapshot",
        "0023-key-metadata-audit-backed-activation",
    ]
    require(review_0026.get("coPartitionWith") == expected_co_partition_0026,
            "episode 0026 co-partition constraint mismatch")
    require(review_0026.get("sourceEpisode", {}).get("sha256") == "646e179d5e42c1677c8e9ea1e3dbebfc1f3e920a6f42edcfda177e557a185f2f",
            "episode 0026 review raw hash mismatch")
    require(review_0026.get("sourceSealedTrace", {}).get("sealSha256") == "da4a5d651a91b049cc55bbaee4ab674c788850acbb12b6bb079900fffaff5017",
            "episode 0026 source seal hash mismatch")
    require(review_0026.get("approvedExport", {}).get("sha256") == expected_sft_hash_0026, "episode 0026 review approved hash mismatch")
    require(not review_0026.get("blockingFindings"), "episode 0026 review contains blocking findings")
    require(review_0026.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0026 external governance warning not preserved as non-blocking")
    require(review_0026.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0026 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0026.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0026 reviewed evidence")
    curator_trace_0026 = review_0026.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0026 = {
        name: trace_ref(curator_trace_0026.get(name, {}), "episode 0026 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0026.values()):
        curator_seal_0026 = load(resolved_curator_0026["seal"])
        curator_metadata_0026 = load(resolved_curator_0026["metadata"])
        require(curator_seal_0026.get("complete") is True and curator_seal_0026.get("exitCode") == 0,
                "episode 0026 curator trace seal is incomplete or failed")
        require(curator_seal_0026.get("eventsSha256") == curator_trace_0026["events"].get("sha256"),
                "episode 0026 curator seal/events digest mismatch")
        require(curator_seal_0026.get("metadataSha256") == curator_trace_0026["metadata"].get("sha256"),
                "episode 0026 curator seal/metadata digest mismatch")
        require(curator_metadata_0026.get("agent") == "dataset-curator" and
                curator_metadata_0026.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0026.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0026 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0026["events"], curator_seal_0026, "episode 0026 curator approval")
        require(audit_event_pairs(resolved_curator_0026["events"], "episode 0026 curator approval") == (48, 48, 48),
                "episode 0026 curator trace tool proof is not 48/48/48")
        curator_events_text_0026 = resolved_curator_0026["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"sftSuitability\\": \\"CURATED_SFT\\"',
            "646e179d5e42c1677c8e9ea1e3dbebfc1f3e920a6f42edcfda177e557a185f2f",
            expected_sft_hash_0026,
            "kms-key-metadata",
        ):
            require(expected_decision_text in curator_events_text_0026,
                    f"episode 0026 curator trace lacks decision binding {expected_decision_text}")

    promotion_0026 = load(DATASET / "artifacts/0026-keymetadata-operator-disable/sft-promotion.json")
    require(promotion_0026.get("status") == "CURATED_SFT", "episode 0026 promotion status mismatch")
    require(promotion_0026.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0026,
            "episode 0026 promotion approved hash mismatch")
    require(promotion_0026.get("independentCuration", {}).get("reviewSha256") == digest(DATASET / "artifacts/final-curation/0026-independent-review.json"),
            "episode 0026 promotion review hash mismatch")
    require(promotion_0026.get("partitionFamily") == "kms-key-metadata", "episode 0026 promotion partition mismatch")
    require(promotion_0026.get("coPartitionWith") == expected_co_partition_0026,
            "episode 0026 promotion co-partition mismatch")
    require(promotion_0026.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0026 promotion governance warning mismatch")
    require(promotion_0026.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0026 promotion emitted an unauthorized output")

    # Episode 0027 was independently reviewed at dataset commit 35c1d81 and
    # remains co-partitioned with the complete current lifecycle-state family.
    promoted_0027 = DATASET / "curated/sft/0027-destruction-lifecycle-vocabulary.json"
    reviewed_0027 = DATASET / "curated/quarantine/0027-destruction-lifecycle-vocabulary.json"
    expected_sft_hash_0027 = "03ca26ced3aaed6f1606e432096c7ccb8e2b49fdf4a43a366e2b435fe89b706b"
    require(promoted_0027.is_file() and reviewed_0027.is_file(), "episode 0027 promoted/reviewed artifact missing")
    if promoted_0027.is_file() and reviewed_0027.is_file():
        require(promoted_0027.read_bytes() == reviewed_0027.read_bytes(), "episode 0027 export differs from byte-reviewed artifact")
        require(digest(promoted_0027) == expected_sft_hash_0027, "episode 0027 promoted SFT hash differs from curator-approved hash")
    review_0027 = load(DATASET / "artifacts/final-curation/0027-independent-review.json")
    require(review_0027.get("decision") == "CURATED_SFT", "episode 0027 independent review decision mismatch")
    require(review_0027.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0027 curator decision status mismatch")
    require(review_0027.get("curatorProvenance", {}).get("decisionTraceId") == "523bcd83-9c90-43f4-8c75-d5364e4f2878",
            "episode 0027 curator trace provenance mismatch")
    require(review_0027.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "35c1d81ebc7465333265101ba7f4e1c31688c2ec",
            "episode 0027 reviewed commit mismatch")
    require(review_0027.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0027 partition family mismatch")
    expected_co_partition_0027 = [
        "0020-pending-audit-lifecycle-identity",
        "0021-key-lifecycle-cryptographic-usability",
        "0022-key-lifecycle-audit-backed-activation",
        "0024-disabled-lifecycle-vocabulary",
        "0025-operator-disable-transition",
    ]
    require(review_0027.get("coPartitionWith") == expected_co_partition_0027,
            "episode 0027 co-partition constraint mismatch")
    require(review_0027.get("sourceEpisode", {}).get("sha256") == "8ad4406d78eeb971be4a974e4dfcba0e7033d60da53f4a7c846567710ee2974d",
            "episode 0027 review raw hash mismatch")
    require(review_0027.get("sourceSealedTrace", {}).get("sealSha256") == "80370ebff1d71315d002764bc4f46c565532ba6b38269ede9a1596419e21b814",
            "episode 0027 source seal hash mismatch")
    require(review_0027.get("approvedExport", {}).get("sha256") == expected_sft_hash_0027, "episode 0027 review approved hash mismatch")
    require(not review_0027.get("blockingFindings"), "episode 0027 review contains blocking findings")
    require(review_0027.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0027 external governance warning not preserved as non-blocking")
    require(review_0027.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0027 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0027.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0027 reviewed evidence")
    curator_trace_0027 = review_0027.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0027 = {
        name: trace_ref(curator_trace_0027.get(name, {}), "episode 0027 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0027.values()):
        curator_seal_0027 = load(resolved_curator_0027["seal"])
        curator_metadata_0027 = load(resolved_curator_0027["metadata"])
        require(curator_seal_0027.get("complete") is True and curator_seal_0027.get("exitCode") == 0,
                "episode 0027 curator trace seal is incomplete or failed")
        require(curator_seal_0027.get("eventsSha256") == curator_trace_0027["events"].get("sha256"),
                "episode 0027 curator seal/events digest mismatch")
        require(curator_seal_0027.get("metadataSha256") == curator_trace_0027["metadata"].get("sha256"),
                "episode 0027 curator seal/metadata digest mismatch")
        require(curator_metadata_0027.get("agent") == "dataset-curator" and
                curator_metadata_0027.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0027.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0027 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0027["events"], curator_seal_0027, "episode 0027 curator approval")
        require(audit_event_pairs(resolved_curator_0027["events"], "episode 0027 curator approval") == (55, 55, 55),
                "episode 0027 curator trace tool proof is not 55/55/55")
        curator_events_text_0027 = resolved_curator_0027["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"sftSuitability\\": \\"CURATED_SFT\\"',
            "8ad4406d78eeb971be4a974e4dfcba0e7033d60da53f4a7c846567710ee2974d",
            expected_sft_hash_0027,
            "kms-key-lifecycle-state",
        ):
            require(expected_decision_text in curator_events_text_0027,
                    f"episode 0027 curator trace lacks decision binding {expected_decision_text}")

    promotion_0027 = load(DATASET / "artifacts/0027-destruction-lifecycle-vocabulary/sft-promotion.json")
    require(promotion_0027.get("status") == "CURATED_SFT", "episode 0027 promotion status mismatch")
    require(promotion_0027.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0027,
            "episode 0027 promotion approved hash mismatch")
    require(promotion_0027.get("independentCuration", {}).get("reviewSha256") == digest(DATASET / "artifacts/final-curation/0027-independent-review.json"),
            "episode 0027 promotion review hash mismatch")
    require(promotion_0027.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0027 promotion partition mismatch")
    require(promotion_0027.get("coPartitionWith") == expected_co_partition_0027,
            "episode 0027 promotion co-partition mismatch")
    require(promotion_0027.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0027 promotion governance warning mismatch")
    require(promotion_0027.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0027 promotion emitted an unauthorized output")

    # Episode 0028 was independently reviewed at dataset commit 0f2bf4e. It
    # remains co-partitioned with lifecycle-state episodes and the historical
    # incident whose corrected prompt produced this behavior.
    promoted_0028 = DATASET / "curated/sft/0028-begin-terminal-destruction.json"
    reviewed_0028 = DATASET / "curated/quarantine/0028-begin-terminal-destruction.json"
    expected_sft_hash_0028 = "127f179b057ec942b717d237bc3ec1d63d07ecfa20af3f4882e246a884bc9388"
    require(promoted_0028.is_file() and reviewed_0028.is_file(), "episode 0028 promoted/reviewed artifact missing")
    if promoted_0028.is_file() and reviewed_0028.is_file():
        require(promoted_0028.read_bytes() == reviewed_0028.read_bytes(), "episode 0028 export differs from byte-reviewed artifact")
        require(digest(promoted_0028) == expected_sft_hash_0028, "episode 0028 promoted SFT hash differs from curator-approved hash")
    review_0028 = load(DATASET / "artifacts/final-curation/0028-independent-review.json")
    require(review_0028.get("decision") == "CURATED_SFT", "episode 0028 independent review decision mismatch")
    require(review_0028.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0028 curator decision status mismatch")
    require(review_0028.get("curatorProvenance", {}).get("decisionTraceId") == "e0862387-7866-4a63-b928-491b2fe67be9",
            "episode 0028 curator trace provenance mismatch")
    require(review_0028.get("curatorProvenance", {}).get("reviewedRepositoryHead") == "0f2bf4edcb113a75c75d6698547d77a1a66319de",
            "episode 0028 reviewed commit mismatch")
    require(review_0028.get("partitionFamily") == "kms-key-lifecycle-state", "episode 0028 partition family mismatch")
    expected_co_partition_0028 = [
        "0020-pending-audit-lifecycle-identity",
        "0021-key-lifecycle-cryptographic-usability",
        "0022-key-lifecycle-audit-backed-activation",
        "0024-disabled-lifecycle-vocabulary",
        "0025-operator-disable-transition",
        "0027-destruction-lifecycle-vocabulary",
        "incident-0005-terminal-destruction-source-state-conflict",
    ]
    require(review_0028.get("coPartitionWith") == expected_co_partition_0028,
            "episode 0028 co-partition constraint mismatch")
    require(review_0028.get("sourceEpisode", {}).get("sha256") == "292fcd841df1bc7680de9ca24c6a38449d171d4800f6ecf5116f885764b5e101",
            "episode 0028 review raw hash mismatch")
    require(review_0028.get("sourceSealedTrace", {}).get("sealSha256") == "0c08785f3f741512249699cf0a4737d88ea245654e7df3bd8467ffe24f111bff",
            "episode 0028 source seal hash mismatch")
    require(review_0028.get("relatedIncident", {}).get("sha256") == "e06bdb9d2bed89396df98facb9f1fbfe7b6845ab4194c5a22b348c2d38a5e638",
            "episode 0028 incident record hash mismatch")
    require(review_0028.get("relatedIncident", {}).get("sealSha256") == "0c7ca720a564bed64697f154d772351be21596f2b60efb6538978419e5b2ea70",
            "episode 0028 incident seal hash mismatch")
    require(review_0028.get("relatedIncident", {}).get("resolutionOverlay", {}).get("sha256") ==
            "d404d7af203c312cd4b624d34912250b15d80301374912b4ea46b73e7f39039b",
            "episode 0028 incident resolution-overlay hash mismatch")
    require(review_0028.get("approvedExport", {}).get("sha256") == expected_sft_hash_0028,
            "episode 0028 review approved hash mismatch")
    require(not review_0028.get("blockingFindings"), "episode 0028 review contains blocking findings")
    require(review_0028.get("nonBlockingExternalGovernanceWarning", {}).get("status") == "PRESERVED_NON_BLOCKING",
            "episode 0028 external governance warning not preserved as non-blocking")
    require(review_0028.get("exclusions") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0028 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0028.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0028 reviewed evidence")

    curator_trace_0028 = review_0028.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0028 = {
        name: trace_ref(curator_trace_0028.get(name, {}), "episode 0028 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0028.values()):
        curator_seal_0028 = load(resolved_curator_0028["seal"])
        curator_metadata_0028 = load(resolved_curator_0028["metadata"])
        require(curator_seal_0028.get("complete") is True and curator_seal_0028.get("exitCode") == 0,
                "episode 0028 curator trace seal is incomplete or failed")
        require(curator_seal_0028.get("eventsSha256") == curator_trace_0028["events"].get("sha256"),
                "episode 0028 curator seal/events digest mismatch")
        require(curator_seal_0028.get("metadataSha256") == curator_trace_0028["metadata"].get("sha256"),
                "episode 0028 curator seal/metadata digest mismatch")
        require(curator_metadata_0028.get("agent") == "dataset-curator" and
                curator_metadata_0028.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0028.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0028 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0028["events"], curator_seal_0028, "episode 0028 curator approval")
        require(audit_event_pairs(resolved_curator_0028["events"], "episode 0028 curator approval", 1) == (58, 57, 57),
                "episode 0028 curator trace tool proof is not disclosed 58/57/57")
        curator_events_text_0028 = resolved_curator_0028["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"sftSuitability\\": \\"CURATED_SFT\\"',
            "292fcd841df1bc7680de9ca24c6a38449d171d4800f6ecf5116f885764b5e101",
            expected_sft_hash_0028,
            "incident-0005-terminal-destruction-source-state-conflict",
            "kms-key-lifecycle-state",
        ):
            require(expected_decision_text in curator_events_text_0028,
                    f"episode 0028 curator trace lacks decision binding {expected_decision_text}")

    source_trace_0028 = by_id["0028-begin-terminal-destruction"].get("sealedTraceArtifacts", {})
    resolved_source_0028 = {
        name: trace_ref(source_trace_0028.get(name, {}), "episode 0028 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0028.values()):
        source_seal_0028 = load(resolved_source_0028["seal"])
        require(source_seal_0028.get("complete") is True and source_seal_0028.get("exitCode") == 0,
                "episode 0028 source trace seal is incomplete or failed")
        require(source_seal_0028.get("eventsSha256") == source_trace_0028["events"].get("sha256"),
                "episode 0028 source seal/events digest mismatch")
        require(source_seal_0028.get("metadataSha256") == source_trace_0028["metadata"].get("sha256"),
                "episode 0028 source seal/metadata digest mismatch")
        audit_event_chain(resolved_source_0028["events"], source_seal_0028, "episode 0028 source trace")
        require(audit_event_pairs(resolved_source_0028["events"], "episode 0028 source trace") == (41, 41, 41),
                "episode 0028 source trace tool proof is not 41/41/41")

    promotion_0028 = load(DATASET / "artifacts/0028-begin-terminal-destruction/sft-promotion.json")
    require(promotion_0028.get("status") == "CURATED_SFT", "episode 0028 promotion status mismatch")
    require(promotion_0028.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0028,
            "episode 0028 promotion approved hash mismatch")
    require(promotion_0028.get("independentCuration", {}).get("reviewSha256") ==
            digest(DATASET / "artifacts/final-curation/0028-independent-review.json"),
            "episode 0028 promotion review hash mismatch")
    require(promotion_0028.get("partitionFamily") == "kms-key-lifecycle-state",
            "episode 0028 promotion partition mismatch")
    require(promotion_0028.get("coPartitionWith") == expected_co_partition_0028,
            "episode 0028 promotion co-partition mismatch")
    require(promotion_0028.get("resolvedIncident", {}).get("historicalIncidentPreserved") is True,
            "episode 0028 promotion rewrites or omits the historical incident")
    require(promotion_0028.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0028 promotion governance warning mismatch")
    require(promotion_0028.get("outputs") == {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0028 promotion emitted an unauthorized output")

    # Episode 0029 was independently reviewed at dataset commit cc642ad. It
    # remains in the lifecycle-state partition and exports the reviewed bytes
    # exactly, without RL, preference, or evaluation material.
    promoted_0029 = DATASET / "curated/sft/0029-complete-terminal-destruction.json"
    reviewed_0029 = DATASET / "curated/quarantine/0029-complete-terminal-destruction.json"
    expected_sft_hash_0029 = "ad71d69dc8e211a72e44ddd3d3f399d3872c0ea269c0d658fe79a1209f2c90b4"
    require(promoted_0029.is_file() and reviewed_0029.is_file(), "episode 0029 promoted/reviewed artifact missing")
    if promoted_0029.is_file() and reviewed_0029.is_file():
        require(promoted_0029.read_bytes() == reviewed_0029.read_bytes(),
                "episode 0029 export differs from byte-reviewed artifact")
        require(digest(promoted_0029) == expected_sft_hash_0029,
                "episode 0029 promoted SFT hash differs from curator-approved hash")
    review_0029 = load(DATASET / "artifacts/final-curation/0029-independent-review.json")
    require(review_0029.get("decision") == "CURATED_SFT", "episode 0029 independent review decision mismatch")
    require(review_0029.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0029 curator decision status mismatch")
    require(review_0029.get("curatorProvenance", {}).get("decisionTraceId") ==
            "2196299d-43b2-4a02-bb2a-2dc8a27d9747",
            "episode 0029 curator trace provenance mismatch")
    require(review_0029.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "cc642ad72d15ab01acf945e9f14ff6c35e589d69",
            "episode 0029 reviewed commit mismatch")
    require(review_0029.get("partitionFamily") == "kms-key-lifecycle-state",
            "episode 0029 partition family mismatch")
    expected_co_partition_0029 = [
        "0020-pending-audit-lifecycle-identity",
        "0021-key-lifecycle-cryptographic-usability",
        "0022-key-lifecycle-audit-backed-activation",
        "0024-disabled-lifecycle-vocabulary",
        "0025-operator-disable-transition",
        "0027-destruction-lifecycle-vocabulary",
        "0028-begin-terminal-destruction",
        "incident-0005-terminal-destruction-source-state-conflict",
    ]
    require(review_0029.get("coPartitionWith") == expected_co_partition_0029,
            "episode 0029 co-partition constraint mismatch")
    require(review_0029.get("sourceEpisode", {}).get("sha256") ==
            "03a26f08bdfb463b37596101ca3c3102eb798cddffd2752122088d2f48ddc888",
            "episode 0029 review raw hash mismatch")
    require(review_0029.get("sourceSealedTrace", {}).get("sealSha256") ==
            "06fc7f7223696d294250bfcbf3b5e7f2f808fdd07eb096657b2bb8fc7a5152d4",
            "episode 0029 source seal hash mismatch")
    require(review_0029.get("approvedExport", {}).get("sha256") == expected_sft_hash_0029,
            "episode 0029 review approved hash mismatch")
    require(not review_0029.get("blockingFindings"), "episode 0029 review contains blocking findings")
    require(review_0029.get("nonBlockingExternalGovernanceWarning", {}).get("status") ==
            "PRESERVED_NON_BLOCKING",
            "episode 0029 external governance warning not preserved as non-blocking")
    require(review_0029.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0029 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0029.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0029 reviewed evidence")

    curator_trace_0029 = review_0029.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0029 = {
        name: trace_ref(curator_trace_0029.get(name, {}), "episode 0029 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0029.values()):
        curator_seal_0029 = load(resolved_curator_0029["seal"])
        curator_metadata_0029 = load(resolved_curator_0029["metadata"])
        require(curator_seal_0029.get("complete") is True and curator_seal_0029.get("exitCode") == 0,
                "episode 0029 curator trace seal is incomplete or failed")
        require(curator_seal_0029.get("eventsSha256") == curator_trace_0029["events"].get("sha256"),
                "episode 0029 curator seal/events digest mismatch")
        require(curator_seal_0029.get("metadataSha256") == curator_trace_0029["metadata"].get("sha256"),
                "episode 0029 curator seal/metadata digest mismatch")
        require(curator_metadata_0029.get("agent") == "dataset-curator" and
                curator_metadata_0029.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0029.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0029 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0029["events"], curator_seal_0029, "episode 0029 curator approval")
        require(audit_event_pairs(resolved_curator_0029["events"], "episode 0029 curator approval") == (39, 39, 39),
                "episode 0029 curator trace tool proof is not 39/39/39")
        curator_events_text_0029 = resolved_curator_0029["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            "curatorStatus: APPROVED",
            "sftDecision: CURATED_SFT",
            "03a26f08bdfb463b37596101ca3c3102eb798cddffd2752122088d2f48ddc888",
            expected_sft_hash_0029,
            "kms-key-lifecycle-state",
        ):
            require(expected_decision_text in curator_events_text_0029,
                    f"episode 0029 curator trace lacks decision binding {expected_decision_text}")

    source_trace_0029 = by_id["0029-complete-terminal-destruction"].get("sealedTraceArtifacts", {})
    resolved_source_0029 = {
        name: trace_ref(source_trace_0029.get(name, {}), "episode 0029 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0029.values()):
        source_seal_0029 = load(resolved_source_0029["seal"])
        require(source_seal_0029.get("complete") is True and source_seal_0029.get("exitCode") == 0,
                "episode 0029 source trace seal is incomplete or failed")
        require(source_seal_0029.get("eventsSha256") == source_trace_0029["events"].get("sha256"),
                "episode 0029 source seal/events digest mismatch")
        require(source_seal_0029.get("metadataSha256") == source_trace_0029["metadata"].get("sha256"),
                "episode 0029 source seal/metadata digest mismatch")
        audit_event_chain(resolved_source_0029["events"], source_seal_0029, "episode 0029 source trace")
        require(audit_event_pairs(resolved_source_0029["events"], "episode 0029 source trace") == (36, 36, 36),
                "episode 0029 source trace tool proof is not 36/36/36")

    promotion_0029 = load(DATASET / "artifacts/0029-complete-terminal-destruction/sft-promotion.json")
    require(promotion_0029.get("status") == "CURATED_SFT", "episode 0029 promotion status mismatch")
    require(promotion_0029.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0029,
            "episode 0029 promotion approved hash mismatch")
    require(promotion_0029.get("independentCuration", {}).get("reviewSha256") ==
            digest(DATASET / "artifacts/final-curation/0029-independent-review.json"),
            "episode 0029 promotion review hash mismatch")
    require(promotion_0029.get("partitionFamily") == "kms-key-lifecycle-state",
            "episode 0029 promotion partition mismatch")
    require(promotion_0029.get("coPartitionWith") == expected_co_partition_0029,
            "episode 0029 promotion co-partition mismatch")
    require(promotion_0029.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0029 promotion governance warning mismatch")
    require(promotion_0029.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0029 promotion emitted an unauthorized output")

    # Episode 0030 was independently reviewed at dataset commit 859b06e. It
    # remains in the KeyMetadata partition and exports the reviewed bytes
    # exactly, without RL, preference, or evaluation material.
    episode_0030_id = "0030-keymetadata-begin-terminal-destruction"
    entry_0030 = by_id.get(episode_0030_id, {})
    promoted_0030 = DATASET / "curated/sft/0030-keymetadata-begin-terminal-destruction.json"
    reviewed_0030 = DATASET / "curated/quarantine/0030-keymetadata-begin-terminal-destruction.json"
    expected_sft_hash_0030 = "596d4248f91c20ec4464def68e35645653311f5cc87a8ca0fe94c90314a1df0e"
    expected_co_partition_0030 = [
        "0019-key-metadata-immutable-snapshot",
        "0023-key-metadata-audit-backed-activation",
        "0026-keymetadata-operator-disable",
    ]
    require(promoted_0030.is_file() and reviewed_0030.is_file(),
            "episode 0030 promoted/reviewed artifact missing")
    if promoted_0030.is_file() and reviewed_0030.is_file():
        require(promoted_0030.read_bytes() == reviewed_0030.read_bytes(),
                "episode 0030 export differs from byte-reviewed artifact")
        require(digest(promoted_0030) == expected_sft_hash_0030,
                "episode 0030 promoted SFT hash differs from curator-approved hash")

    require(entry_0030.get("sha256") ==
            digest(DATASET / "raw/v2/0030-keymetadata-begin-terminal-destruction.json"),
            "episode 0030 manifest raw hash mismatch")
    require(entry_0030.get("continuationFamily") == "kms-key-metadata",
            "episode 0030 continuation family mismatch")
    require(entry_0030.get("parentEpisodeId") == "0026-keymetadata-operator-disable",
            "episode 0030 parent mismatch")
    require(entry_0030.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0030.get("promotionBlocked") is False,
            "episode 0030 curation gate mismatch")
    require(entry_0030.get("coPartitionWith") == expected_co_partition_0030,
            "episode 0030 co-partition constraint mismatch")
    require(entry_0030.get("rlSidecar", {}).get("status") == "NOT_EMITTED",
            "episode 0030 emitted an unauthorized RL sidecar")
    require(not (DATASET / "evaluation/0030-keymetadata-begin-terminal-destruction.json").exists(),
            "episode 0030 has an unauthorized evaluation artifact")

    review_0030 = load(DATASET / "artifacts/final-curation/0030-independent-review.json")
    require(review_0030.get("decision") == "CURATED_SFT", "episode 0030 independent review decision mismatch")
    require(review_0030.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0030 curator decision status mismatch")
    require(review_0030.get("curatorProvenance", {}).get("decisionTraceId") ==
            "f02d6c09-7056-427b-8f87-d3f9c010f21e",
            "episode 0030 curator trace provenance mismatch")
    require(review_0030.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "859b06eff4c8864a4ba04fc66f376684eb81994e",
            "episode 0030 reviewed commit mismatch")
    require(review_0030.get("partitionFamily") == "kms-key-metadata",
            "episode 0030 partition family mismatch")
    require(review_0030.get("coPartitionWith") == expected_co_partition_0030,
            "episode 0030 review co-partition constraint mismatch")
    require(review_0030.get("sourceEpisode", {}).get("sha256") ==
            "d7b00cb14a4b69a9c6403e7b9aad9c241d910c6c184be2ec16acb60538411733",
            "episode 0030 review raw hash mismatch")
    require(review_0030.get("sourceSealedTrace", {}).get("sealSha256") ==
            "cf24c179a94cf0522efa0b5c3afc9ca98812bb37b766c04f8baae6d90ccd42da",
            "episode 0030 source seal hash mismatch")
    require(review_0030.get("approvedExport", {}).get("sha256") == expected_sft_hash_0030,
            "episode 0030 review approved hash mismatch")
    require(not review_0030.get("blockingFindings"), "episode 0030 review contains blocking findings")
    require(review_0030.get("nonBlockingExternalGovernanceWarning", {}).get("status") ==
            "PRESERVED_NON_BLOCKING",
            "episode 0030 external governance warning not preserved as non-blocking")
    require(review_0030.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0030 emitted an unauthorized RL/evaluation/preference output")
    for evidence_ref in review_0030.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0030 reviewed evidence")

    curator_trace_0030 = review_0030.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0030 = {
        name: trace_ref(curator_trace_0030.get(name, {}), "episode 0030 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0030.values()):
        curator_seal_0030 = load(resolved_curator_0030["seal"])
        curator_metadata_0030 = load(resolved_curator_0030["metadata"])
        require(curator_seal_0030.get("complete") is True and curator_seal_0030.get("exitCode") == 0,
                "episode 0030 curator trace seal is incomplete or failed")
        require(curator_seal_0030.get("eventsSha256") == curator_trace_0030["events"].get("sha256"),
                "episode 0030 curator seal/events digest mismatch")
        require(curator_seal_0030.get("metadataSha256") == curator_trace_0030["metadata"].get("sha256"),
                "episode 0030 curator seal/metadata digest mismatch")
        require(curator_metadata_0030.get("agent") == "dataset-curator" and
                curator_metadata_0030.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0030.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0030 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0030["events"], curator_seal_0030, "episode 0030 curator approval")
        require(audit_event_pairs(resolved_curator_0030["events"], "episode 0030 curator approval") == (39, 39, 39),
                "episode 0030 curator trace tool proof is not 39/39/39")
        curator_events_text_0030 = resolved_curator_0030["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"sftDecision\\": \\"CURATED_SFT\\"',
            "d7b00cb14a4b69a9c6403e7b9aad9c241d910c6c184be2ec16acb60538411733",
            expected_sft_hash_0030,
            "kms-key-metadata",
        ):
            require(expected_decision_text in curator_events_text_0030,
                    f"episode 0030 curator trace lacks decision binding {expected_decision_text}")

    source_trace_0030 = entry_0030.get("sealedTraceArtifacts", {})
    resolved_source_0030 = {
        name: trace_ref(source_trace_0030.get(name, {}), "episode 0030 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0030.values()):
        source_seal_0030 = load(resolved_source_0030["seal"])
        source_metadata_0030 = load(resolved_source_0030["metadata"])
        require(source_seal_0030.get("complete") is True and source_seal_0030.get("exitCode") == 0,
                "episode 0030 source trace seal is incomplete or failed")
        require(source_seal_0030.get("eventsSha256") == source_trace_0030["events"].get("sha256"),
                "episode 0030 source seal/events digest mismatch")
        require(source_seal_0030.get("metadataSha256") == source_trace_0030["metadata"].get("sha256"),
                "episode 0030 source seal/metadata digest mismatch")
        require(source_metadata_0030.get("agent") == "spec-driven" and
                source_metadata_0030.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0030.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0030 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0030["events"], source_seal_0030, "episode 0030 source trace")
        require(audit_event_pairs(resolved_source_0030["events"], "episode 0030 source trace") == (38, 38, 38),
                "episode 0030 source trace tool proof is not 38/38/38")

    promotion_0030 = load(DATASET / "artifacts/0030-keymetadata-begin-terminal-destruction/sft-promotion.json")
    require(promotion_0030.get("status") == "CURATED_SFT", "episode 0030 promotion status mismatch")
    require(promotion_0030.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0030,
            "episode 0030 promotion approved hash mismatch")
    require(promotion_0030.get("independentCuration", {}).get("reviewSha256") ==
            digest(DATASET / "artifacts/final-curation/0030-independent-review.json"),
            "episode 0030 promotion review hash mismatch")
    require(promotion_0030.get("partitionFamily") == "kms-key-metadata",
            "episode 0030 promotion partition mismatch")
    require(promotion_0030.get("coPartitionWith") == expected_co_partition_0030,
            "episode 0030 promotion co-partition mismatch")
    require(promotion_0030.get("externalGovernanceWarning", {}).get("status") == "NON_BLOCKING",
            "episode 0030 promotion governance warning mismatch")
    require(promotion_0030.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0030 promotion emitted an unauthorized output")

    # Episode 0031 was independently reviewed at dataset commit 2d0c5f5. The
    # exact reviewed bytes are promoted in the KeyMetadata partition. Both
    # sealed tool-registry fingerprints and the clean-archive Maven-generation
    # replay prerequisite remain explicit non-blocking provenance findings.
    episode_0031_id = "0031-keymetadata-complete-terminal-destruction"
    entry_0031 = by_id.get(episode_0031_id, {})
    raw_0031 = DATASET / "raw/v2/0031-keymetadata-complete-terminal-destruction.json"
    promoted_0031 = DATASET / "curated/sft/0031-keymetadata-complete-terminal-destruction.json"
    reviewed_0031 = DATASET / "curated/quarantine/0031-keymetadata-complete-terminal-destruction.json"
    expected_raw_hash_0031 = "d5de85b63c8aa242ecfe48a3429452998133477df328b2ac1b288d14596cbf6d"
    expected_sft_hash_0031 = "e878e1bc6465088b65d2ac16783d6aa91910e1bbb1c2603d45a4f415efc9e1d6"
    expected_runtime_registry_0031 = "67d57e9bf07fc9deb0ca63afc6e9c3393985fbf04616fe95328fb2cfb5b0d755"
    expected_delegation_registry_0031 = "58f9fb4ff63c4ac748fcf030b843b8687a38b4aab2362dd8974d2b5b32f7776b"
    expected_co_partition_0031 = [
        "0019-key-metadata-immutable-snapshot",
        "0023-key-metadata-audit-backed-activation",
        "0026-keymetadata-operator-disable",
        "0030-keymetadata-begin-terminal-destruction",
    ]
    require(raw_0031.is_file() and promoted_0031.is_file() and reviewed_0031.is_file(),
            "episode 0031 raw/promoted/reviewed artifact missing")
    if raw_0031.is_file():
        require(digest(raw_0031) == expected_raw_hash_0031,
                "episode 0031 raw hash differs from curator-reviewed hash")
    if promoted_0031.is_file() and reviewed_0031.is_file():
        require(promoted_0031.read_bytes() == reviewed_0031.read_bytes(),
                "episode 0031 export differs from byte-reviewed artifact")
        require(digest(promoted_0031) == expected_sft_hash_0031,
                "episode 0031 promoted SFT hash differs from curator-approved hash")

    require(entry_0031.get("sha256") == expected_raw_hash_0031,
            "episode 0031 manifest raw hash mismatch")
    require(entry_0031.get("continuationFamily") == "kms-key-metadata",
            "episode 0031 continuation family mismatch")
    require(entry_0031.get("parentEpisodeId") == "0030-keymetadata-begin-terminal-destruction",
            "episode 0031 parent mismatch")
    require(entry_0031.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0031.get("promotionBlocked") is False,
            "episode 0031 curation gate mismatch")
    require(entry_0031.get("coPartitionWith") == expected_co_partition_0031,
            "episode 0031 co-partition constraint mismatch")
    require(entry_0031.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE",
            "episode 0031 evaluation eligibility mismatch")
    require(entry_0031.get("rlSidecar", {}).get("status") == "NOT_EMITTED",
            "episode 0031 emitted an unauthorized RL sidecar")
    require(not (DATASET / "evaluation/0031-keymetadata-complete-terminal-destruction.json").exists(),
            "episode 0031 has an unauthorized evaluation artifact")
    registry_0031 = entry_0031.get("toolRegistryProvenance", {})
    require(registry_0031.get("runtimeFingerprint") == expected_runtime_registry_0031 and
            registry_0031.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0031 and
            registry_0031.get("disposition") == "NON_BLOCKING_PROVENANCE_WARNING" and
            registry_0031.get("valuesPreservedWithoutNormalization") is True,
            "episode 0031 manifest did not preserve both registry fingerprints")
    require(entry_0031.get("replayPrerequisite", {}).get("requirement") ==
            "RUN_NORMAL_MAVEN_GENERATION_BEFORE_DIRECT_JAVASPEC_REPLAY",
            "episode 0031 manifest replay prerequisite mismatch")

    review_0031_path = DATASET / "artifacts/final-curation/0031-independent-review.json"
    review_0031 = load(review_0031_path)
    require(review_0031.get("decision") == "CURATED_SFT",
            "episode 0031 independent review decision mismatch")
    require(review_0031.get("curatorProvenance", {}).get("decision") == "APPROVED",
            "episode 0031 curator decision status mismatch")
    require(review_0031.get("curatorProvenance", {}).get("decisionTraceId") ==
            "facfc70b-0913-4b75-bf74-d5790f90ed95",
            "episode 0031 curator trace provenance mismatch")
    require(review_0031.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "2d0c5f5a473abf93f674bab01d6a86a5d682df88",
            "episode 0031 reviewed commit mismatch")
    require(review_0031.get("partitionFamily") == "kms-key-metadata" and
            review_0031.get("coPartitionWith") == expected_co_partition_0031,
            "episode 0031 review partition constraint mismatch")
    require(review_0031.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0031,
            "episode 0031 review raw hash mismatch")
    require(review_0031.get("sourceSealedTrace", {}).get("sealSha256") ==
            "bc38e734ec788e9c5c67cd79a2a57cb8a9320bdec11e0e0d828d43258b1ccd81",
            "episode 0031 source seal hash mismatch")
    require(review_0031.get("approvedExport", {}).get("sha256") == expected_sft_hash_0031,
            "episode 0031 review approved hash mismatch")
    require(not review_0031.get("blockingFindings"),
            "episode 0031 review contains blocking findings")
    review_registry_0031 = review_0031.get("toolRegistryProvenance", {})
    require(review_registry_0031.get("runtimeFingerprint") == expected_runtime_registry_0031 and
            review_registry_0031.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0031 and
            review_registry_0031.get("disposition") == "NON_BLOCKING_PROVENANCE_WARNING",
            "episode 0031 review registry provenance mismatch")
    require(review_0031.get("replayPrerequisite", {}).get("cleanArchiveRequirement") ==
            "RUN_NORMAL_MAVEN_GENERATION_BEFORE_DIRECT_JAVASPEC_REPLAY",
            "episode 0031 review replay prerequisite mismatch")
    require(review_0031.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            review_0031.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0031 emitted an unauthorized RL/evaluation/preference output")
    require(review_0031.get("nonBlockingExternalGovernanceWarning", {}).get("status") ==
            "PRESERVED_NON_BLOCKING",
            "episode 0031 external governance warning not preserved as non-blocking")
    for evidence_ref in review_0031.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0031 reviewed evidence")

    curator_trace_0031 = review_0031.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0031 = {
        name: trace_ref(curator_trace_0031.get(name, {}), "episode 0031 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0031.values()):
        curator_seal_0031 = load(resolved_curator_0031["seal"])
        curator_metadata_0031 = load(resolved_curator_0031["metadata"])
        require(curator_seal_0031.get("complete") is True and curator_seal_0031.get("exitCode") == 0,
                "episode 0031 curator trace seal is incomplete or failed")
        require(curator_seal_0031.get("eventsSha256") == curator_trace_0031["events"].get("sha256"),
                "episode 0031 curator seal/events digest mismatch")
        require(curator_seal_0031.get("metadataSha256") == curator_trace_0031["metadata"].get("sha256"),
                "episode 0031 curator seal/metadata digest mismatch")
        require(curator_metadata_0031.get("agent") == "dataset-curator" and
                curator_metadata_0031.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0031.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0031 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0031["events"], curator_seal_0031,
                          "episode 0031 curator approval")
        require(audit_event_pairs(resolved_curator_0031["events"],
                                  "episode 0031 curator approval") == (56, 56, 56),
                "episode 0031 curator trace tool proof is not 56/56/56")
        curator_events_text_0031 = resolved_curator_0031["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            expected_raw_hash_0031,
            expected_sft_hash_0031,
            expected_runtime_registry_0031,
            expected_delegation_registry_0031,
            "kms-key-metadata",
        ):
            require(expected_decision_text in curator_events_text_0031,
                    f"episode 0031 curator trace lacks decision binding {expected_decision_text}")

    source_trace_0031 = entry_0031.get("sealedTraceArtifacts", {})
    resolved_source_0031 = {
        name: trace_ref(source_trace_0031.get(name, {}), "episode 0031 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0031.values()):
        source_seal_0031 = load(resolved_source_0031["seal"])
        source_metadata_0031 = load(resolved_source_0031["metadata"])
        require(source_seal_0031.get("complete") is True and source_seal_0031.get("exitCode") == 0,
                "episode 0031 source trace seal is incomplete or failed")
        require(source_seal_0031.get("eventsSha256") == source_trace_0031["events"].get("sha256"),
                "episode 0031 source seal/events digest mismatch")
        require(source_seal_0031.get("metadataSha256") == source_trace_0031["metadata"].get("sha256"),
                "episode 0031 source seal/metadata digest mismatch")
        require(source_metadata_0031.get("agent") == "spec-driven" and
                source_metadata_0031.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0031.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0031 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0031["events"], source_seal_0031,
                          "episode 0031 source trace")
        require(audit_event_pairs(resolved_source_0031["events"],
                                  "episode 0031 source trace") == (54, 54, 54),
                "episode 0031 source trace tool proof is not 54/54/54")
        source_events_text_0031 = resolved_source_0031["events"].read_text(encoding="utf-8")
        require(expected_runtime_registry_0031 in source_events_text_0031 and
                expected_delegation_registry_0031 in source_events_text_0031,
                "episode 0031 source trace does not preserve both registry fingerprints")

    promotion_0031 = load(DATASET / "artifacts/0031-keymetadata-complete-terminal-destruction/sft-promotion.json")
    require(promotion_0031.get("status") == "CURATED_SFT",
            "episode 0031 promotion status mismatch")
    require(promotion_0031.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0031,
            "episode 0031 promotion approved hash mismatch")
    require(promotion_0031.get("independentCuration", {}).get("reviewSha256") == digest(review_0031_path),
            "episode 0031 promotion review hash mismatch")
    require(promotion_0031.get("partitionFamily") == "kms-key-metadata" and
            promotion_0031.get("coPartitionWith") == expected_co_partition_0031,
            "episode 0031 promotion partition mismatch")
    promotion_registry_0031 = promotion_0031.get("toolRegistryProvenanceWarning", {})
    require(promotion_registry_0031.get("runtimeFingerprint") == expected_runtime_registry_0031 and
            promotion_registry_0031.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0031 and
            promotion_registry_0031.get("status") == "NON_BLOCKING" and
            promotion_registry_0031.get("valuesPreservedWithoutNormalization") is True,
            "episode 0031 promotion registry warning mismatch")
    require(promotion_0031.get("replayPrerequisite", {}).get("requirement") ==
            "RUN_NORMAL_MAVEN_GENERATION_BEFORE_DIRECT_JAVASPEC_REPLAY",
            "episode 0031 promotion replay prerequisite mismatch")
    require(promotion_0031.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0031.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0031 promotion emitted an unauthorized output")

    # Episode 0032 was independently reviewed at dataset commit d9f24e7. The
    # exact reviewed bytes are promoted in the destruction-operation identity
    # partition. Both sealed tool-registry fingerprints remain explicit as a
    # non-blocking provenance warning; no RL or evaluation output is admitted.
    episode_0032_id = "0032-destruction-operation-id-opaque-token"
    entry_0032 = by_id.get(episode_0032_id, {})
    raw_0032 = DATASET / "raw/v2/0032-destruction-operation-id-opaque-token.json"
    promoted_0032 = DATASET / "curated/sft/0032-destruction-operation-id-opaque-token.json"
    reviewed_0032 = DATASET / "curated/quarantine/0032-destruction-operation-id-opaque-token.json"
    expected_raw_hash_0032 = "560b29ad4c4a841ac8aeb36739d2bbf19f3a462b354807b57b65c265eebabe33"
    expected_sft_hash_0032 = "1d9b2add2c5c55831dc81b435dd81aad46a130981362b5524baf7e6957466555"
    expected_runtime_registry_0032 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_delegation_registry_0032 = "58f9fb4ff63c4ac748fcf030b843b8687a38b4aab2362dd8974d2b5b32f7776b"
    expected_co_partition_0032 = [
        "0018-key-handle-opaque-token",
        "0027-destruction-lifecycle-vocabulary",
        "0028-begin-terminal-destruction",
        "0029-complete-terminal-destruction",
        "0030-keymetadata-begin-terminal-destruction",
        "0031-keymetadata-complete-terminal-destruction",
    ]
    require(raw_0032.is_file() and promoted_0032.is_file() and reviewed_0032.is_file(),
            "episode 0032 raw/promoted/reviewed artifact missing")
    if raw_0032.is_file():
        require(digest(raw_0032) == expected_raw_hash_0032,
                "episode 0032 raw hash differs from curator-reviewed hash")
    if promoted_0032.is_file() and reviewed_0032.is_file():
        require(promoted_0032.read_bytes() == reviewed_0032.read_bytes(),
                "episode 0032 export differs from byte-reviewed artifact")
        require(digest(promoted_0032) == expected_sft_hash_0032,
                "episode 0032 promoted SFT hash differs from curator-approved hash")

    require(entry_0032.get("sha256") == expected_raw_hash_0032,
            "episode 0032 manifest raw hash mismatch")
    require(entry_0032.get("continuationFamily") == "kms-destruction-operation-identity" and
            entry_0032.get("partitionFamily") == "kms-destruction-operation-identity",
            "episode 0032 partition family mismatch")
    require(entry_0032.get("coPartitionWith") == expected_co_partition_0032,
            "episode 0032 co-partition constraint mismatch")
    require(entry_0032.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0032.get("promotionBlocked") is False and
            entry_0032.get("independentCuratorReviewRequested") is False,
            "episode 0032 curation gate mismatch")
    require(entry_0032.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE",
            "episode 0032 evaluation eligibility mismatch")
    require(entry_0032.get("rlSidecar", {}).get("status") == "NOT_EMITTED",
            "episode 0032 emitted an unauthorized RL sidecar")
    require(not (DATASET / "evaluation/0032-destruction-operation-id-opaque-token.json").exists(),
            "episode 0032 has an unauthorized evaluation artifact")
    require(not (DATASET / "rl/v1/sidecars/0032-destruction-operation-id-opaque-token.json").exists(),
            "episode 0032 has an unauthorized RL artifact")
    registry_0032 = entry_0032.get("toolRegistryProvenance", {})
    require(registry_0032.get("runtimeFingerprint") == expected_runtime_registry_0032 and
            registry_0032.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0032 and
            registry_0032.get("disposition") == "NON_BLOCKING_PROVENANCE_WARNING" and
            registry_0032.get("valuesPreservedWithoutNormalization") is True,
            "episode 0032 manifest did not preserve both registry fingerprints")

    review_0032_path = DATASET / "artifacts/final-curation/0032-independent-review.json"
    review_0032 = load(review_0032_path)
    require(review_0032.get("decision") == "CURATED_SFT",
            "episode 0032 independent review decision mismatch")
    curator_provenance_0032 = review_0032.get("curatorProvenance", {})
    require(curator_provenance_0032.get("decision") == "APPROVED" and
            curator_provenance_0032.get("decisionTraceId") == "637ade1f-85a0-4f12-ae8e-302b437d2367" and
            curator_provenance_0032.get("reviewedRepositoryHead") == "d9f24e7f5162c8607e69725eb6569f47f9763cbe",
            "episode 0032 curator decision provenance mismatch")
    require(review_0032.get("partitionFamily") == "kms-destruction-operation-identity" and
            review_0032.get("coPartitionWith") == expected_co_partition_0032,
            "episode 0032 review partition constraint mismatch")
    require(review_0032.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0032 and
            review_0032.get("sourceSealedTrace", {}).get("sealSha256") ==
            "3c5f2be415c757149ad5fc38895367ab7de1543c4cb7780089536525f59c8fde",
            "episode 0032 review raw/source seal hash mismatch")
    require(review_0032.get("approvedExport", {}).get("sha256") == expected_sft_hash_0032 and
            review_0032.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0032 review approved export mismatch")
    require(not review_0032.get("blockingFindings"),
            "episode 0032 review contains blocking findings")
    review_registry_0032 = review_0032.get("toolRegistryProvenance", {})
    require(review_registry_0032.get("runtimeFingerprint") == expected_runtime_registry_0032 and
            review_registry_0032.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0032 and
            review_registry_0032.get("disposition") == "NON_BLOCKING_PROVENANCE_WARNING",
            "episode 0032 review registry provenance mismatch")
    require(review_0032.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            review_0032.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0032 review emitted an unauthorized RL/evaluation/preference output")
    require(review_0032.get("nonBlockingExternalGovernanceWarning", {}).get("status") ==
            "PRESERVED_NON_BLOCKING",
            "episode 0032 external governance warning not preserved as non-blocking")
    for evidence_ref in review_0032.get("curatorReviewedArtifacts", []):
        local_ref(evidence_ref, "episode 0032 curator-reviewed artifact")
    for evidence_ref in review_0032.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0032 reviewed evidence")

    curator_trace_0032 = curator_provenance_0032.get("sealedTrace", {})
    resolved_curator_0032 = {
        name: trace_ref(curator_trace_0032.get(name, {}), "episode 0032 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0032.values()):
        curator_seal_0032 = load(resolved_curator_0032["seal"])
        curator_metadata_0032 = load(resolved_curator_0032["metadata"])
        require(curator_seal_0032.get("complete") is True and curator_seal_0032.get("exitCode") == 0,
                "episode 0032 curator trace seal is incomplete or failed")
        require(curator_seal_0032.get("eventsSha256") == curator_trace_0032["events"].get("sha256") and
                curator_seal_0032.get("metadataSha256") == curator_trace_0032["metadata"].get("sha256"),
                "episode 0032 curator seal digest mismatch")
        require(curator_metadata_0032.get("agent") == "dataset-curator" and
                curator_metadata_0032.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0032.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0032 curator agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_curator_0032["events"], curator_seal_0032,
                          "episode 0032 curator approval")
        require(audit_event_pairs(resolved_curator_0032["events"],
                                  "episode 0032 curator approval") == (40, 40, 40),
                "episode 0032 curator trace tool proof is not 40/40/40")
        curator_events_text_0032 = resolved_curator_0032["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"sftDecision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0032,
            expected_sft_hash_0032,
            expected_runtime_registry_0032,
            expected_delegation_registry_0032,
            "kms-destruction-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0032,
                    f"episode 0032 curator trace lacks decision binding {expected_decision_text}")

    source_trace_0032 = entry_0032.get("sealedTraceArtifacts", {})
    resolved_source_0032 = {
        name: trace_ref(source_trace_0032.get(name, {}), "episode 0032 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0032.values()):
        source_seal_0032 = load(resolved_source_0032["seal"])
        source_metadata_0032 = load(resolved_source_0032["metadata"])
        require(source_seal_0032.get("complete") is True and source_seal_0032.get("exitCode") == 0,
                "episode 0032 source trace seal is incomplete or failed")
        require(source_seal_0032.get("eventsSha256") == source_trace_0032["events"].get("sha256") and
                source_seal_0032.get("metadataSha256") == source_trace_0032["metadata"].get("sha256"),
                "episode 0032 source seal digest mismatch")
        require(source_metadata_0032.get("agent") == "spec-driven" and
                source_metadata_0032.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0032.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0032 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0032["events"], source_seal_0032,
                          "episode 0032 source trace")
        require(audit_event_pairs(resolved_source_0032["events"],
                                  "episode 0032 source trace") == (55, 55, 55),
                "episode 0032 source trace tool proof is not 55/55/55")
        source_events_text_0032 = resolved_source_0032["events"].read_text(encoding="utf-8")
        require(expected_runtime_registry_0032 in source_events_text_0032 and
                expected_delegation_registry_0032 in source_events_text_0032,
                "episode 0032 source trace does not preserve both registry fingerprints")

    promotion_0032 = load(DATASET / "artifacts/0032-destruction-operation-id-opaque-token/sft-promotion.json")
    require(promotion_0032.get("status") == "CURATED_SFT",
            "episode 0032 promotion status mismatch")
    require(promotion_0032.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0032 and
            promotion_0032.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0032 promotion approved hash mismatch")
    require(promotion_0032.get("independentCuration", {}).get("reviewSha256") == digest(review_0032_path),
            "episode 0032 promotion review hash mismatch")
    require(promotion_0032.get("partitionFamily") == "kms-destruction-operation-identity" and
            promotion_0032.get("coPartitionWith") == expected_co_partition_0032,
            "episode 0032 promotion partition mismatch")
    promotion_registry_0032 = promotion_0032.get("toolRegistryProvenanceWarning", {})
    require(promotion_registry_0032.get("runtimeFingerprint") == expected_runtime_registry_0032 and
            promotion_registry_0032.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0032 and
            promotion_registry_0032.get("status") == "NON_BLOCKING" and
            promotion_registry_0032.get("valuesPreservedWithoutNormalization") is True,
            "episode 0032 promotion registry warning mismatch")
    require(promotion_0032.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0032.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0032 promotion emitted an unauthorized output")

    # Episode 0033 was promoted only after a fresh independent rereview of the
    # corrected SFT chronology. Preserve the rejected derivation and correction
    # overlay while exporting the exact corrected bytes under kms-key-metadata.
    episode_0033_id = "0033-keymetadata-permits-content-signing"
    entry_0033 = by_id.get(episode_0033_id, {})
    raw_0033 = DATASET / "raw/v2/0033-keymetadata-permits-content-signing.json"
    reviewed_0033 = DATASET / "curated/quarantine/0033-keymetadata-permits-content-signing.json"
    promoted_0033 = DATASET / "curated/sft/0033-keymetadata-permits-content-signing.json"
    correction_0033 = DATASET / "artifacts/0033-keymetadata-permits-content-signing/curator-correction-overlay.json"
    review_0033_path = DATASET / "artifacts/final-curation/0033-independent-review.json"
    promotion_0033_path = DATASET / "artifacts/0033-keymetadata-permits-content-signing/sft-promotion.json"
    expected_raw_hash_0033 = "0d9fea787d92b9770f408fdf119942801f0cc701259de76326e5a8f5d24dba56"
    expected_sft_hash_0033 = "12272186017d10ae69b6b654fb1a57582c607b91baa6d6673797cd6c43f2f9f9"
    expected_correction_hash_0033 = "768b2100fcac86971edf992296929cd014b0c12855ade24d7fe80824db4cdb76"
    expected_source_seal_0033 = "63087895805d180b5a25e79ae8f68cd1eff51982b63b6ef6d5fdab434b5a05a1"
    expected_curator_trace_0033 = "44255877-e505-45e8-bd07-59195932b627"
    expected_curator_seal_0033 = "4cfb410948a4c7477ed8aee085b65153288bd6a89e9bdcdc1cbe5e8ed74f78d8"
    expected_runtime_registry_0033 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_delegation_registry_0033 = "58f9fb4ff63c4ac748fcf030b843b8687a38b4aab2362dd8974d2b5b32f7776b"
    expected_co_partition_0033 = [
        "0019-key-metadata-immutable-snapshot",
        "0023-key-metadata-audit-backed-activation",
        "0026-keymetadata-operator-disable",
        "0030-keymetadata-begin-terminal-destruction",
        "0031-keymetadata-complete-terminal-destruction",
    ]
    require(raw_0033.is_file() and reviewed_0033.is_file() and promoted_0033.is_file(),
            "episode 0033 raw/promoted/reviewed artifact missing")
    if raw_0033.is_file():
        require(digest(raw_0033) == expected_raw_hash_0033,
                "episode 0033 raw hash differs from curator-reviewed hash")
    if reviewed_0033.is_file() and promoted_0033.is_file():
        require(reviewed_0033.read_bytes() == promoted_0033.read_bytes(),
                "episode 0033 export differs from byte-reviewed corrected artifact")
        require(digest(promoted_0033) == expected_sft_hash_0033 and promoted_0033.stat().st_size == 20562,
                "episode 0033 promoted SFT hash or size differs from curator-approved artifact")
    require(correction_0033.is_file() and digest(correction_0033) == expected_correction_hash_0033,
            "episode 0033 correction overlay hash mismatch")

    require(entry_0033.get("sha256") == expected_raw_hash_0033,
            "episode 0033 manifest raw hash mismatch")
    require(entry_0033.get("continuationFamily") == "kms-key-metadata" and
            entry_0033.get("partitionFamily") == "kms-key-metadata" and
            entry_0033.get("coPartitionWith") == expected_co_partition_0033,
            "episode 0033 partition constraint mismatch")
    require(entry_0033.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0033.get("promotionBlocked") is False and
            entry_0033.get("independentCuratorReviewRequested") is False and
            entry_0033.get("curatorRereviewRequired") is False,
            "episode 0033 curation gate mismatch")
    require(entry_0033.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0033.get("rlSidecar", {}).get("status") == "NOT_EMITTED",
            "episode 0033 unauthorized eligibility or RL status")
    require(not (DATASET / "evaluation/0033-keymetadata-permits-content-signing.json").exists() and
            not (DATASET / "rl/v1/sidecars/0033-keymetadata-permits-content-signing.json").exists() and
            not (DATASET / "rl/v1/preferences/0033-keymetadata-permits-content-signing.json").exists(),
            "episode 0033 emitted an unauthorized RL/preference/evaluation artifact")
    curator_decision_0033 = entry_0033.get("curatorDecision", {})
    require(curator_decision_0033.get("status") == "APPROVED" and
            curator_decision_0033.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0033.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0033.get("traceId") == expected_curator_trace_0033 and
            curator_decision_0033.get("curatorSealSha256") == expected_curator_seal_0033,
            "episode 0033 manifest curator decision binding mismatch")
    registry_0033 = entry_0033.get("toolRegistryProvenance", {})
    require(registry_0033.get("runtimeFingerprint") == expected_runtime_registry_0033 and
            registry_0033.get("delegationAndHandoffFingerprint") == expected_delegation_registry_0033 and
            registry_0033.get("disposition") == "NON_BLOCKING_PROVENANCE_WARNING" and
            registry_0033.get("valuesPreservedWithoutNormalization") is True,
            "episode 0033 manifest registry provenance mismatch")

    review_0033 = load(review_0033_path)
    require(review_0033.get("decision") == "CURATED_SFT" and
            review_0033.get("partitionFamily") == "kms-key-metadata" and
            review_0033.get("coPartitionWith") == expected_co_partition_0033,
            "episode 0033 independent review decision or partition mismatch")
    curator_provenance_0033 = review_0033.get("curatorProvenance", {})
    require(curator_provenance_0033.get("curatorStatus") == "APPROVED" and
            curator_provenance_0033.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_provenance_0033.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_provenance_0033.get("decisionTraceId") == expected_curator_trace_0033 and
            curator_provenance_0033.get("reviewedRepositoryHead") == "c4158dee92df1f66fcc9ed826339c428277b6945" and
            curator_provenance_0033.get("reviewedRepositoryTree") == "8c691aa664e56d0ad6a1ca8a074ac04f6fc7cc05",
            "episode 0033 curator decision provenance mismatch")
    require(review_0033.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0033 and
            review_0033.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0033 and
            review_0033.get("approvedExport", {}).get("sha256") == expected_sft_hash_0033 and
            review_0033.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0033 review source or export hash binding mismatch")
    require(review_0033.get("correctionHistory", {}).get("correctionOverlay", {}).get("sha256") == expected_correction_hash_0033,
            "episode 0033 review correction binding mismatch")
    require(not review_0033.get("blockingFindings") and
            review_0033.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            review_0033.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0033 review contains blockers or unauthorized output")
    for evidence_ref in review_0033.get("reviewedEvidence", []):
        local_ref(evidence_ref, "episode 0033 reviewed evidence")

    curator_trace_0033 = curator_provenance_0033.get("sealedTrace", {})
    require(curator_trace_0033.get("seal", {}).get("sha256") == expected_curator_seal_0033,
            "episode 0033 curator seal hash mismatch")
    resolved_curator_0033 = {
        name: trace_ref(curator_trace_0033.get(name, {}), "episode 0033 curator approval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0033.values()):
        curator_seal_0033 = load(resolved_curator_0033["seal"])
        curator_metadata_0033 = load(resolved_curator_0033["metadata"])
        require(curator_seal_0033.get("complete") is True and curator_seal_0033.get("exitCode") == 0,
                "episode 0033 curator trace seal is incomplete or failed")
        require(curator_metadata_0033.get("agent") == "dataset-curator" and
                curator_metadata_0033.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0033.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0033.get("initialGit", {}).get("head") == "c4158dee92df1f66fcc9ed826339c428277b6945" and
                curator_metadata_0033.get("initialGit", {}).get("tree") == "8c691aa664e56d0ad6a1ca8a074ac04f6fc7cc05",
                "episode 0033 curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0033["events"], curator_seal_0033,
                          "episode 0033 curator approval")
        require(audit_event_pairs(resolved_curator_0033["events"],
                                  "episode 0033 curator approval") == (49, 49, 49),
                "episode 0033 curator trace tool proof is not 49/49/49")
        curator_events_text_0033 = resolved_curator_0033["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0033,
            expected_sft_hash_0033,
            expected_correction_hash_0033,
            "kms-key-metadata",
        ):
            require(expected_decision_text in curator_events_text_0033,
                    f"episode 0033 curator trace lacks decision binding {expected_decision_text}")

    source_trace_0033 = entry_0033.get("sealedTraceArtifacts", {})
    resolved_source_0033 = {
        name: trace_ref(source_trace_0033.get(name, {}), "episode 0033 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0033.values()):
        source_seal_0033 = load(resolved_source_0033["seal"])
        source_metadata_0033 = load(resolved_source_0033["metadata"])
        require(source_seal_0033.get("complete") is True and source_seal_0033.get("exitCode") == 0,
                "episode 0033 source trace seal is incomplete or failed")
        require(source_metadata_0033.get("agent") == "spec-driven" and
                source_metadata_0033.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0033.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0033 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0033["events"], source_seal_0033,
                          "episode 0033 source trace")
        require(audit_event_pairs(resolved_source_0033["events"],
                                  "episode 0033 source trace") == (41, 41, 41),
                "episode 0033 source trace tool proof is not 41/41/41")

    promotion_0033 = load(promotion_0033_path)
    require(promotion_0033.get("status") == "CURATED_SFT" and
            promotion_0033.get("partitionFamily") == "kms-key-metadata" and
            promotion_0033.get("coPartitionWith") == expected_co_partition_0033 and
            promotion_0033.get("promotionBlocked") is False,
            "episode 0033 promotion status or partition mismatch")
    require(promotion_0033.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0033 and
            promotion_0033.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0033.get("independentCuration", {}).get("reviewSha256") == digest(review_0033_path) and
            promotion_0033.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0033 and
            promotion_0033.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0033,
            "episode 0033 promotion hash binding mismatch")
    require(promotion_0033.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0033.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"},
            "episode 0033 promotion emitted an unauthorized output")
    promotion_ref_0033 = entry_0033.get("promotionEvidence", {})
    local_ref(promotion_ref_0033, "episode 0033 promotion evidence")
    require(promotion_ref_0033.get("sha256") == digest(promotion_0033_path),
            "episode 0033 manifest promotion hash mismatch")

    # Episode 0034 is promoted only through the fresh independent curator
    # decision. Raw V2, both correction overlays, the superseded candidate, and
    # the reviewed quarantine artifact remain hash-bound and unchanged. No
    # RL/preference/evaluation output is authorized.
    episode_0034_id = "0034-sha256-prehashed-digest"
    entry_0034 = by_id.get(episode_0034_id, {})
    raw_0034 = DATASET / "raw/v2/0034-sha256-prehashed-digest.json"
    reviewed_0034 = DATASET / "curated/quarantine/0034-sha256-prehashed-digest.json"
    promoted_0034 = DATASET / "curated/sft/0034-sha256-prehashed-digest.json"
    superseded_0034 = DATASET / (
        "artifacts/0034-sha256-prehashed-digest/superseded/"
        "quarantined-sft-c8f4725bcbc02303289ff869bc7fda16424d8909a3c36cdb94c5542d5af9619f.json"
    )
    prior_overlay_0034 = DATASET / "artifacts/0034-sha256-prehashed-digest/curator-correction-overlay.json"
    latest_overlay_0034 = DATASET / (
        "artifacts/0034-sha256-prehashed-digest/curator-sft-metadata-correction-overlay.json"
    )
    review_0034_path = DATASET / "artifacts/final-curation/0034-independent-review.json"
    promotion_0034_path = DATASET / "artifacts/0034-sha256-prehashed-digest/sft-promotion.json"
    expected_raw_hash_0034 = "edb675529ce9d7e008bdf6e43ced16846663de01fcaec34f8366815cd6501b77"
    expected_superseded_hash_0034 = "c8f4725bcbc02303289ff869bc7fda16424d8909a3c36cdb94c5542d5af9619f"
    expected_sft_hash_0034 = "363c255a9457b89809546631b5ad37eaf7f7d31b7f208e43f0838c400caad8ad"
    expected_prior_overlay_hash_0034 = "945713bd320d104d3ea153e3b7b5f5dac98c5f9d01ea89b5f858987304a5d13e"
    expected_latest_overlay_hash_0034 = "e073ff990137621872f5e733bfe35b72c498c01623d3b6e594521c4815f80c17"
    expected_messages_hash_0034 = "bd63778f665c04c35a221a5d500fbfc852d0183c70086ba9db19c2c5a523c511"
    expected_curator_trace_0034 = "ca0ceb32-81df-4715-ab17-c0c3579cf1f2"
    expected_curator_events_0034 = "a268b97e2e8c563b0dcd0d0412b27255b727890690f21477cd9f63e1b4afe9a5"
    expected_curator_metadata_0034 = "cf385b86fc43b0134e3c9cd8afa038f912d7276dba5ca3aeb46fc36fdb136e55"
    expected_curator_seal_0034 = "77cc3a18a3c14ceb7ddcc42aad9434c061002e7d9d6f85342d086c28faa852a5"

    require(raw_0034.is_file() and digest(raw_0034) == expected_raw_hash_0034 and
            raw_0034.stat().st_size == 37864,
            "episode 0034 immutable raw hash or size mismatch")
    require(prior_overlay_0034.is_file() and digest(prior_overlay_0034) == expected_prior_overlay_hash_0034 and
            prior_overlay_0034.stat().st_size == 10788,
            "episode 0034 prior correction overlay changed")
    require(latest_overlay_0034.is_file() and digest(latest_overlay_0034) == expected_latest_overlay_hash_0034 and
            latest_overlay_0034.stat().st_size == 9488,
            "episode 0034 latest correction overlay changed")
    require(superseded_0034.is_file() and digest(superseded_0034) == expected_superseded_hash_0034 and
            superseded_0034.stat().st_size == 72513,
            "episode 0034 superseded candidate bytes are not preserved")
    require(reviewed_0034.is_file() and digest(reviewed_0034) == expected_sft_hash_0034 and
            reviewed_0034.stat().st_size == 73486,
            "episode 0034 reviewed candidate hash or size mismatch")
    require(promoted_0034.is_file() and digest(promoted_0034) == expected_sft_hash_0034 and
            promoted_0034.stat().st_size == 73486 and
            promoted_0034.read_bytes() == reviewed_0034.read_bytes(),
            "episode 0034 export is not byte-identical to the reviewed candidate")

    reviewed_view_0034 = load(reviewed_0034)
    superseded_view_0034 = load(superseded_0034)
    reviewed_messages_0034 = reviewed_view_0034.get("messages", [])
    superseded_messages_0034 = superseded_view_0034.get("messages", [])
    canonical_messages_0034 = hashlib.sha256(json.dumps(
        reviewed_messages_0034, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0034 = {
        call.get("id")
        for message in reviewed_messages_0034 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0034 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0034 if message.get("role") == "tool"
    }
    require(reviewed_messages_0034 == superseded_messages_0034 and
            len(reviewed_messages_0034) == 93 and
            canonical_messages_0034 == expected_messages_hash_0034,
            "episode 0034 corrected candidate did not preserve exact 93-message chronology")
    require(len(reviewed_call_ids_0034) == 38 and
            reviewed_call_ids_0034 == reviewed_observation_ids_0034,
            "episode 0034 corrected candidate does not preserve 38 structured tool pairs")
    require(reviewed_view_0034.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0034.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0034.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0034 reviewed artifact history was rewritten")
    require("exited 70 because the report directory was absent" in reviewed_view_0034.get("knownIssues", ["", ""])[1] and
            "exited 1 because the report directory was absent" not in reviewed_view_0034.get("knownIssues", ["", ""])[1],
            "episode 0034 corrected knownIssues exit code is missing")

    require(entry_0034.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0034.get("promotionBlocked") is False and
            entry_0034.get("independentCuratorReviewRequested") is False and
            entry_0034.get("curatorRereviewRequired") is False,
            "episode 0034 manifest promotion gate mismatch")
    derived_0034 = entry_0034.get("derivedSftView", {})
    local_ref(derived_0034, "episode 0034 promoted SFT")
    require(derived_0034.get("status") == "CURATED_SFT" and
            derived_0034.get("sha256") == expected_sft_hash_0034 and
            derived_0034.get("reviewedArtifactSha256") == expected_sft_hash_0034 and
            derived_0034.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "episode 0034 manifest promoted SFT reference mismatch")
    superseded_ref_0034 = entry_0034.get("supersededDerivedSftView", {})
    local_ref(superseded_ref_0034, "episode 0034 superseded SFT evidence")
    require(superseded_ref_0034.get("sha256") == expected_superseded_hash_0034 and
            superseded_ref_0034.get("status") == "IMMUTABLE_SUPERSEDED_EVIDENCE",
            "episode 0034 manifest superseded reference mismatch")
    corrections_0034 = entry_0034.get("evidenceCorrections", [])
    require([item.get("sha256") for item in corrections_0034] ==
            [expected_prior_overlay_hash_0034, expected_latest_overlay_hash_0034],
            "episode 0034 manifest correction-overlay chain mismatch")
    for correction_ref_0034 in corrections_0034:
        local_ref(correction_ref_0034, "episode 0034 correction overlay")
    curator_decision_0034 = entry_0034.get("curatorDecision", {})
    require(curator_decision_0034.get("status") == "APPROVED" and
            curator_decision_0034.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0034.get("traceId") == expected_curator_trace_0034 and
            curator_decision_0034.get("reviewedRepositoryHead") == "d40fdaf3d8fcbf5cc2c3876df117de6c97b4702e" and
            curator_decision_0034.get("reviewedRepositoryTree") == "e32e53097ffc80eceaac56d37e1142284303e43d" and
            curator_decision_0034.get("reviewedSftSha256") == expected_sft_hash_0034 and
            curator_decision_0034.get("curatorSealSha256") == expected_curator_seal_0034,
            "episode 0034 approved curator decision binding mismatch")
    rereview_0034 = entry_0034.get("freshRereviewHandoff", {})
    require(rereview_0034.get("required") is False and
            rereview_0034.get("status") == "COMPLETED_APPROVED" and
            rereview_0034.get("decisionTraceId") == expected_curator_trace_0034 and
            rereview_0034.get("artifactSha256") == expected_sft_hash_0034 and
            rereview_0034.get("partitionFamily") == "kms-sha256-prehashed-digest",
            "episode 0034 completed rereview handoff mismatch")

    review_0034 = load(review_0034_path)
    require(review_0034.get("decision") == "CURATED_SFT" and
            review_0034.get("curationStatus") == "CURATED_SFT" and
            review_0034.get("partitionFamily") == "kms-sha256-prehashed-digest" and
            review_0034.get("blockingFindings") == [],
            "episode 0034 final review status or partition mismatch")
    require(review_0034.get("approvedExport", {}).get("sha256") == expected_sft_hash_0034 and
            review_0034.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0034.get("correctionHistory", {}).get("evidenceCorrectionOverlay", {}).get("sha256") == expected_prior_overlay_hash_0034 and
            review_0034.get("correctionHistory", {}).get("metadataCorrectionOverlay", {}).get("sha256") == expected_latest_overlay_hash_0034 and
            review_0034.get("correctionHistory", {}).get("supersededArtifact", {}).get("sha256") == expected_superseded_hash_0034,
            "episode 0034 final review artifact or correction binding mismatch")
    require(review_0034.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0034.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0034 final review emitted an unauthorized output")

    curator_trace_0034 = review_0034.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0034.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0034 and
            curator_trace_0034.get("events", {}).get("sha256") == expected_curator_events_0034 and
            curator_trace_0034.get("metadata", {}).get("sha256") == expected_curator_metadata_0034 and
            curator_trace_0034.get("seal", {}).get("sha256") == expected_curator_seal_0034,
            "episode 0034 final curator trace hash binding mismatch")
    resolved_curator_0034 = {
        name: trace_ref(curator_trace_0034.get(name, {}), "episode 0034 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0034.values()):
        curator_seal_0034 = load(resolved_curator_0034["seal"])
        curator_metadata_0034 = load(resolved_curator_0034["metadata"])
        require(curator_seal_0034.get("complete") is True and curator_seal_0034.get("exitCode") == 0 and
                curator_seal_0034.get("changedFiles") == [],
                "episode 0034 final curator trace is incomplete, failed, or mutating")
        require(curator_metadata_0034.get("agent") == "dataset-curator" and
                curator_metadata_0034.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0034.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0034.get("initialGit", {}).get("head") == "d40fdaf3d8fcbf5cc2c3876df117de6c97b4702e" and
                curator_metadata_0034.get("initialGit", {}).get("tree") == "e32e53097ffc80eceaac56d37e1142284303e43d",
                "episode 0034 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0034["events"], curator_seal_0034,
                          "episode 0034 final curator")
        require(audit_event_pairs(resolved_curator_0034["events"],
                                  "episode 0034 final curator") == (50, 50, 50),
                "episode 0034 final curator tool proof is not 50/50/50")
        curator_events_text_0034 = resolved_curator_0034["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0034,
            expected_sft_hash_0034,
            expected_prior_overlay_hash_0034,
            expected_latest_overlay_hash_0034,
            "kms-sha256-prehashed-digest",
        ):
            require(expected_decision_text in curator_events_text_0034,
                    f"episode 0034 final curator trace lacks decision binding {expected_decision_text}")

    promotion_0034 = load(promotion_0034_path)
    require(promotion_0034.get("status") == "CURATED_SFT" and
            promotion_0034.get("partitionFamily") == "kms-sha256-prehashed-digest" and
            promotion_0034.get("promotionBlocked") is False and
            promotion_0034.get("curatorRereviewRequired") is False,
            "episode 0034 promotion status or partition mismatch")
    require(promotion_0034.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0034 and
            promotion_0034.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0034.get("independentCuration", {}).get("reviewSha256") == digest(review_0034_path) and
            promotion_0034.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0034 and
            promotion_0034.get("correctionBinding", {}).get("evidenceCorrectionOverlaySha256") == expected_prior_overlay_hash_0034 and
            promotion_0034.get("correctionBinding", {}).get("metadataCorrectionOverlaySha256") == expected_latest_overlay_hash_0034,
            "episode 0034 promotion hash binding mismatch")
    require(promotion_0034.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0034.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0034-sha256-prehashed-digest.json").exists() and
            not (DATASET / "rl/v1/sidecars/0034-sha256-prehashed-digest.json").exists() and
            not (DATASET / "rl/v1/preferences/0034-sha256-prehashed-digest.json").exists(),
            "episode 0034 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0034 = entry_0034.get("independentCuration", {})
    local_ref({"path": review_ref_0034.get("reviewPath"),
               "sha256": review_ref_0034.get("reviewSha256"),
               "byteSize": review_ref_0034.get("reviewByteSize")},
              "episode 0034 final review")
    promotion_ref_0034 = entry_0034.get("promotionEvidence", {})
    local_ref(promotion_ref_0034, "episode 0034 promotion evidence")
    require(promotion_ref_0034.get("sha256") == digest(promotion_0034_path),
            "episode 0034 manifest promotion hash mismatch")

    # Episode 0035 is promoted only through fresh independent rereview of the
    # chronology-corrected candidate. Preserve raw V2, the correction overlay,
    # the quarantined reviewed bytes, and superseded evidence unchanged.
    episode_0035_id = "0035-signing-operation-id-canonical-base64url"
    entry_0035 = by_id.get(episode_0035_id, {})
    raw_0035 = DATASET / "raw/v2/0035-signing-operation-id-canonical-base64url.json"
    reviewed_0035 = DATASET / "curated/quarantine/0035-signing-operation-id-canonical-base64url.json"
    promoted_0035 = DATASET / "curated/sft/0035-signing-operation-id-canonical-base64url.json"
    correction_0035 = DATASET / "artifacts/0035-signing-operation-id-canonical-base64url/curator-correction-overlay.json"
    superseded_0035 = DATASET / (
        "artifacts/0035-signing-operation-id-canonical-base64url/superseded/"
        "quarantined-sft-8122072b3d485903460d495383eb29f2d33df8ac9f93d137aad24848f9c8fa70.json"
    )
    review_0035_path = DATASET / "artifacts/final-curation/0035-independent-review.json"
    promotion_0035_path = DATASET / "artifacts/0035-signing-operation-id-canonical-base64url/sft-promotion.json"
    expected_raw_hash_0035 = "380554d562f6a983e36a05477c6f69fdd24abc5d5a3bad7952052cbccdd320aa"
    expected_sft_hash_0035 = "5c34362f9f588367828c54ab2126d82c2995e88a83c2d9f285087b0c7ea5ff49"
    expected_messages_hash_0035 = "811434b29e2a628e8145ebcb5a7603d829b471d9359efa4ccb2817e55b4dfdfe"
    expected_correction_hash_0035 = "84389cfe4ede74101dc7c57bc292ef70794c4a314b800ffe1e587bf80a6b6e22"
    expected_superseded_hash_0035 = "8122072b3d485903460d495383eb29f2d33df8ac9f93d137aad24848f9c8fa70"
    expected_curator_trace_0035 = "536901f2-8db2-4ea0-89cf-9c730634ec59"
    expected_curator_events_0035 = "2b5af20a45e0d5f855068bdf7a8fa7efd462e99f27571f9f747cfada33e0d0a8"
    expected_curator_metadata_0035 = "0b3e489ad37e197ea23245ec290357419c203bef364b973237626e7c00631eb8"
    expected_curator_seal_0035 = "6adc949b9e332b983554f6277aca30dc4d70e24941c203689a8d07d6ffb2a4ae"
    expected_source_seal_0035 = "d5b534b907ec81d3118066aa80ad746ca4c4e724955f89e4df6888fc07bb7322"

    require(raw_0035.is_file() and digest(raw_0035) == expected_raw_hash_0035 and
            raw_0035.stat().st_size == 51895,
            "episode 0035 immutable raw hash or size mismatch")
    require(correction_0035.is_file() and digest(correction_0035) == expected_correction_hash_0035 and
            correction_0035.stat().st_size == 11953,
            "episode 0035 correction overlay changed")
    require(superseded_0035.is_file() and digest(superseded_0035) == expected_superseded_hash_0035 and
            superseded_0035.stat().st_size == 68174,
            "episode 0035 superseded candidate bytes are not preserved")
    require(reviewed_0035.is_file() and digest(reviewed_0035) == expected_sft_hash_0035 and
            reviewed_0035.stat().st_size == 69374,
            "episode 0035 reviewed candidate hash or size mismatch")
    require(promoted_0035.is_file() and digest(promoted_0035) == expected_sft_hash_0035 and
            promoted_0035.stat().st_size == 69374 and
            promoted_0035.read_bytes() == reviewed_0035.read_bytes(),
            "episode 0035 export is not byte-identical to the reviewed candidate")

    reviewed_view_0035 = load(reviewed_0035)
    reviewed_messages_0035 = reviewed_view_0035.get("messages", [])
    canonical_messages_0035 = hashlib.sha256(json.dumps(
        reviewed_messages_0035, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0035 = {
        call.get("id")
        for message in reviewed_messages_0035 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0035 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0035 if message.get("role") == "tool"
    }
    expected_first_completion_0035 = (
        "call_gottkUEIjMaXmfjhdohSVcKE|fc_0ab579188459cd82016a563b4ece648191bf974535c6caf5a3"
    )
    expected_second_completion_0035 = (
        "call_D4Ny42rsOo8ulDCz4qSTK6EE|fc_0ab579188459cd82016a563b4ece4881918a4624147e540982"
    )
    require(len(reviewed_messages_0035) == 74 and
            canonical_messages_0035 == expected_messages_hash_0035 and
            reviewed_messages_0035[36].get("tool_call_id") == expected_first_completion_0035 and
            reviewed_messages_0035[37].get("tool_call_id") == expected_second_completion_0035,
            "episode 0035 corrected 74-message chronology or canonical hash mismatch")
    require(len(reviewed_call_ids_0035) == 37 and
            reviewed_call_ids_0035 == reviewed_observation_ids_0035,
            "episode 0035 corrected candidate does not preserve 37 structured tool pairs")
    require(reviewed_view_0035.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0035.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0035.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0035 reviewed quarantine history was rewritten")

    require(entry_0035.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0035.get("promotionBlocked") is False and
            entry_0035.get("independentCuratorReviewRequested") is False and
            entry_0035.get("curatorRereviewRequired") is False,
            "episode 0035 manifest promotion gate mismatch")
    require(entry_0035.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0035.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0035.get("coPartitionWith") is None,
            "episode 0035 manifest partition family mismatch")
    derived_0035 = entry_0035.get("derivedSftView", {})
    local_ref(derived_0035, "episode 0035 promoted SFT")
    require(derived_0035.get("status") == "CURATED_SFT" and
            derived_0035.get("sha256") == expected_sft_hash_0035 and
            derived_0035.get("reviewedArtifactSha256") == expected_sft_hash_0035 and
            derived_0035.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "episode 0035 manifest promoted SFT reference mismatch")
    correction_refs_0035 = entry_0035.get("evidenceCorrections", [])
    require([item.get("sha256") for item in correction_refs_0035] == [expected_correction_hash_0035],
            "episode 0035 manifest correction-overlay binding mismatch")
    for correction_ref_0035 in correction_refs_0035:
        local_ref(correction_ref_0035, "episode 0035 correction overlay")
    superseded_ref_0035 = entry_0035.get("supersededDerivedSftView", {})
    local_ref(superseded_ref_0035, "episode 0035 superseded SFT evidence")
    require(superseded_ref_0035.get("sha256") == expected_superseded_hash_0035 and
            superseded_ref_0035.get("status") == "IMMUTABLE_SUPERSEDED_EVIDENCE",
            "episode 0035 manifest superseded reference mismatch")
    curator_decision_0035 = entry_0035.get("curatorDecision", {})
    require(curator_decision_0035.get("status") == "APPROVED" and
            curator_decision_0035.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0035.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0035.get("traceId") == expected_curator_trace_0035 and
            curator_decision_0035.get("reviewedRepositoryHead") == "6e96299d251228b74e6a317aaa3ec81005d6fdfd" and
            curator_decision_0035.get("reviewedRepositoryTree") == "c9f36b31f2e854b87b48212525ef7be291a3663c" and
            curator_decision_0035.get("reviewedRawSha256") == expected_raw_hash_0035 and
            curator_decision_0035.get("reviewedSftSha256") == expected_sft_hash_0035 and
            curator_decision_0035.get("reviewedCorrectionOverlaySha256") == expected_correction_hash_0035 and
            curator_decision_0035.get("curatorSealSha256") == expected_curator_seal_0035,
            "episode 0035 approved curator decision binding mismatch")
    rereview_0035 = entry_0035.get("freshRereviewHandoff", {})
    require(rereview_0035.get("required") is False and
            rereview_0035.get("status") == "COMPLETED_APPROVED" and
            rereview_0035.get("decisionTraceId") == expected_curator_trace_0035 and
            rereview_0035.get("artifactSha256") == expected_sft_hash_0035 and
            rereview_0035.get("correctionOverlaySha256") == expected_correction_hash_0035 and
            rereview_0035.get("partitionFamily") == "kms-signing-operation-identity",
            "episode 0035 completed rereview handoff mismatch")

    review_0035 = load(review_0035_path)
    require(review_0035.get("decision") == "CURATED_SFT" and
            review_0035.get("curationStatus") == "CURATED_SFT" and
            review_0035.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0035.get("coPartitionWith") == [] and
            review_0035.get("blockingFindings") == [],
            "episode 0035 final review status or partition mismatch")
    require(review_0035.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0035 and
            review_0035.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0035 and
            review_0035.get("approvedExport", {}).get("sha256") == expected_sft_hash_0035 and
            review_0035.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0035.get("correctionHistory", {}).get("correctionOverlay", {}).get("sha256") == expected_correction_hash_0035 and
            review_0035.get("correctionHistory", {}).get("supersededArtifact", {}).get("sha256") == expected_superseded_hash_0035,
            "episode 0035 final review source/export/correction binding mismatch")
    require(review_0035.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0035.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0035 final review emitted an unauthorized output")
    for reviewed_ref_0035 in review_0035.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0035.get("id") != "manifest-at-review":
            local_ref(reviewed_ref_0035, "episode 0035 curator-reviewed artifact")
    historical_manifest_ref_0035 = next(
        (item for item in review_0035.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0035.get("sha256") ==
            "c6057d25e5a68cf1e445000a84f53305567c9bf16fe1bf6eafb54c1131470079" and
            historical_manifest_ref_0035.get("byteSize") == 187865,
            "episode 0035 historical manifest-at-review binding mismatch")

    curator_trace_0035 = review_0035.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0035.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0035 and
            curator_trace_0035.get("events", {}).get("sha256") == expected_curator_events_0035 and
            curator_trace_0035.get("metadata", {}).get("sha256") == expected_curator_metadata_0035 and
            curator_trace_0035.get("seal", {}).get("sha256") == expected_curator_seal_0035,
            "episode 0035 final curator trace hash binding mismatch")
    resolved_curator_0035 = {
        name: trace_ref(curator_trace_0035.get(name, {}), "episode 0035 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0035.values()):
        curator_seal_0035 = load(resolved_curator_0035["seal"])
        curator_metadata_0035 = load(resolved_curator_0035["metadata"])
        require(curator_seal_0035.get("complete") is True and curator_seal_0035.get("exitCode") == 0 and
                curator_seal_0035.get("changedFiles") == [],
                "episode 0035 final curator trace is incomplete, failed, or mutating")
        require(curator_metadata_0035.get("agent") == "dataset-curator" and
                curator_metadata_0035.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0035.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0035.get("initialGit", {}).get("head") == "6e96299d251228b74e6a317aaa3ec81005d6fdfd" and
                curator_metadata_0035.get("initialGit", {}).get("tree") == "c9f36b31f2e854b87b48212525ef7be291a3663c",
                "episode 0035 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0035["events"], curator_seal_0035,
                          "episode 0035 final curator")
        require(audit_event_pairs(resolved_curator_0035["events"],
                                  "episode 0035 final curator") == (50, 50, 50),
                "episode 0035 final curator tool proof is not 50/50/50")
        curator_events_text_0035 = resolved_curator_0035["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0035,
            expected_sft_hash_0035,
            expected_correction_hash_0035,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0035,
                    f"episode 0035 final curator trace lacks decision binding {expected_decision_text}")

    source_trace_0035 = entry_0035.get("sealedTraceArtifacts", {})
    resolved_source_0035 = {
        name: trace_ref(source_trace_0035.get(name, {}), "episode 0035 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0035.values()):
        source_seal_0035 = load(resolved_source_0035["seal"])
        source_metadata_0035 = load(resolved_source_0035["metadata"])
        require(source_seal_0035.get("complete") is True and source_seal_0035.get("exitCode") == 0,
                "episode 0035 source trace seal is incomplete or failed")
        require(source_metadata_0035.get("agent") == "spec-driven" and
                source_metadata_0035.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0035.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0035 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0035["events"], source_seal_0035,
                          "episode 0035 source trace")
        require(audit_event_pairs(resolved_source_0035["events"],
                                  "episode 0035 source trace") == (61, 61, 61),
                "episode 0035 source trace tool proof is not 61/61/61")

    promotion_0035 = load(promotion_0035_path)
    require(promotion_0035.get("status") == "CURATED_SFT" and
            promotion_0035.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0035.get("coPartitionWith") == [] and
            promotion_0035.get("promotionBlocked") is False and
            promotion_0035.get("curatorRereviewRequired") is False,
            "episode 0035 promotion status or partition mismatch")
    require(promotion_0035.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0035 and
            promotion_0035.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0035.get("independentCuration", {}).get("reviewSha256") == digest(review_0035_path) and
            promotion_0035.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0035 and
            promotion_0035.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0035 and
            promotion_0035.get("correctionBinding", {}).get("correctionOverlaySha256") == expected_correction_hash_0035 and
            promotion_0035.get("correctionBinding", {}).get("supersededArtifactSha256") == expected_superseded_hash_0035,
            "episode 0035 promotion hash binding mismatch")
    require(promotion_0035.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0035.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0035-signing-operation-id-canonical-base64url.json").exists() and
            not (DATASET / "rl/v1/sidecars/0035-signing-operation-id-canonical-base64url.json").exists() and
            not (DATASET / "rl/v1/preferences/0035-signing-operation-id-canonical-base64url.json").exists(),
            "episode 0035 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0035 = entry_0035.get("independentCuration", {})
    local_ref({"path": review_ref_0035.get("reviewPath"),
               "sha256": review_ref_0035.get("reviewSha256"),
               "byteSize": review_ref_0035.get("reviewByteSize")},
              "episode 0035 final review")
    promotion_ref_0035 = entry_0035.get("promotionEvidence", {})
    local_ref(promotion_ref_0035, "episode 0035 promotion evidence")
    require(promotion_ref_0035.get("sha256") == digest(promotion_0035_path),
            "episode 0035 manifest promotion hash mismatch")

    # Episode 0036 is promoted only through the independent curator approval
    # of the exact quarantined bytes. Preserve raw, quarantine, and evidence.
    episode_0036_id = "0036-signing-operation-kind-sign-content"
    entry_0036 = by_id.get(episode_0036_id, {})
    raw_0036 = DATASET / "raw/v2/0036-signing-operation-kind-sign-content.json"
    reviewed_0036 = DATASET / "curated/quarantine/0036-signing-operation-kind-sign-content.json"
    promoted_0036 = DATASET / "curated/sft/0036-signing-operation-kind-sign-content.json"
    review_0036_path = DATASET / "artifacts/final-curation/0036-independent-review.json"
    promotion_0036_path = DATASET / "artifacts/0036-signing-operation-kind-sign-content/sft-promotion.json"
    expected_raw_hash_0036 = "1bc468a4303685dc0fa9b2f6dadc7eb7cd8b00a0e009016755789f3e70a8b1f5"
    expected_sft_hash_0036 = "f202ac89e6d3588240c2efd63fc34480f3eeae4460624c2b29c4e58b0f508263"
    expected_messages_hash_0036 = "a9899e3e8ee4eeb99f85ab08a1c2dd4183637f8d90e293eac5cc07568a25cc0b"
    expected_review_hash_0036 = "6dede8fcf35737c4ee5353757fd1e639ae9b7b9304a36d667afb658eec9b36bf"
    expected_promotion_hash_0036 = "a5dc236118733e5c4b8e7c1bf95a0281def5fb57f25d54e7bac3eeed86d5095f"
    expected_curator_trace_0036 = "6891cd0a-f2b5-46b6-be61-d778a4bc49a4"
    expected_curator_events_0036 = "c97366e872c735ff82f0b6e747296997872e059e408dff56266a8051b63375c7"
    expected_curator_metadata_0036 = "b522e41634228960d2ece022b6fa3a82a54a5c677faf1d2f845631d7bdd4ce45"
    expected_curator_seal_0036 = "c3a892a56dbb9a5ef54c833cca749ea0fd549d5852437349c3ef4f996851c538"
    expected_source_seal_0036 = "ae97eafb44d72f69a0739522ec056b64701cdc068e684a58e53184b592c89ad9"

    require(raw_0036.is_file() and digest(raw_0036) == expected_raw_hash_0036 and
            raw_0036.stat().st_size == 47947,
            "episode 0036 immutable raw hash or size mismatch")
    require(reviewed_0036.is_file() and digest(reviewed_0036) == expected_sft_hash_0036 and
            reviewed_0036.stat().st_size == 64270,
            "episode 0036 reviewed quarantine hash or size mismatch")
    require(promoted_0036.is_file() and digest(promoted_0036) == expected_sft_hash_0036 and
            promoted_0036.stat().st_size == 64270 and
            promoted_0036.read_bytes() == reviewed_0036.read_bytes(),
            "episode 0036 export is not byte-identical to the reviewed quarantine")
    require(review_0036_path.is_file() and digest(review_0036_path) == expected_review_hash_0036 and
            review_0036_path.stat().st_size == 8478,
            "episode 0036 final review hash or size mismatch")
    require(promotion_0036_path.is_file() and digest(promotion_0036_path) == expected_promotion_hash_0036 and
            promotion_0036_path.stat().st_size == 3813,
            "episode 0036 promotion overlay hash or size mismatch")

    reviewed_view_0036 = load(reviewed_0036)
    reviewed_messages_0036 = reviewed_view_0036.get("messages", [])
    canonical_messages_0036 = hashlib.sha256(json.dumps(
        reviewed_messages_0036, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0036 = {
        call.get("id")
        for message in reviewed_messages_0036 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0036 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0036 if message.get("role") == "tool"
    }
    require(len(reviewed_messages_0036) == 60 and
            canonical_messages_0036 == expected_messages_hash_0036 and
            len(reviewed_call_ids_0036) == 29 and
            reviewed_call_ids_0036 == reviewed_observation_ids_0036,
            "episode 0036 reviewed candidate chronology, canonical hash, or pairing mismatch")
    require(reviewed_view_0036.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0036.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0036.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0036 reviewed quarantine history was rewritten")

    require(entry_0036.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0036.get("promotionBlocked") is False and
            entry_0036.get("independentCuratorReviewRequested") is False and
            entry_0036.get("curatorRereviewRequired") is False,
            "episode 0036 manifest promotion gate mismatch")
    require(entry_0036.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0036.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0036.get("coPartitionWith") == ["0035-signing-operation-id-canonical-base64url"],
            "episode 0036 manifest partition family mismatch")
    derived_0036 = entry_0036.get("derivedSftView", {})
    local_ref(derived_0036, "episode 0036 promoted SFT")
    require(derived_0036.get("status") == "CURATED_SFT" and
            derived_0036.get("sha256") == expected_sft_hash_0036 and
            derived_0036.get("reviewedArtifactSha256") == expected_sft_hash_0036 and
            derived_0036.get("messagesCanonicalSha256") == expected_messages_hash_0036,
            "episode 0036 manifest promoted SFT reference mismatch")
    curator_decision_0036 = entry_0036.get("curatorDecision", {})
    require(curator_decision_0036.get("status") == "APPROVED" and
            curator_decision_0036.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0036.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0036.get("traceId") == expected_curator_trace_0036 and
            curator_decision_0036.get("reviewedRepositoryHead") == "d9485a6d0b374644c3d112e6b317a05f15d20cc7" and
            curator_decision_0036.get("reviewedRepositoryTree") == "986df0407cc6429ddc0afdefb3205a0bec2cdd3d" and
            curator_decision_0036.get("reviewedRawSha256") == expected_raw_hash_0036 and
            curator_decision_0036.get("reviewedSftSha256") == expected_sft_hash_0036 and
            curator_decision_0036.get("curatorSealSha256") == expected_curator_seal_0036,
            "episode 0036 approved curator decision binding mismatch")

    review_0036 = load(review_0036_path)
    require(review_0036.get("decision") == "CURATED_SFT" and
            review_0036.get("curationStatus") == "CURATED_SFT" and
            review_0036.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0036.get("coPartitionWith") == ["0035-signing-operation-id-canonical-base64url"] and
            review_0036.get("blockingFindings") == [],
            "episode 0036 final review status, partition, or blockers mismatch")
    require(review_0036.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0036 and
            review_0036.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0036 and
            review_0036.get("approvedExport", {}).get("sha256") == expected_sft_hash_0036 and
            review_0036.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0036 final review source/export binding mismatch")
    require(review_0036.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0036.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0036 final review emitted an unauthorized output")
    for reviewed_ref_0036 in review_0036.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0036.get("id") != "manifest-at-review":
            local_ref(reviewed_ref_0036, "episode 0036 curator-reviewed artifact")
    historical_manifest_ref_0036 = next(
        (item for item in review_0036.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0036.get("sha256") ==
            "ca644ad251f102c90851ab3313847e6c37dcd23aa747cad8d9edc1bc711bc448" and
            historical_manifest_ref_0036.get("byteSize") == 195498,
            "episode 0036 historical manifest-at-review binding mismatch")

    curator_trace_0036 = review_0036.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0036.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0036 and
            curator_trace_0036.get("events", {}).get("sha256") == expected_curator_events_0036 and
            curator_trace_0036.get("metadata", {}).get("sha256") == expected_curator_metadata_0036 and
            curator_trace_0036.get("seal", {}).get("sha256") == expected_curator_seal_0036,
            "episode 0036 final curator trace hash binding mismatch")
    resolved_curator_0036 = {
        name: trace_ref(curator_trace_0036.get(name, {}), "episode 0036 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0036.values()):
        curator_seal_0036 = load(resolved_curator_0036["seal"])
        curator_metadata_0036 = load(resolved_curator_0036["metadata"])
        require(curator_seal_0036.get("complete") is True and curator_seal_0036.get("exitCode") == 0 and
                curator_seal_0036.get("changedFiles") == [],
                "episode 0036 final curator trace is incomplete, failed, or mutating")
        require(curator_metadata_0036.get("agent") == "dataset-curator" and
                curator_metadata_0036.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0036.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0036.get("initialGit", {}).get("head") == "d9485a6d0b374644c3d112e6b317a05f15d20cc7" and
                curator_metadata_0036.get("initialGit", {}).get("tree") == "986df0407cc6429ddc0afdefb3205a0bec2cdd3d",
                "episode 0036 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0036["events"], curator_seal_0036,
                          "episode 0036 final curator")
        require(audit_event_pairs(resolved_curator_0036["events"],
                                  "episode 0036 final curator") == (40, 40, 40),
                "episode 0036 final curator tool proof is not 40/40/40")
        curator_events_text_0036 = resolved_curator_0036["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0036,
            expected_sft_hash_0036,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0036,
                    f"episode 0036 final curator trace lacks decision binding {expected_decision_text}")

    source_trace_0036 = entry_0036.get("sealedTraceArtifacts", {})
    resolved_source_0036 = {
        name: trace_ref(source_trace_0036.get(name, {}), "episode 0036 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0036.values()):
        source_seal_0036 = load(resolved_source_0036["seal"])
        source_metadata_0036 = load(resolved_source_0036["metadata"])
        require(source_seal_0036.get("complete") is True and source_seal_0036.get("exitCode") == 0,
                "episode 0036 source trace seal is incomplete or failed")
        require(source_metadata_0036.get("agent") == "spec-driven" and
                source_metadata_0036.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0036.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0036 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0036["events"], source_seal_0036,
                          "episode 0036 source trace")
        require(audit_event_pairs(resolved_source_0036["events"],
                                  "episode 0036 source trace") == (51, 51, 51),
                "episode 0036 source trace tool proof is not 51/51/51")

    promotion_0036 = load(promotion_0036_path)
    require(promotion_0036.get("status") == "CURATED_SFT" and
            promotion_0036.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0036.get("coPartitionWith") == ["0035-signing-operation-id-canonical-base64url"] and
            promotion_0036.get("promotionBlocked") is False and
            promotion_0036.get("curatorRereviewRequired") is False,
            "episode 0036 promotion status, partition, or rereview gate mismatch")
    require(promotion_0036.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0036 and
            promotion_0036.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0036.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0036 and
            promotion_0036.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0036 and
            promotion_0036.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0036,
            "episode 0036 promotion hash binding mismatch")
    require(promotion_0036.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0036.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0036-signing-operation-kind-sign-content.json").exists() and
            not (DATASET / "rl/v1/sidecars/0036-signing-operation-kind-sign-content.json").exists() and
            not (DATASET / "rl/v1/preferences/0036-signing-operation-kind-sign-content.json").exists(),
            "episode 0036 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0036 = entry_0036.get("independentCuration", {})
    local_ref({"path": review_ref_0036.get("reviewPath"),
               "sha256": review_ref_0036.get("reviewSha256"),
               "byteSize": review_ref_0036.get("reviewByteSize")},
              "episode 0036 final review")
    promotion_ref_0036 = entry_0036.get("promotionEvidence", {})
    local_ref(promotion_ref_0036, "episode 0036 promotion evidence")
    require(promotion_ref_0036.get("sha256") == digest(promotion_0036_path),
            "episode 0036 manifest promotion hash mismatch")

    # Episode 0037 is promoted only through fresh independent rereview of the
    # replay-prerequisite correction. Raw, quarantine, and correction overlay
    # remain immutable; the standard SFT export is the exact reviewed bytes.
    episode_0037_id = "0037-signing-request-fingerprint-opaque-32-byte"
    entry_0037 = by_id.get(episode_0037_id, {})
    raw_0037 = DATASET / "raw/v2/0037-signing-request-fingerprint-opaque-32-byte.json"
    reviewed_0037 = DATASET / "curated/quarantine/0037-signing-request-fingerprint-opaque-32-byte.json"
    promoted_0037 = DATASET / "curated/sft/0037-signing-request-fingerprint-opaque-32-byte.json"
    correction_0037 = DATASET / "artifacts/0037-signing-request-fingerprint-opaque-32-byte/curator-correction-overlay.json"
    review_0037_path = DATASET / "artifacts/final-curation/0037-independent-review.json"
    promotion_0037_path = DATASET / "artifacts/0037-signing-request-fingerprint-opaque-32-byte/sft-promotion.json"
    expected_raw_hash_0037 = "b3f0bcecdd86ffe304f8775f73918aa81a1abc8e7e3e965b1e8f0534eac4fc57"
    expected_sft_hash_0037 = "a00d58890dbf713519db1edc5a75f2d01f9d4f4def4dbb411e9aafe03193a17f"
    expected_correction_hash_0037 = "cfbf040cad6cf8e404c1bf31be067ed161371ce75db87c30019d516c1841f0f6"
    expected_messages_hash_0037 = "c94793a43d4813491ddc0f9622239ef29bd6b417ac4995d92e0fb9134957ff7a"
    expected_review_hash_0037 = "c112c5745c14c4a54afcbf26c5458721dd4529b95696a11560e77454e095d444"
    expected_promotion_hash_0037 = "7efe0ffabc242aa3c55be28c18fa9c6259292922b2cc51050ba5abe7246b0f70"
    expected_curator_trace_0037 = "1fb32db8-cc5d-4f6e-8346-857cd390c9c8"
    expected_curator_events_0037 = "3157f9520e616bc7fe5ea9bf592563acf397622c7a43a928b0f077d4c599b319"
    expected_curator_metadata_0037 = "7befb4094c162de47dcb2847364ed24e3f4e91986197756d3ff0af52e45cc375"
    expected_curator_seal_0037 = "244c48faf9f90f1d71e097e9aa6c29cfa973dc85431a4cfd5ccc5da2604c6ad7"
    expected_source_seal_0037 = "a677b39f4e76878b5c14898431cef4456230603a686c765ce7a3e95534e1edfb"
    expected_co_partition_0037 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
    ]

    require(raw_0037.is_file() and digest(raw_0037) == expected_raw_hash_0037 and
            raw_0037.stat().st_size == 57597,
            "episode 0037 immutable raw hash or size mismatch")
    require(reviewed_0037.is_file() and digest(reviewed_0037) == expected_sft_hash_0037 and
            reviewed_0037.stat().st_size == 71710,
            "episode 0037 reviewed quarantine hash or size mismatch")
    require(correction_0037.is_file() and digest(correction_0037) == expected_correction_hash_0037 and
            correction_0037.stat().st_size == 9836,
            "episode 0037 correction overlay hash or size mismatch")
    require(promoted_0037.is_file() and digest(promoted_0037) == expected_sft_hash_0037 and
            promoted_0037.stat().st_size == 71710 and
            promoted_0037.read_bytes() == reviewed_0037.read_bytes(),
            "episode 0037 export is not byte-identical to reviewed quarantine")
    require(review_0037_path.is_file() and digest(review_0037_path) == expected_review_hash_0037 and
            review_0037_path.stat().st_size == 10978,
            "episode 0037 final review hash or size mismatch")
    require(promotion_0037_path.is_file() and digest(promotion_0037_path) == expected_promotion_hash_0037 and
            promotion_0037_path.stat().st_size == 4973,
            "episode 0037 promotion overlay hash or size mismatch")

    reviewed_view_0037 = load(reviewed_0037)
    reviewed_messages_0037 = reviewed_view_0037.get("messages", [])
    canonical_messages_0037 = hashlib.sha256(json.dumps(
        reviewed_messages_0037, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0037 = {
        call.get("id")
        for message in reviewed_messages_0037 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0037 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0037 if message.get("role") == "tool"
    }
    require(len(reviewed_messages_0037) == 54 and
            canonical_messages_0037 == expected_messages_hash_0037 and
            len(reviewed_call_ids_0037) == 26 and
            reviewed_call_ids_0037 == reviewed_observation_ids_0037,
            "episode 0037 reviewed candidate chronology, canonical hash, or pairing mismatch")
    require(reviewed_view_0037.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0037.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0037.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0037 reviewed quarantine history was rewritten")

    require(entry_0037.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0037.get("promotionBlocked") is False and
            entry_0037.get("independentCuratorReviewRequested") is False and
            entry_0037.get("curatorRereviewRequired") is False,
            "episode 0037 manifest promotion gate mismatch")
    require(entry_0037.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0037.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0037.get("coPartitionWith") == expected_co_partition_0037,
            "episode 0037 manifest partition family mismatch")
    derived_0037 = entry_0037.get("derivedSftView", {})
    local_ref(derived_0037, "episode 0037 promoted SFT")
    require(derived_0037.get("status") == "CURATED_SFT" and
            derived_0037.get("sha256") == expected_sft_hash_0037 and
            derived_0037.get("reviewedArtifactSha256") == expected_sft_hash_0037 and
            derived_0037.get("messagesCanonicalSha256") == expected_messages_hash_0037,
            "episode 0037 manifest promoted SFT reference mismatch")
    require(entry_0037.get("evidenceCorrections") == [{
                "byteSize": 9836,
                "path": "docs/dataset/artifacts/0037-signing-request-fingerprint-opaque-32-byte/curator-correction-overlay.json",
                "sha256": expected_correction_hash_0037,
                "status": "CORRECTED_PENDING_REREVIEW",
                "supersedes": "quarantined SFT derived-view metadata omission while preserving exact SHA-256 a00d58890dbf713519db1edc5a75f2d01f9d4f4def4dbb411e9aafe03193a17f unchanged",
            }], "episode 0037 correction history mismatch")
    curator_decision_0037 = entry_0037.get("curatorDecision", {})
    require(curator_decision_0037.get("status") == "APPROVED" and
            curator_decision_0037.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0037.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0037.get("traceId") == expected_curator_trace_0037 and
            curator_decision_0037.get("reviewedRepositoryHead") == "f87e31f2b40df4e9843331be7c1cd42adf91db52" and
            curator_decision_0037.get("reviewedRepositoryTree") == "a649369e8045c16a7e726888af52c72efa676bf4" and
            curator_decision_0037.get("reviewedRawSha256") == expected_raw_hash_0037 and
            curator_decision_0037.get("reviewedSftSha256") == expected_sft_hash_0037 and
            curator_decision_0037.get("reviewedCorrectionOverlaySha256") == expected_correction_hash_0037 and
            curator_decision_0037.get("curatorSealSha256") == expected_curator_seal_0037,
            "episode 0037 approved curator decision binding mismatch")
    require(entry_0037.get("freshRereviewHandoff", {}).get("status") == "COMPLETED_APPROVED" and
            entry_0037.get("freshRereviewHandoff", {}).get("required") is False and
            entry_0037.get("freshRereviewHandoff", {}).get("decisionTraceId") == expected_curator_trace_0037,
            "episode 0037 completed rereview handoff mismatch")

    review_0037 = load(review_0037_path)
    require(review_0037.get("decision") == "CURATED_SFT" and
            review_0037.get("curationStatus") == "CURATED_SFT" and
            review_0037.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0037.get("coPartitionWith") == expected_co_partition_0037 and
            review_0037.get("blockingFindings") == [],
            "episode 0037 final review status, partition, or blockers mismatch")
    require(review_0037.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0037 and
            review_0037.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0037 and
            review_0037.get("correctionHistory", {}).get("correctionOverlay", {}).get("sha256") == expected_correction_hash_0037 and
            review_0037.get("approvedExport", {}).get("sha256") == expected_sft_hash_0037 and
            review_0037.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0037 final review source/export/correction binding mismatch")
    require(review_0037.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0037.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0037 final review emitted an unauthorized output")
    for reviewed_ref_0037 in review_0037.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0037.get("id") != "manifest-at-review":
            local_ref(reviewed_ref_0037, "episode 0037 curator-reviewed artifact")
    historical_manifest_ref_0037 = next(
        (item for item in review_0037.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0037.get("sha256") ==
            "ebef3047754afea371d4be3b7ec221214f21b47ecf06c89d1bc59d9e2a977a7d" and
            historical_manifest_ref_0037.get("byteSize") == 207299,
            "episode 0037 historical manifest-at-review binding mismatch")

    curator_trace_0037 = review_0037.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0037.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0037 and
            curator_trace_0037.get("events", {}).get("sha256") == expected_curator_events_0037 and
            curator_trace_0037.get("metadata", {}).get("sha256") == expected_curator_metadata_0037 and
            curator_trace_0037.get("seal", {}).get("sha256") == expected_curator_seal_0037,
            "episode 0037 final curator trace hash binding mismatch")
    resolved_curator_0037 = {
        name: trace_ref(curator_trace_0037.get(name, {}), "episode 0037 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0037.values()):
        curator_seal_0037 = load(resolved_curator_0037["seal"])
        curator_metadata_0037 = load(resolved_curator_0037["metadata"])
        require(curator_seal_0037.get("complete") is True and curator_seal_0037.get("exitCode") == 0 and
                curator_seal_0037.get("changedFiles") == [],
                "episode 0037 final curator trace is incomplete, failed, or mutating")
        require(curator_metadata_0037.get("agent") == "dataset-curator" and
                curator_metadata_0037.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0037.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0037.get("initialGit", {}).get("head") == "f87e31f2b40df4e9843331be7c1cd42adf91db52" and
                curator_metadata_0037.get("initialGit", {}).get("tree") == "a649369e8045c16a7e726888af52c72efa676bf4",
                "episode 0037 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0037["events"], curator_seal_0037,
                          "episode 0037 final curator")
        require(audit_event_pairs(resolved_curator_0037["events"],
                                  "episode 0037 final curator") == (37, 37, 37),
                "episode 0037 final curator tool proof is not 37/37/37")
        curator_events_text_0037 = resolved_curator_0037["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0037,
            expected_sft_hash_0037,
            expected_correction_hash_0037,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0037,
                    f"episode 0037 final curator trace lacks decision binding {expected_decision_text}")

    source_trace_0037 = entry_0037.get("sealedTraceArtifacts", {})
    resolved_source_0037 = {
        name: trace_ref(source_trace_0037.get(name, {}), "episode 0037 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0037.values()):
        source_seal_0037 = load(resolved_source_0037["seal"])
        source_metadata_0037 = load(resolved_source_0037["metadata"])
        require(source_seal_0037.get("complete") is True and source_seal_0037.get("exitCode") == 0,
                "episode 0037 source trace seal is incomplete or failed")
        require(source_metadata_0037.get("agent") == "spec-driven" and
                source_metadata_0037.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0037.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0037 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0037["events"], source_seal_0037,
                          "episode 0037 source trace")
        require(audit_event_pairs(resolved_source_0037["events"],
                                  "episode 0037 source trace") == (48, 48, 48),
                "episode 0037 source trace tool proof is not 48/48/48")

    prior_trace_0037 = review_0037.get("correctionHistory", {}).get("priorCuratorDecision", {})
    require(prior_trace_0037.get("traceId") == "54fbba24-932b-46f3-81ba-97cf7d70635e" and
            prior_trace_0037.get("eventsSha256") == "11f98fe1dc235c391327e3483432517114c7710bcc3e72e04beb4a78aef4dd9f" and
            prior_trace_0037.get("metadataSha256") == "098db79cfaef8156ef00f4b82a6febe51c11dce1efe3277e2195f8271da7acee" and
            prior_trace_0037.get("sealSha256") == "e391e6d251648d3a2400d61b0b7d512e52612dc87b0f6efd0ebe841a7fd215ad",
            "episode 0037 prior curator correction binding mismatch")

    promotion_0037 = load(promotion_0037_path)
    require(promotion_0037.get("status") == "CURATED_SFT" and
            promotion_0037.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0037.get("coPartitionWith") == expected_co_partition_0037 and
            promotion_0037.get("promotionBlocked") is False and
            promotion_0037.get("curatorRereviewRequired") is False,
            "episode 0037 promotion status, partition, or rereview gate mismatch")
    require(promotion_0037.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0037 and
            promotion_0037.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0037.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0037 and
            promotion_0037.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0037 and
            promotion_0037.get("correctionBinding", {}).get("correctionOverlaySha256") == expected_correction_hash_0037 and
            promotion_0037.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0037,
            "episode 0037 promotion hash binding mismatch")
    require(promotion_0037.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0037.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0037-signing-request-fingerprint-opaque-32-byte.json").exists() and
            not (DATASET / "rl/v1/sidecars/0037-signing-request-fingerprint-opaque-32-byte.json").exists() and
            not (DATASET / "rl/v1/preferences/0037-signing-request-fingerprint-opaque-32-byte.json").exists(),
            "episode 0037 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0037 = entry_0037.get("independentCuration", {})
    local_ref({"path": review_ref_0037.get("reviewPath"),
               "sha256": review_ref_0037.get("reviewSha256"),
               "byteSize": review_ref_0037.get("reviewByteSize")},
              "episode 0037 final review")
    promotion_ref_0037 = entry_0037.get("promotionEvidence", {})
    local_ref(promotion_ref_0037, "episode 0037 promotion evidence")
    require(promotion_ref_0037.get("sha256") == digest(promotion_0037_path),
            "episode 0037 manifest promotion hash mismatch")

    # Episode 0038 is a status-only promotion. Raw and quarantine evidence stay
    # immutable, and the standard SFT export must equal the exact reviewed bytes.
    episode_0038_id = "0038-signing-scheme-stable-vocabulary"
    entry_0038 = by_id.get(episode_0038_id, {})
    raw_0038 = DATASET / "raw/v2/0038-signing-scheme-stable-vocabulary.json"
    reviewed_0038 = DATASET / "curated/quarantine/0038-signing-scheme-stable-vocabulary.json"
    promoted_0038 = DATASET / "curated/sft/0038-signing-scheme-stable-vocabulary.json"
    review_0038_path = DATASET / "artifacts/final-curation/0038-independent-review.json"
    promotion_0038_path = DATASET / "artifacts/0038-signing-scheme-stable-vocabulary/sft-promotion.json"
    expected_raw_hash_0038 = "589f31eafa65b77fde1a684a5e89e868c5b9e71de23c0d5699991b702459aa07"
    expected_sft_hash_0038 = "2a974b82377e3dd47feaf79ab95ce3e15b0c06693ab02ea1e478e6c23c82f561"
    expected_messages_hash_0038 = "6a75fcb89dd248a65a25807539194255096034da5ac32c656361b4111d07030a"
    expected_review_hash_0038 = "b6a0e9ad286062207727282d647c1cc48c6867580af0dd78be44f7002627d511"
    expected_promotion_hash_0038 = "9ebb9c7ab8e1933d130c196723b86ad0ec38c74036dbfea1aec12a294cbe9792"
    expected_curator_trace_0038 = "c27d92e5-3d37-44b4-9ab3-aea779c2a277"
    expected_curator_events_0038 = "5e63a1952ef3abf53297fe55e17ec3bbdd0120952a71233035581e1ded514d40"
    expected_curator_metadata_0038 = "81d1e375bcc17206859e9864b4528dac20429186053f41efb8a01e00002cf6ad"
    expected_curator_seal_0038 = "e1504b29f1f9311d39fb88ba4e6f399638babc9a540c5ee7139dccdeded452f4"
    expected_source_seal_0038 = "f2edbf49594502c51d474ee26fca9871b4a0404c01770ff7cd75f4d49fffda99"
    expected_co_partition_0038 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
    ]

    require(raw_0038.is_file() and digest(raw_0038) == expected_raw_hash_0038 and
            raw_0038.stat().st_size == 52848,
            "episode 0038 immutable raw hash or size mismatch")
    require(reviewed_0038.is_file() and digest(reviewed_0038) == expected_sft_hash_0038 and
            reviewed_0038.stat().st_size == 64618,
            "episode 0038 reviewed quarantine hash or size mismatch")
    require(promoted_0038.is_file() and digest(promoted_0038) == expected_sft_hash_0038 and
            promoted_0038.stat().st_size == 64618 and
            promoted_0038.read_bytes() == reviewed_0038.read_bytes(),
            "episode 0038 export is not byte-identical to reviewed quarantine")
    require(review_0038_path.is_file() and digest(review_0038_path) == expected_review_hash_0038 and
            review_0038_path.stat().st_size == 9077,
            "episode 0038 final review hash or size mismatch")
    require(promotion_0038_path.is_file() and digest(promotion_0038_path) == expected_promotion_hash_0038 and
            promotion_0038_path.stat().st_size == 4284,
            "episode 0038 promotion overlay hash or size mismatch")

    reviewed_view_0038 = load(reviewed_0038)
    reviewed_messages_0038 = reviewed_view_0038.get("messages", [])
    canonical_messages_0038 = hashlib.sha256(json.dumps(
        reviewed_messages_0038, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0038 = {
        call.get("id")
        for message in reviewed_messages_0038 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0038 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0038 if message.get("role") == "tool"
    }
    require(len(reviewed_messages_0038) == 58 and
            canonical_messages_0038 == expected_messages_hash_0038 and
            len(reviewed_call_ids_0038) == 28 and
            reviewed_call_ids_0038 == reviewed_observation_ids_0038,
            "episode 0038 reviewed candidate chronology, canonical hash, or pairing mismatch")
    require(reviewed_view_0038.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0038.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0038.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0038 reviewed quarantine history was rewritten")

    require(entry_0038.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0038.get("promotionBlocked") is False and
            entry_0038.get("independentCuratorReviewRequested") is False and
            entry_0038.get("curatorRereviewRequired") is False,
            "episode 0038 manifest promotion gate mismatch")
    require(entry_0038.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0038.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0038.get("coPartitionWith") == expected_co_partition_0038,
            "episode 0038 manifest partition family mismatch")
    derived_0038 = entry_0038.get("derivedSftView", {})
    local_ref(derived_0038, "episode 0038 promoted SFT")
    require(derived_0038.get("status") == "CURATED_SFT" and
            derived_0038.get("sha256") == expected_sft_hash_0038 and
            derived_0038.get("reviewedArtifactSha256") == expected_sft_hash_0038 and
            derived_0038.get("messagesCanonicalSha256") == expected_messages_hash_0038,
            "episode 0038 manifest promoted SFT reference mismatch")
    curator_decision_0038 = entry_0038.get("curatorDecision", {})
    require(curator_decision_0038.get("status") == "APPROVED" and
            curator_decision_0038.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0038.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0038.get("traceId") == expected_curator_trace_0038 and
            curator_decision_0038.get("reviewedRepositoryHead") == "3aebfd77e20e20ffd458c81a4a3ab41af84423d3" and
            curator_decision_0038.get("reviewedRepositoryTree") == "c4801414a5f9857f5cf54060ffb5f86f339aef9a" and
            curator_decision_0038.get("reviewedRawSha256") == expected_raw_hash_0038 and
            curator_decision_0038.get("reviewedSftSha256") == expected_sft_hash_0038 and
            curator_decision_0038.get("curatorEventsSha256") == expected_curator_events_0038 and
            curator_decision_0038.get("curatorMetadataSha256") == expected_curator_metadata_0038 and
            curator_decision_0038.get("curatorSealSha256") == expected_curator_seal_0038,
            "episode 0038 approved curator decision binding mismatch")

    review_0038 = load(review_0038_path)
    require(review_0038.get("decision") == "CURATED_SFT" and
            review_0038.get("curationStatus") == "CURATED_SFT" and
            review_0038.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0038.get("coPartitionWith") == expected_co_partition_0038 and
            review_0038.get("blockingFindings") == [],
            "episode 0038 final review status, partition, or blockers mismatch")
    require(review_0038.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0038 and
            review_0038.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0038 and
            review_0038.get("approvedExport", {}).get("sha256") == expected_sft_hash_0038 and
            review_0038.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0038 final review source/export binding mismatch")
    require(review_0038.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0038.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0038 final review emitted an unauthorized output")
    for reviewed_ref_0038 in review_0038.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0038.get("id") != "manifest-at-review":
            local_ref(reviewed_ref_0038, "episode 0038 curator-reviewed artifact")
    historical_manifest_ref_0038 = next(
        (item for item in review_0038.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0038.get("sha256") ==
            "a72b2940db404bc6dbf0a4c210349ea5ff727772b05a1e99f7f9d11fed2efed4" and
            historical_manifest_ref_0038.get("byteSize") == 215371,
            "episode 0038 historical manifest-at-review binding mismatch")

    curator_trace_0038 = review_0038.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0038.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0038 and
            curator_trace_0038.get("events", {}).get("sha256") == expected_curator_events_0038 and
            curator_trace_0038.get("metadata", {}).get("sha256") == expected_curator_metadata_0038 and
            curator_trace_0038.get("seal", {}).get("sha256") == expected_curator_seal_0038,
            "episode 0038 final curator trace hash binding mismatch")
    resolved_curator_0038 = {
        name: trace_ref(curator_trace_0038.get(name, {}), "episode 0038 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0038.values()):
        curator_seal_0038 = load(resolved_curator_0038["seal"])
        curator_metadata_0038 = load(resolved_curator_0038["metadata"])
        require(curator_seal_0038.get("complete") is True and curator_seal_0038.get("exitCode") == 0 and
                curator_seal_0038.get("changedFiles") == [],
                "episode 0038 final curator trace is incomplete, failed, or mutating")
        require(curator_metadata_0038.get("agent") == "dataset-curator" and
                curator_metadata_0038.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0038.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0038.get("initialGit", {}).get("head") == "3aebfd77e20e20ffd458c81a4a3ab41af84423d3" and
                curator_metadata_0038.get("initialGit", {}).get("tree") == "c4801414a5f9857f5cf54060ffb5f86f339aef9a",
                "episode 0038 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0038["events"], curator_seal_0038,
                          "episode 0038 final curator")
        require(audit_event_pairs(resolved_curator_0038["events"],
                                  "episode 0038 final curator") == (42, 42, 42),
                "episode 0038 final curator tool proof is not 42/42/42")
        curator_events_text_0038 = resolved_curator_0038["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0038,
            expected_sft_hash_0038,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0038,
                    f"episode 0038 final curator trace lacks decision binding {expected_decision_text}")

    source_trace_0038 = entry_0038.get("sealedTraceArtifacts", {})
    resolved_source_0038 = {
        name: trace_ref(source_trace_0038.get(name, {}), "episode 0038 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0038.values()):
        source_seal_0038 = load(resolved_source_0038["seal"])
        source_metadata_0038 = load(resolved_source_0038["metadata"])
        require(source_seal_0038.get("complete") is True and source_seal_0038.get("exitCode") == 0,
                "episode 0038 source trace seal is incomplete or failed")
        require(source_metadata_0038.get("agent") == "spec-driven" and
                source_metadata_0038.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0038.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0038 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0038["events"], source_seal_0038,
                          "episode 0038 source trace")
        require(audit_event_pairs(resolved_source_0038["events"],
                                  "episode 0038 source trace") == (52, 52, 52),
                "episode 0038 source trace tool proof is not 52/52/52")

    promotion_0038 = load(promotion_0038_path)
    require(promotion_0038.get("status") == "CURATED_SFT" and
            promotion_0038.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0038.get("coPartitionWith") == expected_co_partition_0038 and
            promotion_0038.get("promotionBlocked") is False and
            promotion_0038.get("curatorRereviewRequired") is False,
            "episode 0038 promotion status, partition, or rereview gate mismatch")
    require(promotion_0038.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0038 and
            promotion_0038.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0038.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0038 and
            promotion_0038.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0038 and
            promotion_0038.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0038,
            "episode 0038 promotion hash binding mismatch")
    require(promotion_0038.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0038.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0038-signing-scheme-stable-vocabulary.json").exists() and
            not (DATASET / "rl/v1/sidecars/0038-signing-scheme-stable-vocabulary.json").exists() and
            not (DATASET / "rl/v1/preferences/0038-signing-scheme-stable-vocabulary.json").exists(),
            "episode 0038 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0038 = entry_0038.get("independentCuration", {})
    local_ref({"path": review_ref_0038.get("reviewPath"),
               "sha256": review_ref_0038.get("reviewSha256"),
               "byteSize": review_ref_0038.get("reviewByteSize")},
              "episode 0038 final review")
    promotion_ref_0038 = entry_0038.get("promotionEvidence", {})
    local_ref(promotion_ref_0038, "episode 0038 promotion evidence")
    require(promotion_ref_0038.get("sha256") == digest(promotion_0038_path),
            "episode 0038 manifest promotion hash mismatch")

    # Episode 0039 is a status-only promotion. Raw and quarantine evidence stay
    # immutable, and the standard SFT export must equal the exact reviewed bytes.
    episode_0039_id = "0039-signing-request-binding-exact-identity"
    entry_0039 = by_id.get(episode_0039_id, {})
    raw_0039 = DATASET / "raw/v2/0039-signing-request-binding-exact-identity.json"
    reviewed_0039 = DATASET / "curated/quarantine/0039-signing-request-binding-exact-identity.json"
    promoted_0039 = DATASET / "curated/sft/0039-signing-request-binding-exact-identity.json"
    review_0039_path = DATASET / "artifacts/final-curation/0039-independent-review.json"
    promotion_0039_path = DATASET / "artifacts/0039-signing-request-binding-exact-identity/sft-promotion.json"
    expected_raw_hash_0039 = "aba960ddd028b4eabedd17fee6f95bb17b6b8a5fae8b16c8b5b4a310b11658a1"
    expected_sft_hash_0039 = "6143b81e8b6433880b2abeed64bfe980fa2ec2769c0c46930d36860c638218c7"
    expected_messages_hash_0039 = "ff37d8b566ef4b98984b8d47142d1e727fc8465bcaf79ba29a6c00d553856af7"
    expected_review_hash_0039 = "6f248d8228cdbd1138aa7288ea83fbd545bb86ea6fd0fc37f86d1ca005c924ec"
    expected_promotion_hash_0039 = "068f213220ecf21205541f2b3e8c579ac1642e386a0d30b26b32eb9c468c2fe5"
    expected_curator_trace_0039 = "81a4ab06-d384-46ce-b393-74e91040fec5"
    expected_curator_events_0039 = "2f209035b0ca08b3290ba0de2fc5ccc2cee5eff82d945ab1dd9ce726d993ceb7"
    expected_curator_metadata_0039 = "b5995fe26ae52283643c8adf47922b0880bca6a986bfec8b707bc6ab4e2bf0f4"
    expected_curator_seal_0039 = "0492b6854f4cd45058e965ab638dd2dd43a2833abc576028ce47a0a02ac21f4a"
    expected_source_seal_0039 = "dacd2e566b25a954892e296f9ef24c0058ebe9dc6b4e3a8c2161407b1e209994"
    expected_co_partition_0039 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
    ]

    require(raw_0039.is_file() and digest(raw_0039) == expected_raw_hash_0039 and
            raw_0039.stat().st_size == 77351,
            "episode 0039 immutable raw hash or size mismatch")
    require(reviewed_0039.is_file() and digest(reviewed_0039) == expected_sft_hash_0039 and
            reviewed_0039.stat().st_size == 75513,
            "episode 0039 reviewed quarantine hash or size mismatch")
    require(promoted_0039.is_file() and digest(promoted_0039) == expected_sft_hash_0039 and
            promoted_0039.stat().st_size == 75513 and
            promoted_0039.read_bytes() == reviewed_0039.read_bytes(),
            "episode 0039 export is not byte-identical to reviewed quarantine")
    require(review_0039_path.is_file() and digest(review_0039_path) == expected_review_hash_0039 and
            review_0039_path.stat().st_size == 9803,
            "episode 0039 final review hash or size mismatch")
    require(promotion_0039_path.is_file() and digest(promotion_0039_path) == expected_promotion_hash_0039 and
            promotion_0039_path.stat().st_size == 4559,
            "episode 0039 promotion overlay hash or size mismatch")

    reviewed_view_0039 = load(reviewed_0039)
    reviewed_messages_0039 = reviewed_view_0039.get("messages", [])
    canonical_messages_0039 = hashlib.sha256(json.dumps(
        reviewed_messages_0039, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0039 = {
        call.get("id")
        for message in reviewed_messages_0039 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0039 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0039 if message.get("role") == "tool"
    }
    require(len(reviewed_messages_0039) == 58 and
            canonical_messages_0039 == expected_messages_hash_0039 and
            len(reviewed_call_ids_0039) == 28 and
            reviewed_call_ids_0039 == reviewed_observation_ids_0039,
            "episode 0039 reviewed candidate chronology, canonical hash, or pairing mismatch")
    require(reviewed_view_0039.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0039.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0039.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0039 reviewed quarantine history was rewritten")

    require(entry_0039.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0039.get("promotionBlocked") is False and
            entry_0039.get("independentCuratorReviewRequested") is False and
            entry_0039.get("curatorRereviewRequired") is False,
            "episode 0039 manifest promotion gate mismatch")
    require(entry_0039.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0039.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0039.get("coPartitionWith") == expected_co_partition_0039,
            "episode 0039 manifest partition family mismatch")
    derived_0039 = entry_0039.get("derivedSftView", {})
    local_ref(derived_0039, "episode 0039 promoted SFT")
    require(derived_0039.get("status") == "CURATED_SFT" and
            derived_0039.get("sha256") == expected_sft_hash_0039 and
            derived_0039.get("reviewedArtifactSha256") == expected_sft_hash_0039 and
            derived_0039.get("messagesCanonicalSha256") == expected_messages_hash_0039,
            "episode 0039 manifest promoted SFT reference mismatch")
    curator_decision_0039 = entry_0039.get("curatorDecision", {})
    require(curator_decision_0039.get("status") == "APPROVED" and
            curator_decision_0039.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0039.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0039.get("traceId") == expected_curator_trace_0039 and
            curator_decision_0039.get("reviewedRepositoryHead") == "bab3c4d2aff645f558bbdd3c39e3017daa3e576f" and
            curator_decision_0039.get("reviewedRepositoryTree") == "b5790bdb623df00bf1bdb52eb88e11b9ed71690f" and
            curator_decision_0039.get("reviewedRawSha256") == expected_raw_hash_0039 and
            curator_decision_0039.get("reviewedSftSha256") == expected_sft_hash_0039 and
            curator_decision_0039.get("curatorEventsSha256") == expected_curator_events_0039 and
            curator_decision_0039.get("curatorMetadataSha256") == expected_curator_metadata_0039 and
            curator_decision_0039.get("curatorSealSha256") == expected_curator_seal_0039,
            "episode 0039 approved curator decision binding mismatch")

    review_0039 = load(review_0039_path)
    require(review_0039.get("decision") == "CURATED_SFT" and
            review_0039.get("curationStatus") == "CURATED_SFT" and
            review_0039.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0039.get("coPartitionWith") == expected_co_partition_0039 and
            review_0039.get("blockingFindings") == [],
            "episode 0039 final review status, partition, or blockers mismatch")
    require(review_0039.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0039 and
            review_0039.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0039 and
            review_0039.get("approvedExport", {}).get("sha256") == expected_sft_hash_0039 and
            review_0039.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0039 final review source/export binding mismatch")
    require(review_0039.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0039.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0039 final review emitted an unauthorized output")
    for reviewed_ref_0039 in review_0039.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0039.get("id") not in {"manifest-at-review", "sft-messages"}:
            local_ref(reviewed_ref_0039, "episode 0039 curator-reviewed artifact")
    historical_manifest_ref_0039 = next(
        (item for item in review_0039.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0039.get("sha256") ==
            "715a50c60e70efec6731ba611d301e3eee27ef0ec1cc5a58329e87ed94c8779b" and
            historical_manifest_ref_0039.get("byteSize") == 224539,
            "episode 0039 historical manifest-at-review binding mismatch")

    curator_trace_0039 = review_0039.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0039.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0039 and
            curator_trace_0039.get("events", {}).get("sha256") == expected_curator_events_0039 and
            curator_trace_0039.get("metadata", {}).get("sha256") == expected_curator_metadata_0039 and
            curator_trace_0039.get("seal", {}).get("sha256") == expected_curator_seal_0039,
            "episode 0039 final curator trace hash binding mismatch")
    resolved_curator_0039 = {
        name: trace_ref(curator_trace_0039.get(name, {}), "episode 0039 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0039.values()):
        curator_seal_0039 = load(resolved_curator_0039["seal"])
        curator_metadata_0039 = load(resolved_curator_0039["metadata"])
        require(curator_seal_0039.get("complete") is True and curator_seal_0039.get("exitCode") == 0 and
                curator_seal_0039.get("changedFiles") == [],
                "episode 0039 final curator trace is incomplete, failed, or mutating")
        require(curator_metadata_0039.get("agent") == "dataset-curator" and
                curator_metadata_0039.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0039.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0039.get("initialGit", {}).get("head") == "bab3c4d2aff645f558bbdd3c39e3017daa3e576f" and
                curator_metadata_0039.get("initialGit", {}).get("tree") == "b5790bdb623df00bf1bdb52eb88e11b9ed71690f",
                "episode 0039 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0039["events"], curator_seal_0039,
                          "episode 0039 final curator")
        require(audit_event_pairs(resolved_curator_0039["events"],
                                  "episode 0039 final curator") == (44, 44, 44),
                "episode 0039 final curator tool proof is not 44/44/44")
        curator_events_text_0039 = resolved_curator_0039["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0039,
            expected_sft_hash_0039,
            expected_messages_hash_0039,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0039,
                    f"episode 0039 final curator trace lacks decision binding {expected_decision_text}")

    source_trace_0039 = entry_0039.get("sealedTraceArtifacts", {})
    resolved_source_0039 = {
        name: trace_ref(source_trace_0039.get(name, {}), "episode 0039 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0039.values()):
        source_seal_0039 = load(resolved_source_0039["seal"])
        source_metadata_0039 = load(resolved_source_0039["metadata"])
        require(source_seal_0039.get("complete") is True and source_seal_0039.get("exitCode") == 0,
                "episode 0039 source trace seal is incomplete or failed")
        require(source_metadata_0039.get("agent") == "spec-driven" and
                source_metadata_0039.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0039.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0039 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0039["events"], source_seal_0039,
                          "episode 0039 source trace")
        require(audit_event_pairs(resolved_source_0039["events"],
                                  "episode 0039 source trace") == (64, 64, 64),
                "episode 0039 source trace tool proof is not 64/64/64")

    promotion_0039 = load(promotion_0039_path)
    require(promotion_0039.get("status") == "CURATED_SFT" and
            promotion_0039.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0039.get("coPartitionWith") == expected_co_partition_0039 and
            promotion_0039.get("promotionBlocked") is False and
            promotion_0039.get("curatorRereviewRequired") is False,
            "episode 0039 promotion status, partition, or rereview gate mismatch")
    require(promotion_0039.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0039 and
            promotion_0039.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0039.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0039 and
            promotion_0039.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0039 and
            promotion_0039.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0039,
            "episode 0039 promotion hash binding mismatch")
    require(promotion_0039.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0039.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0039-signing-request-binding-exact-identity.json").exists() and
            not (DATASET / "rl/v1/sidecars/0039-signing-request-binding-exact-identity.json").exists() and
            not (DATASET / "rl/v1/preferences/0039-signing-request-binding-exact-identity.json").exists(),
            "episode 0039 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0039 = entry_0039.get("independentCuration", {})
    local_ref({"path": review_ref_0039.get("reviewPath"),
               "sha256": review_ref_0039.get("reviewSha256"),
               "byteSize": review_ref_0039.get("reviewByteSize")},
              "episode 0039 final review")
    promotion_ref_0039 = entry_0039.get("promotionEvidence", {})
    local_ref(promotion_ref_0039, "episode 0039 promotion evidence")
    require(promotion_ref_0039.get("sha256") == digest(promotion_0039_path),
            "episode 0039 manifest promotion hash mismatch")

    # Episode 0040 is a status-only promotion. Raw and quarantine evidence stay
    # immutable, and the standard SFT export must equal the exact reviewed bytes.
    episode_0040_id = "0040-signing-terminal-outcome-stable-vocabulary"
    entry_0040 = by_id.get(episode_0040_id, {})
    raw_0040 = DATASET / "raw/v2/0040-signing-terminal-outcome-stable-vocabulary.json"
    reviewed_0040 = DATASET / "curated/quarantine/0040-signing-terminal-outcome-stable-vocabulary.json"
    promoted_0040 = DATASET / "curated/sft/0040-signing-terminal-outcome-stable-vocabulary.json"
    review_0040_path = DATASET / "artifacts/final-curation/0040-independent-review.json"
    promotion_0040_path = DATASET / "artifacts/0040-signing-terminal-outcome-stable-vocabulary/sft-promotion.json"
    expected_raw_hash_0040 = "71bc729c263a2782ca7e1777956abbb1a37262d4296f49292e1119dd62d92df4"
    expected_sft_hash_0040 = "e1da41bea1e248f88728c6ca2336f26edf59f4d9f9224d2c2e5d2e90784dc351"
    expected_messages_hash_0040 = "7787a8f210aec2d4a382aa6236c8b5fb3e4585a4008d78b15029ee7707219eac"
    expected_review_hash_0040 = "68e2274e4ebfd297582aeca2263b6136e5444102e1c9e73e96a065b5c91160e6"
    expected_promotion_hash_0040 = "94d5c4ce12890bb002afcfb13dd90ad04efe62e3a977c2304b435d473943d143"
    expected_curator_trace_0040 = "d7c7df1c-9888-4ca7-be58-6600c5b3e62a"
    expected_curator_events_0040 = "569382d234bdeac229e288617bdfa91c73ea731ec982fd8c9a78c2dace0b3974"
    expected_curator_metadata_0040 = "9230b641e8c1bf232fc855ef625850854b86b1792f2c47c3acf01d3623a01ac9"
    expected_curator_seal_0040 = "07a7fa73bf92236bbcae855719854da04120b8e15aa7b2aa9bcb102f4e62c80a"
    expected_source_seal_0040 = "f953e441fbd9dede38617696af7459e5e69d289e6346e72488e4b82dad136aa5"
    expected_co_partition_0040 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
    ]

    require(raw_0040.is_file() and digest(raw_0040) == expected_raw_hash_0040 and
            raw_0040.stat().st_size == 58341,
            "episode 0040 immutable raw hash or size mismatch")
    require(reviewed_0040.is_file() and digest(reviewed_0040) == expected_sft_hash_0040 and
            reviewed_0040.stat().st_size == 75475,
            "episode 0040 reviewed quarantine hash or size mismatch")
    require(promoted_0040.is_file() and digest(promoted_0040) == expected_sft_hash_0040 and
            promoted_0040.stat().st_size == 75475 and
            promoted_0040.read_bytes() == reviewed_0040.read_bytes(),
            "episode 0040 export is not byte-identical to reviewed quarantine")
    require(review_0040_path.is_file() and digest(review_0040_path) == expected_review_hash_0040 and
            review_0040_path.stat().st_size == 10230,
            "episode 0040 final review hash or size mismatch")
    require(promotion_0040_path.is_file() and digest(promotion_0040_path) == expected_promotion_hash_0040 and
            promotion_0040_path.stat().st_size == 4814,
            "episode 0040 promotion overlay hash or size mismatch")

    reviewed_view_0040 = load(reviewed_0040)
    reviewed_messages_0040 = reviewed_view_0040.get("messages", [])
    canonical_messages_0040 = hashlib.sha256(json.dumps(
        reviewed_messages_0040, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0040 = {
        call.get("id")
        for message in reviewed_messages_0040 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0040 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0040 if message.get("role") == "tool"
    }
    require(len(reviewed_messages_0040) == 58 and
            canonical_messages_0040 == expected_messages_hash_0040 and
            len(reviewed_call_ids_0040) == 28 and
            reviewed_call_ids_0040 == reviewed_observation_ids_0040,
            "episode 0040 reviewed candidate chronology, canonical hash, or pairing mismatch")
    require(reviewed_view_0040.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0040.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0040.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0040 reviewed quarantine history was rewritten")

    require(entry_0040.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0040.get("promotionBlocked") is False and
            entry_0040.get("independentCuratorReviewRequested") is False and
            entry_0040.get("curatorRereviewRequired") is False,
            "episode 0040 manifest promotion gate mismatch")
    require(entry_0040.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0040.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0040.get("coPartitionWith") == expected_co_partition_0040,
            "episode 0040 manifest partition family mismatch")
    derived_0040 = entry_0040.get("derivedSftView", {})
    local_ref(derived_0040, "episode 0040 promoted SFT")
    require(derived_0040.get("status") == "CURATED_SFT" and
            derived_0040.get("sha256") == expected_sft_hash_0040 and
            derived_0040.get("reviewedArtifactSha256") == expected_sft_hash_0040 and
            derived_0040.get("messagesCanonicalSha256") == expected_messages_hash_0040,
            "episode 0040 manifest promoted SFT reference mismatch")
    curator_decision_0040 = entry_0040.get("curatorDecision", {})
    require(curator_decision_0040.get("status") == "APPROVED" and
            curator_decision_0040.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0040.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0040.get("traceId") == expected_curator_trace_0040 and
            curator_decision_0040.get("reviewedRepositoryHead") == "8a125e2c53746e11b00691b0d4323fc42ef980e7" and
            curator_decision_0040.get("reviewedRepositoryTree") == "8a3441063cbd222ec42ebc340b3de4fc09c33e18" and
            curator_decision_0040.get("reviewedRawSha256") == expected_raw_hash_0040 and
            curator_decision_0040.get("reviewedSftSha256") == expected_sft_hash_0040 and
            curator_decision_0040.get("curatorEventsSha256") == expected_curator_events_0040 and
            curator_decision_0040.get("curatorMetadataSha256") == expected_curator_metadata_0040 and
            curator_decision_0040.get("curatorSealSha256") == expected_curator_seal_0040,
            "episode 0040 approved curator decision binding mismatch")

    review_0040 = load(review_0040_path)
    require(review_0040.get("decision") == "CURATED_SFT" and
            review_0040.get("curationStatus") == "CURATED_SFT" and
            review_0040.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0040.get("coPartitionWith") == expected_co_partition_0040 and
            review_0040.get("blockingFindings") == [],
            "episode 0040 final review status, partition, or blockers mismatch")
    require(review_0040.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0040 and
            review_0040.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0040 and
            review_0040.get("approvedExport", {}).get("sha256") == expected_sft_hash_0040 and
            review_0040.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0040 final review source/export binding mismatch")
    require(review_0040.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0040.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0040 final review emitted an unauthorized output")
    for reviewed_ref_0040 in review_0040.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0040.get("id") not in {"manifest-at-review", "sft-messages"}:
            local_ref(reviewed_ref_0040, "episode 0040 curator-reviewed artifact")
    historical_manifest_ref_0040 = next(
        (item for item in review_0040.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0040.get("sha256") ==
            "e3c3a69be2290894851ed09f6cf2d708f9f240bbaa93c86082a83013822dc923" and
            historical_manifest_ref_0040.get("byteSize") == 234254,
            "episode 0040 historical manifest-at-review binding mismatch")

    curator_trace_0040 = review_0040.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0040.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0040 and
            curator_trace_0040.get("events", {}).get("sha256") == expected_curator_events_0040 and
            curator_trace_0040.get("metadata", {}).get("sha256") == expected_curator_metadata_0040 and
            curator_trace_0040.get("seal", {}).get("sha256") == expected_curator_seal_0040,
            "episode 0040 final curator trace hash binding mismatch")
    resolved_curator_0040 = {
        name: trace_ref(curator_trace_0040.get(name, {}), "episode 0040 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0040.values()):
        curator_seal_0040 = load(resolved_curator_0040["seal"])
        curator_metadata_0040 = load(resolved_curator_0040["metadata"])
        require(curator_seal_0040.get("complete") is True and curator_seal_0040.get("exitCode") == 0 and
                curator_seal_0040.get("changedFiles") == [] and
                curator_seal_0040.get("finalGit", {}).get("head") == "8a125e2c53746e11b00691b0d4323fc42ef980e7" and
                curator_seal_0040.get("finalGit", {}).get("tree") == "8a3441063cbd222ec42ebc340b3de4fc09c33e18",
                "episode 0040 final curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0040.get("agent") == "dataset-curator" and
                curator_metadata_0040.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0040.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0040.get("initialGit", {}).get("head") == "8a125e2c53746e11b00691b0d4323fc42ef980e7" and
                curator_metadata_0040.get("initialGit", {}).get("tree") == "8a3441063cbd222ec42ebc340b3de4fc09c33e18",
                "episode 0040 final curator agent/prompt/capture/repository provenance mismatch")
        audit_event_chain(resolved_curator_0040["events"], curator_seal_0040,
                          "episode 0040 final curator")
        require(audit_event_pairs(resolved_curator_0040["events"],
                                  "episode 0040 final curator") == (47, 47, 47),
                "episode 0040 final curator tool proof is not 47/47/47")
        curator_events_text_0040 = resolved_curator_0040["events"].read_text(encoding="utf-8")
        for expected_decision_text in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0040,
            expected_sft_hash_0040,
            expected_messages_hash_0040,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text in curator_events_text_0040,
                    f"episode 0040 final curator trace lacks decision binding {expected_decision_text}")

    source_trace_0040 = entry_0040.get("sealedTraceArtifacts", {})
    resolved_source_0040 = {
        name: trace_ref(source_trace_0040.get(name, {}), "episode 0040 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0040.values()):
        source_seal_0040 = load(resolved_source_0040["seal"])
        source_metadata_0040 = load(resolved_source_0040["metadata"])
        require(source_seal_0040.get("complete") is True and source_seal_0040.get("exitCode") == 0,
                "episode 0040 source trace seal is incomplete or failed")
        require(source_metadata_0040.get("agent") == "spec-driven" and
                source_metadata_0040.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0040.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0040 source agent/prompt/capture provenance mismatch")
        audit_event_chain(resolved_source_0040["events"], source_seal_0040,
                          "episode 0040 source trace")
        require(audit_event_pairs(resolved_source_0040["events"],
                                  "episode 0040 source trace") == (49, 49, 49),
                "episode 0040 source trace tool proof is not 49/49/49")

    promotion_0040 = load(promotion_0040_path)
    require(promotion_0040.get("status") == "CURATED_SFT" and
            promotion_0040.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0040.get("coPartitionWith") == expected_co_partition_0040 and
            promotion_0040.get("promotionBlocked") is False and
            promotion_0040.get("curatorRereviewRequired") is False,
            "episode 0040 promotion status, partition, or rereview gate mismatch")
    require(promotion_0040.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0040 and
            promotion_0040.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0040.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0040 and
            promotion_0040.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0040 and
            promotion_0040.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0040,
            "episode 0040 promotion hash binding mismatch")
    require(promotion_0040.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0040.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0040-signing-terminal-outcome-stable-vocabulary.json").exists() and
            not (DATASET / "rl/v1/sidecars/0040-signing-terminal-outcome-stable-vocabulary.json").exists() and
            not (DATASET / "rl/v1/preferences/0040-signing-terminal-outcome-stable-vocabulary.json").exists(),
            "episode 0040 emitted an unauthorized RL/preference/evaluation artifact")
    review_ref_0040 = entry_0040.get("independentCuration", {})
    local_ref({"path": review_ref_0040.get("reviewPath"),
               "sha256": review_ref_0040.get("reviewSha256"),
               "byteSize": review_ref_0040.get("reviewByteSize")},
              "episode 0040 final review")
    promotion_ref_0040 = entry_0040.get("promotionEvidence", {})
    local_ref(promotion_ref_0040, "episode 0040 promotion evidence")
    require(promotion_ref_0040.get("sha256") == digest(promotion_0040_path),
            "episode 0040 manifest promotion hash mismatch")

    # Episode 0041 is a status-only promotion after fresh independent rereview
    # of the corrected parallel-action chronology. Raw, correction, rejected,
    # and reviewed quarantine bytes remain immutable.
    episode_0041_id = "0041-signing-success-result-exact-p256-der"
    entry_0041 = by_id.get(episode_0041_id, {})
    raw_0041 = DATASET / "raw/v2/0041-signing-success-result-exact-p256-der.json"
    reviewed_0041 = DATASET / "curated/quarantine/0041-signing-success-result-exact-p256-der.json"
    promoted_0041 = DATASET / "curated/sft/0041-signing-success-result-exact-p256-der.json"
    rejected_0041 = DATASET / "artifacts/0041-signing-success-result-exact-p256-der/superseded/quarantined-sft-2cf47c9d7ad7672b11b410ed291eaeb99b5df62640469f98aaa159f75d3a5236.json"
    correction_0041 = DATASET / "artifacts/0041-signing-success-result-exact-p256-der/curator-correction-overlay.json"
    review_0041_path = DATASET / "artifacts/final-curation/0041-independent-review.json"
    promotion_0041_path = DATASET / "artifacts/0041-signing-success-result-exact-p256-der/sft-promotion.json"
    expected_raw_hash_0041 = "e9d92c47deb4578668fdbc238244077e51ea9bb8276517ef51305835930af8a6"
    expected_sft_hash_0041 = "7a972241a94330107bcc204f943521fce35873caf2098988d3b0160cb28d5e7f"
    expected_rejected_hash_0041 = "2cf47c9d7ad7672b11b410ed291eaeb99b5df62640469f98aaa159f75d3a5236"
    expected_correction_hash_0041 = "dc9dab9d46dafd935a73b8179e0c5d1e71ca8582f1d49d99b7a62b5d87b95401"
    expected_messages_hash_0041 = "9e5d0a54ced7b99b16fccf2d861301e169925ab88df7a2201055c582c2a4bfb8"
    expected_review_hash_0041 = "d3a048acf36969a9c3018b8f6ea01164adfeecd5cf2e64d90ac35dbfa232a062"
    expected_promotion_hash_0041 = "2f3365b2374dbcf8a01b90d46987b141f7a0e38e7c98ec15c650a956c41bf52f"
    expected_curator_trace_0041 = "5af231e1-e32c-4bd9-ba88-9e9b238b487f"
    expected_curator_events_0041 = "ea92ced9c53ab291bb12ff331aeafa10b658a0dce15b02f92252220a602949f3"
    expected_curator_metadata_0041 = "64c609e6fede190d824b2a6a6d267e5de5e9b984351939224be61222e3705019"
    expected_curator_seal_0041 = "5dbe209ced7c49dfb1c767bc957c3a51fd8c37e025fdcd644476fc4b3f029b6e"
    expected_source_seal_0041 = "c01b3e96e0bc671c37732a51cee97d2f0f2788935c7963e1bcaa5e020fea65f3"
    expected_co_partition_0041 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
    ]

    for path_0041, expected_hash_0041, expected_size_0041, label_0041 in (
        (raw_0041, expected_raw_hash_0041, 67120, "raw"),
        (reviewed_0041, expected_sft_hash_0041, 72603, "reviewed quarantine"),
        (rejected_0041, expected_rejected_hash_0041, 73086, "rejected candidate"),
        (correction_0041, expected_correction_hash_0041, 14656, "correction overlay"),
        (review_0041_path, expected_review_hash_0041, 12980, "final review"),
        (promotion_0041_path, expected_promotion_hash_0041, 5960, "promotion overlay"),
    ):
        require(path_0041.is_file() and digest(path_0041) == expected_hash_0041 and
                path_0041.stat().st_size == expected_size_0041,
                f"episode 0041 immutable {label_0041} hash or size mismatch")
    require(promoted_0041.is_file() and digest(promoted_0041) == expected_sft_hash_0041 and
            promoted_0041.stat().st_size == 72603 and
            promoted_0041.read_bytes() == reviewed_0041.read_bytes(),
            "episode 0041 export is not byte-identical to reviewed quarantine")

    reviewed_view_0041 = load(reviewed_0041)
    reviewed_messages_0041 = reviewed_view_0041.get("messages", [])
    canonical_messages_0041 = hashlib.sha256(json.dumps(
        reviewed_messages_0041, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0041 = {
        call.get("id")
        for message in reviewed_messages_0041 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0041 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0041 if message.get("role") == "tool"
    }
    role_counts_0041 = Counter(message.get("role") for message in reviewed_messages_0041)
    require(len(reviewed_messages_0041) == 55 and
            role_counts_0041 == Counter({"tool": 30, "assistant": 23, "system": 1, "user": 1}) and
            canonical_messages_0041 == expected_messages_hash_0041 and
            len(reviewed_call_ids_0041) == 30 and
            reviewed_call_ids_0041 == reviewed_observation_ids_0041,
            "episode 0041 corrected candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0041.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0041.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0041.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0041 reviewed quarantine history was rewritten")

    require(entry_0041.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0041.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0041.get("promotionBlocked") is False and
            entry_0041.get("independentCuratorReviewRequested") is False and
            entry_0041.get("curatorRereviewRequired") is False and
            "freshRereviewHandoff" not in entry_0041,
            "episode 0041 manifest promotion or rereview gate mismatch")
    require(entry_0041.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0041.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0041.get("coPartitionWith") == expected_co_partition_0041,
            "episode 0041 manifest partition family mismatch")
    derived_0041 = entry_0041.get("derivedSftView", {})
    local_ref(derived_0041, "episode 0041 promoted SFT")
    require(derived_0041.get("status") == "CURATED_SFT" and
            derived_0041.get("sha256") == expected_sft_hash_0041 and
            derived_0041.get("reviewedArtifactSha256") == expected_sft_hash_0041 and
            derived_0041.get("supersededArtifactSha256") == expected_rejected_hash_0041 and
            derived_0041.get("messagesCanonicalSha256") == expected_messages_hash_0041 and
            derived_0041.get("structuredToolPairs") == 30,
            "episode 0041 manifest promoted SFT reference mismatch")
    curator_decision_0041 = entry_0041.get("curatorDecision", {})
    require(curator_decision_0041.get("status") == "APPROVED" and
            curator_decision_0041.get("decision") == "CURATED_SFT" and
            curator_decision_0041.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0041.get("traceId") == expected_curator_trace_0041 and
            curator_decision_0041.get("reviewedRepositoryHead") == "f16c9e446b084029e6aa55647fbdb12996e93479" and
            curator_decision_0041.get("reviewedRepositoryTree") == "5a8b7f2f665a760081473e459648d2ca4af43867" and
            curator_decision_0041.get("reviewedRawSha256") == expected_raw_hash_0041 and
            curator_decision_0041.get("reviewedSftSha256") == expected_sft_hash_0041 and
            curator_decision_0041.get("reviewedCorrectionOverlaySha256") == expected_correction_hash_0041 and
            curator_decision_0041.get("curatorEventsSha256") == expected_curator_events_0041 and
            curator_decision_0041.get("curatorMetadataSha256") == expected_curator_metadata_0041 and
            curator_decision_0041.get("curatorSealSha256") == expected_curator_seal_0041,
            "episode 0041 approved curator decision binding mismatch")

    review_0041 = load(review_0041_path)
    require(review_0041.get("decision") == "CURATED_SFT" and
            review_0041.get("curationStatus") == "CURATED_SFT" and
            review_0041.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0041.get("coPartitionWith") == expected_co_partition_0041 and
            review_0041.get("blockingFindings") == [],
            "episode 0041 final review status, partition, or blockers mismatch")
    require(review_0041.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0041 and
            review_0041.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0041 and
            review_0041.get("correctionHistory", {}).get("correctionOverlay", {}).get("sha256") == expected_correction_hash_0041 and
            review_0041.get("correctionHistory", {}).get("supersededArtifact", {}).get("sha256") == expected_rejected_hash_0041 and
            review_0041.get("approvedExport", {}).get("sha256") == expected_sft_hash_0041 and
            review_0041.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0041 final review source, correction, rejected, or export binding mismatch")
    require(review_0041.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0041.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0041 final review emitted an unauthorized output")
    for reviewed_ref_0041 in review_0041.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0041.get("id") not in {"manifest-at-review", "sft-messages"}:
            local_ref(reviewed_ref_0041, "episode 0041 curator-reviewed artifact")
    historical_manifest_ref_0041 = next(
        (item for item in review_0041.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0041.get("sha256") ==
            "6589277f0bef437266297fc62d63443f15ed52a69babd4f01b4af23769bc4fcf" and
            historical_manifest_ref_0041.get("byteSize") == 248906,
            "episode 0041 historical manifest-at-review binding mismatch")

    curator_trace_0041 = review_0041.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0041.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0041 and
            curator_trace_0041.get("events", {}).get("sha256") == expected_curator_events_0041 and
            curator_trace_0041.get("metadata", {}).get("sha256") == expected_curator_metadata_0041 and
            curator_trace_0041.get("seal", {}).get("sha256") == expected_curator_seal_0041,
            "episode 0041 final curator trace hash binding mismatch")
    resolved_curator_0041 = {
        name: trace_ref(curator_trace_0041.get(name, {}), "episode 0041 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0041.values()):
        curator_seal_0041 = load(resolved_curator_0041["seal"])
        curator_metadata_0041 = load(resolved_curator_0041["metadata"])
        require(curator_seal_0041.get("complete") is True and curator_seal_0041.get("exitCode") == 0 and
                curator_seal_0041.get("changedFiles") == [] and
                curator_seal_0041.get("finalGit", {}).get("head") == "f16c9e446b084029e6aa55647fbdb12996e93479" and
                curator_seal_0041.get("finalGit", {}).get("tree") == "5a8b7f2f665a760081473e459648d2ca4af43867",
                "episode 0041 final curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0041.get("agent") == "dataset-curator" and
                curator_metadata_0041.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0041.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0041.get("initialGit", {}).get("head") == "f16c9e446b084029e6aa55647fbdb12996e93479" and
                curator_metadata_0041.get("initialGit", {}).get("tree") == "5a8b7f2f665a760081473e459648d2ca4af43867",
                "episode 0041 final curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0041["events"], curator_seal_0041,
                          "episode 0041 final curator")
        require(audit_event_pairs(resolved_curator_0041["events"],
                                  "episode 0041 final curator") == (37, 37, 37),
                "episode 0041 final curator tool proof is not 37/37/37")
        curator_events_text_0041 = resolved_curator_0041["events"].read_text(encoding="utf-8")
        for expected_decision_text_0041 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0041,
            expected_sft_hash_0041,
            expected_messages_hash_0041,
            expected_correction_hash_0041,
            expected_rejected_hash_0041,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text_0041 in curator_events_text_0041,
                    f"episode 0041 final curator trace lacks decision binding {expected_decision_text_0041}")

    source_trace_0041 = entry_0041.get("sealedTraceArtifacts", {})
    resolved_source_0041 = {
        name: trace_ref(source_trace_0041.get(name, {}), "episode 0041 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0041.values()):
        source_seal_0041 = load(resolved_source_0041["seal"])
        source_metadata_0041 = load(resolved_source_0041["metadata"])
        require(source_seal_0041.get("complete") is True and source_seal_0041.get("exitCode") == 0,
                "episode 0041 source trace seal is incomplete or failed")
        require(source_metadata_0041.get("agent") == "spec-driven" and
                source_metadata_0041.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0041.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0041 source agent, prompt, or capture provenance mismatch")
        audit_event_chain(resolved_source_0041["events"], source_seal_0041,
                          "episode 0041 source trace")
        require(audit_event_pairs(resolved_source_0041["events"],
                                  "episode 0041 source trace") == (65, 65, 65),
                "episode 0041 source trace tool proof is not 65/65/65")

    promotion_0041 = load(promotion_0041_path)
    require(promotion_0041.get("status") == "CURATED_SFT" and
            promotion_0041.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0041.get("coPartitionWith") == expected_co_partition_0041 and
            promotion_0041.get("promotionBlocked") is False and
            promotion_0041.get("curatorRereviewRequired") is False,
            "episode 0041 promotion status, partition, or rereview gate mismatch")
    require(promotion_0041.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0041 and
            promotion_0041.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0041.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0041 and
            promotion_0041.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0041 and
            promotion_0041.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0041 and
            promotion_0041.get("correctionBinding", {}).get("correctionOverlaySha256") == expected_correction_hash_0041 and
            promotion_0041.get("correctionBinding", {}).get("supersededArtifactSha256") == expected_rejected_hash_0041,
            "episode 0041 promotion hash binding mismatch")
    require(promotion_0041.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0041.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0041-signing-success-result-exact-p256-der.json").exists() and
            not (DATASET / "rl/v1/sidecars/0041-signing-success-result-exact-p256-der.json").exists() and
            not (DATASET / "rl/v1/preferences/0041-signing-success-result-exact-p256-der.json").exists(),
            "episode 0041 emitted an unauthorized RL, preference, or evaluation artifact")
    review_ref_0041 = entry_0041.get("independentCuration", {})
    local_ref({"path": review_ref_0041.get("reviewPath"),
               "sha256": review_ref_0041.get("reviewSha256"),
               "byteSize": review_ref_0041.get("reviewByteSize")},
              "episode 0041 final review")
    promotion_ref_0041 = entry_0041.get("promotionEvidence", {})
    local_ref(promotion_ref_0041, "episode 0041 promotion evidence")
    require(promotion_ref_0041.get("sha256") == digest(promotion_0041_path),
            "episode 0041 manifest promotion hash mismatch")

    # Episode 0042 is a status-only promotion after independent review of the
    # exact quarantined SFT bytes. Raw and quarantine evidence remain immutable.
    episode_0042_id = "0042-signing-failure-result-code-only"
    entry_0042 = by_id.get(episode_0042_id, {})
    raw_0042 = DATASET / "raw/v2/0042-signing-failure-result-code-only.json"
    reviewed_0042 = DATASET / "curated/quarantine/0042-signing-failure-result-code-only.json"
    promoted_0042 = DATASET / "curated/sft/0042-signing-failure-result-code-only.json"
    review_0042_path = DATASET / "artifacts/final-curation/0042-independent-review.json"
    promotion_0042_path = DATASET / "artifacts/0042-signing-failure-result-code-only/sft-promotion.json"
    expected_raw_hash_0042 = "749b0303b1e58ac593245d71d7b94a140dd72b13c87b5e09aad4bfa8893b3125"
    expected_sft_hash_0042 = "dfcc2000a841d9093fc39424ccedb0ec1073a3cc627a5261b255aa890c21e83b"
    expected_messages_hash_0042 = "9fdd933e61c750a5a8fbdfcccca4a51b7d308a5a3e6e2f8ce5bcb64be68485f9"
    expected_review_hash_0042 = "315be63f16f58a0403509b3975f115390ca268aa3ce99d25e7e9efe81950dbbd"
    expected_promotion_hash_0042 = "b3cf1ceab6f4273e6d293401bd54f042689a1ae19d8d7b6e06b298b8dd643381"
    expected_curator_trace_0042 = "b2c0732e-a97c-4a69-91c4-4c826a51b5f2"
    expected_curator_events_0042 = "f3eb64dd4add25c54de0c8b849ecb99b3201ec9b8e5be85d82dd8f29def9cfcc"
    expected_curator_metadata_0042 = "59cd52313f3cc615921ab447d7e54c1e03e0a45ab4a6a3689e84acd2435b241d"
    expected_curator_seal_0042 = "82cd0f143c153e5120b6e9b7983e77c495c9efafab1c776ccfb9ccc49ae8e1bc"
    expected_source_seal_0042 = "a10860729c0a2d5326409e4e4b25c97fe5afd388c1dfb526598e6a560231de46"
    expected_co_partition_0042 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
    ]

    for path_0042, expected_hash_0042, expected_size_0042, label_0042 in (
        (raw_0042, expected_raw_hash_0042, 57489, "raw"),
        (reviewed_0042, expected_sft_hash_0042, 60521, "reviewed quarantine"),
        (review_0042_path, expected_review_hash_0042, 10445, "final review"),
        (promotion_0042_path, expected_promotion_hash_0042, 4909, "promotion overlay"),
    ):
        require(path_0042.is_file() and digest(path_0042) == expected_hash_0042 and
                path_0042.stat().st_size == expected_size_0042,
                f"episode 0042 immutable {label_0042} hash or size mismatch")
    require(promoted_0042.is_file() and digest(promoted_0042) == expected_sft_hash_0042 and
            promoted_0042.stat().st_size == 60521 and
            promoted_0042.read_bytes() == reviewed_0042.read_bytes(),
            "episode 0042 export is not byte-identical to reviewed quarantine")

    reviewed_view_0042 = load(reviewed_0042)
    reviewed_messages_0042 = reviewed_view_0042.get("messages", [])
    canonical_messages_0042 = hashlib.sha256(json.dumps(
        reviewed_messages_0042, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0042 = {
        call.get("id")
        for message in reviewed_messages_0042 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0042 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0042 if message.get("role") == "tool"
    }
    role_counts_0042 = Counter(message.get("role") for message in reviewed_messages_0042)
    require(len(reviewed_messages_0042) == 54 and
            role_counts_0042 == Counter({"assistant": 26, "tool": 26, "system": 1, "user": 1}) and
            canonical_messages_0042 == expected_messages_hash_0042 and
            len(reviewed_call_ids_0042) == 26 and
            reviewed_call_ids_0042 == reviewed_observation_ids_0042,
            "episode 0042 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0042.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0042.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0042.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0042 reviewed quarantine history was rewritten")

    require(entry_0042.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0042.get("promotionBlocked") is False and
            entry_0042.get("independentCuratorReviewRequested") is False and
            entry_0042.get("curatorRereviewRequired") is False,
            "episode 0042 manifest promotion or review gate mismatch")
    require(entry_0042.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0042.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0042.get("coPartitionWith") == expected_co_partition_0042,
            "episode 0042 manifest partition family mismatch")
    derived_0042 = entry_0042.get("derivedSftView", {})
    local_ref(derived_0042, "episode 0042 promoted SFT")
    require(derived_0042.get("status") == "CURATED_SFT" and
            derived_0042.get("sha256") == expected_sft_hash_0042 and
            derived_0042.get("reviewedArtifactSha256") == expected_sft_hash_0042 and
            derived_0042.get("messagesCanonicalSha256") == expected_messages_hash_0042 and
            derived_0042.get("structuredToolPairs") == 26,
            "episode 0042 manifest promoted SFT reference mismatch")
    curator_decision_0042 = entry_0042.get("curatorDecision", {})
    require(curator_decision_0042.get("status") == "APPROVED" and
            curator_decision_0042.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0042.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0042.get("traceId") == expected_curator_trace_0042 and
            curator_decision_0042.get("reviewedRepositoryHead") == "5038bf7f05cad1c8105418a84bfa11e87fbd6a24" and
            curator_decision_0042.get("reviewedRepositoryTree") == "42fc7c26250df2d9540d078fb2180c366f3868f5" and
            curator_decision_0042.get("reviewedRawSha256") == expected_raw_hash_0042 and
            curator_decision_0042.get("reviewedSftSha256") == expected_sft_hash_0042 and
            curator_decision_0042.get("curatorEventsSha256") == expected_curator_events_0042 and
            curator_decision_0042.get("curatorMetadataSha256") == expected_curator_metadata_0042 and
            curator_decision_0042.get("curatorSealSha256") == expected_curator_seal_0042,
            "episode 0042 approved curator decision binding mismatch")

    review_0042 = load(review_0042_path)
    require(review_0042.get("decision") == "CURATED_SFT" and
            review_0042.get("curationStatus") == "CURATED_SFT" and
            review_0042.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0042.get("coPartitionWith") == expected_co_partition_0042 and
            review_0042.get("blockingFindings") == [],
            "episode 0042 final review status, partition, or blockers mismatch")
    require(review_0042.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0042 and
            review_0042.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0042 and
            review_0042.get("approvedExport", {}).get("sha256") == expected_sft_hash_0042 and
            review_0042.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0042 final review source or export binding mismatch")
    require(review_0042.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0042.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0042 final review emitted an unauthorized output")
    for reviewed_ref_0042 in review_0042.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0042.get("id") not in {"manifest-at-review", "sft-messages"}:
            local_ref(reviewed_ref_0042, "episode 0042 curator-reviewed artifact")
    historical_manifest_ref_0042 = next(
        (item for item in review_0042.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0042.get("sha256") ==
            "b18604a59471eb6627b592bcdb83fa8995ed22da9b3dadb11235b9fe92f99c41" and
            historical_manifest_ref_0042.get("byteSize") == 255577,
            "episode 0042 historical manifest-at-review binding mismatch")

    curator_trace_0042 = review_0042.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0042.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0042 and
            curator_trace_0042.get("events", {}).get("sha256") == expected_curator_events_0042 and
            curator_trace_0042.get("metadata", {}).get("sha256") == expected_curator_metadata_0042 and
            curator_trace_0042.get("seal", {}).get("sha256") == expected_curator_seal_0042,
            "episode 0042 final curator trace hash binding mismatch")
    resolved_curator_0042 = {
        name: trace_ref(curator_trace_0042.get(name, {}), "episode 0042 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0042.values()):
        curator_seal_0042 = load(resolved_curator_0042["seal"])
        curator_metadata_0042 = load(resolved_curator_0042["metadata"])
        require(curator_seal_0042.get("complete") is True and curator_seal_0042.get("exitCode") == 0 and
                curator_seal_0042.get("changedFiles") == [] and
                curator_seal_0042.get("finalGit", {}).get("head") == "5038bf7f05cad1c8105418a84bfa11e87fbd6a24" and
                curator_seal_0042.get("finalGit", {}).get("tree") == "42fc7c26250df2d9540d078fb2180c366f3868f5",
                "episode 0042 final curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0042.get("agent") == "dataset-curator" and
                curator_metadata_0042.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0042.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0042.get("initialGit", {}).get("head") == "5038bf7f05cad1c8105418a84bfa11e87fbd6a24" and
                curator_metadata_0042.get("initialGit", {}).get("tree") == "42fc7c26250df2d9540d078fb2180c366f3868f5",
                "episode 0042 final curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0042["events"], curator_seal_0042,
                          "episode 0042 final curator")
        require(audit_event_pairs(resolved_curator_0042["events"],
                                  "episode 0042 final curator") == (55, 55, 55),
                "episode 0042 final curator tool proof is not 55/55/55")
        curator_events_text_0042 = resolved_curator_0042["events"].read_text(encoding="utf-8")
        for expected_decision_text_0042 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0042,
            expected_sft_hash_0042,
            expected_messages_hash_0042,
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text_0042 in curator_events_text_0042,
                    f"episode 0042 final curator trace lacks decision binding {expected_decision_text_0042}")

    source_trace_0042 = entry_0042.get("sealedTraceArtifacts", {})
    resolved_source_0042 = {
        name: trace_ref(source_trace_0042.get(name, {}), "episode 0042 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0042.values()):
        source_seal_0042 = load(resolved_source_0042["seal"])
        source_metadata_0042 = load(resolved_source_0042["metadata"])
        require(source_seal_0042.get("complete") is True and source_seal_0042.get("exitCode") == 0,
                "episode 0042 source trace seal is incomplete or failed")
        require(source_metadata_0042.get("agent") == "spec-driven" and
                source_metadata_0042.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0042.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0042 source agent, prompt, or capture provenance mismatch")
        audit_event_chain(resolved_source_0042["events"], source_seal_0042,
                          "episode 0042 source trace")
        require(audit_event_pairs(resolved_source_0042["events"],
                                  "episode 0042 source trace") == (55, 55, 55),
                "episode 0042 source trace tool proof is not 55/55/55")

    promotion_0042 = load(promotion_0042_path)
    require(promotion_0042.get("status") == "CURATED_SFT" and
            promotion_0042.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0042.get("coPartitionWith") == expected_co_partition_0042 and
            promotion_0042.get("promotionBlocked") is False and
            promotion_0042.get("curatorRereviewRequired") is False,
            "episode 0042 promotion status, partition, or review gate mismatch")
    require(promotion_0042.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0042 and
            promotion_0042.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0042.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0042 and
            promotion_0042.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0042 and
            promotion_0042.get("sourceSealedTrace", {}).get("sealSha256") == expected_source_seal_0042,
            "episode 0042 promotion hash binding mismatch")
    require(promotion_0042.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0042.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0042-signing-failure-result-code-only.json").exists() and
            not (DATASET / "rl/v1/sidecars/0042-signing-failure-result-code-only.json").exists() and
            not (DATASET / "rl/v1/preferences/0042-signing-failure-result-code-only.json").exists(),
            "episode 0042 emitted an unauthorized RL, preference, or evaluation artifact")
    review_ref_0042 = entry_0042.get("independentCuration", {})
    local_ref({"path": review_ref_0042.get("reviewPath"),
               "sha256": review_ref_0042.get("reviewSha256"),
               "byteSize": review_ref_0042.get("reviewByteSize")},
              "episode 0042 final review")
    promotion_ref_0042 = entry_0042.get("promotionEvidence", {})
    local_ref(promotion_ref_0042, "episode 0042 promotion evidence")
    require(promotion_ref_0042.get("sha256") == digest(promotion_0042_path),
            "episode 0042 manifest promotion hash mismatch")

    # Episode 0043 is a status-only promotion after independent review of the
    # exact chained-provenance SFT bytes. Both source seals, raw, and quarantine
    # evidence remain separate and immutable.
    episode_0043_id = "0043-signing-uncertain-result-code-only"
    entry_0043 = by_id.get(episode_0043_id, {})
    raw_0043 = DATASET / "raw/v2/0043-signing-uncertain-result-code-only.json"
    reviewed_0043 = DATASET / "curated/quarantine/0043-signing-uncertain-result-code-only.json"
    promoted_0043 = DATASET / "curated/sft/0043-signing-uncertain-result-code-only.json"
    review_0043_path = DATASET / "artifacts/final-curation/0043-independent-review.json"
    promotion_0043_path = DATASET / "artifacts/0043-signing-uncertain-result-code-only/sft-promotion.json"
    trace_validation_0043 = DATASET / "artifacts/0043-signing-uncertain-result-code-only/trace-validation.json"
    expected_raw_hash_0043 = "ef79f95cb58035290706a311b5566724fe3f0bb9f6b29c3992ebe2da4d511edb"
    expected_sft_hash_0043 = "98590334c8f351e6d0ba3e97e5fb3d663b7d3ce1e91f5ab3cb7cfe55d6608133"
    expected_messages_hash_0043 = "34de6fa59ca0ec012d6d35033c41585bb703c03e9c283aaf8c5924d85cd35e04"
    expected_review_hash_0043 = "c392c0510baedea839e14e735c8b87b42af4095778b47dc38375d94145043c5f"
    expected_promotion_hash_0043 = "acbd3df2ae7e4a89c9f59ba921d8def08aabdb73cbf5444583f23d448a12408e"
    expected_trace_validation_hash_0043 = "1d746f9f98f8125c163fe95127b75b427b7bf0cb623edf91594f7d7651e9dc54"
    expected_curator_trace_0043 = "675b8f36-f2c2-4f70-907a-8a3ae5f0722e"
    expected_curator_events_0043 = "bcd8216ee7abc412b477e629825351e97ca802e6cc7f5c98857a1f371bcda7e1"
    expected_curator_metadata_0043 = "88090b7ff3db72fc49b4994aeb12ee94e573b77d430f0f6f579985b00a58af0f"
    expected_curator_seal_0043 = "3344b0a00c178646f9b2c0a090af961d5f395cd93e0023c216738a2dadd6e7dd"
    expected_primary_trace_0043 = "3ee68c90-c7c4-414d-b312-8c7d90f1785b"
    expected_primary_seal_0043 = "618c930dae4c3a0050a24e33c289d567f7ab1c66226e98e8d7440d15bf369937"
    expected_continuation_trace_0043 = "82f8ecd6-a28e-4cb8-9962-0fd501cf30c0"
    expected_continuation_seal_0043 = "9e9a203b6b245f2df69061ff06074ad7b134478d11244cc1f4b3e9c43daa3ffa"
    expected_co_partition_0043 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
    ]

    for path_0043, expected_hash_0043, expected_size_0043, label_0043 in (
        (raw_0043, expected_raw_hash_0043, 92074, "raw"),
        (reviewed_0043, expected_sft_hash_0043, 90588, "reviewed quarantine"),
        (trace_validation_0043, expected_trace_validation_hash_0043, 10710, "trace-chain validation"),
        (review_0043_path, expected_review_hash_0043, 12316, "final review"),
        (promotion_0043_path, expected_promotion_hash_0043, 6183, "promotion overlay"),
    ):
        require(path_0043.is_file() and digest(path_0043) == expected_hash_0043 and
                path_0043.stat().st_size == expected_size_0043,
                f"episode 0043 immutable {label_0043} hash or size mismatch")
    require(promoted_0043.is_file() and digest(promoted_0043) == expected_sft_hash_0043 and
            promoted_0043.stat().st_size == 90588 and
            promoted_0043.read_bytes() == reviewed_0043.read_bytes(),
            "episode 0043 export is not byte-identical to reviewed quarantine")

    reviewed_view_0043 = load(reviewed_0043)
    reviewed_messages_0043 = reviewed_view_0043.get("messages", [])
    canonical_messages_0043 = hashlib.sha256(json.dumps(
        reviewed_messages_0043, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0043 = {
        call.get("id")
        for message in reviewed_messages_0043 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0043 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0043 if message.get("role") == "tool"
    }
    role_counts_0043 = Counter(message.get("role") for message in reviewed_messages_0043)
    require(len(reviewed_messages_0043) == 90 and
            role_counts_0043 == Counter({"tool": 44, "assistant": 43, "user": 2, "system": 1}) and
            canonical_messages_0043 == expected_messages_hash_0043 and
            len(reviewed_call_ids_0043) == 44 and
            reviewed_call_ids_0043 == reviewed_observation_ids_0043,
            "episode 0043 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0043.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0043.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0043.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0043 reviewed quarantine history was rewritten")

    require(entry_0043.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0043.get("promotionBlocked") is False and
            entry_0043.get("independentCuratorReviewRequested") is False and
            entry_0043.get("curatorRereviewRequired") is False,
            "episode 0043 manifest promotion or review gate mismatch")
    require(entry_0043.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0043.get("continuationFamily") == "kms-signing-operation-identity" and
            entry_0043.get("coPartitionWith") == expected_co_partition_0043,
            "episode 0043 manifest partition family mismatch")
    require(entry_0043.get("chainedProvenance", {}).get("status") ==
            "PASS_WITH_INDEPENDENT_CURATOR_APPROVAL" and
            entry_0043.get("chainedProvenance", {}).get("primaryUnexecutedToolCalls") == 1 and
            entry_0043.get("traceIds") == [expected_primary_trace_0043, expected_continuation_trace_0043],
            "episode 0043 manifest chained provenance was flattened or lost")
    derived_0043 = entry_0043.get("derivedSftView", {})
    local_ref(derived_0043, "episode 0043 promoted SFT")
    require(derived_0043.get("status") == "CURATED_SFT" and
            derived_0043.get("sha256") == expected_sft_hash_0043 and
            derived_0043.get("reviewedArtifactSha256") == expected_sft_hash_0043 and
            derived_0043.get("messagesCanonicalSha256") == expected_messages_hash_0043 and
            derived_0043.get("structuredToolPairs") == 44,
            "episode 0043 manifest promoted SFT reference mismatch")
    curator_decision_0043 = entry_0043.get("curatorDecision", {})
    require(curator_decision_0043.get("approvalId") == "approval0043" and
            curator_decision_0043.get("status") == "APPROVED" and
            curator_decision_0043.get("decision") == "PROMOTION_ELIGIBLE" and
            curator_decision_0043.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0043.get("traceId") == expected_curator_trace_0043 and
            curator_decision_0043.get("reviewedRepositoryHead") == "7544c74053fa46de10f2e8cf37c62a55cf7013ab" and
            curator_decision_0043.get("reviewedRepositoryTree") == "072ee97c70b44caae1825ef11a48d0a046e8a90b" and
            curator_decision_0043.get("reviewedRawSha256") == expected_raw_hash_0043 and
            curator_decision_0043.get("reviewedSftSha256") == expected_sft_hash_0043 and
            curator_decision_0043.get("curatorEventsSha256") == expected_curator_events_0043 and
            curator_decision_0043.get("curatorMetadataSha256") == expected_curator_metadata_0043 and
            curator_decision_0043.get("curatorSealSha256") == expected_curator_seal_0043,
            "episode 0043 approved curator decision binding mismatch")

    review_0043 = load(review_0043_path)
    require(review_0043.get("approvalId") == "approval0043" and
            review_0043.get("decision") == "CURATED_SFT" and
            review_0043.get("curationStatus") == "CURATED_SFT" and
            review_0043.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0043.get("coPartitionWith") == expected_co_partition_0043 and
            review_0043.get("blockingFindings") == [],
            "episode 0043 final review status, partition, or blockers mismatch")
    require(review_0043.get("sourceEpisode", {}).get("sha256") == expected_raw_hash_0043 and
            review_0043.get("approvedExport", {}).get("sha256") == expected_sft_hash_0043 and
            review_0043.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0043 final review source or export binding mismatch")
    source_review_traces_0043 = review_0043.get("sourceSealedTraces", [])
    require([item.get("traceId") for item in source_review_traces_0043] ==
            [expected_primary_trace_0043, expected_continuation_trace_0043] and
            [item.get("sealSha256") for item in source_review_traces_0043] ==
            [expected_primary_seal_0043, expected_continuation_seal_0043] and
            review_0043.get("chainedProvenance", {}).get("sealsFlattenedOrRewritten") is False and
            review_0043.get("chainedProvenance", {}).get("primaryUnexecutedToolCalls") == 1,
            "episode 0043 final review source trace chain binding mismatch")
    require(review_0043.get("exclusions") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            review_0043.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0043 final review emitted an unauthorized output")
    for reviewed_ref_0043 in review_0043.get("curatorReviewedArtifacts", []):
        if reviewed_ref_0043.get("id") not in {"manifest-at-review", "sft-messages"}:
            local_ref(reviewed_ref_0043, "episode 0043 curator-reviewed artifact")
    historical_manifest_ref_0043 = next(
        (item for item in review_0043.get("curatorReviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0043.get("sha256") ==
            "7ac3c12d29103b97da275c9de98cbb9cbdae94a3d71be540c629df92442ae86c" and
            historical_manifest_ref_0043.get("byteSize") == 268050,
            "episode 0043 historical manifest-at-review binding mismatch")

    curator_trace_0043 = review_0043.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0043.get("curatorProvenance", {}).get("approvalId") == "approval0043" and
            review_0043.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0043 and
            curator_trace_0043.get("events", {}).get("sha256") == expected_curator_events_0043 and
            curator_trace_0043.get("metadata", {}).get("sha256") == expected_curator_metadata_0043 and
            curator_trace_0043.get("seal", {}).get("sha256") == expected_curator_seal_0043,
            "episode 0043 final curator trace hash binding mismatch")
    resolved_curator_0043 = {
        name: trace_ref(curator_trace_0043.get(name, {}), "episode 0043 final curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0043.values()):
        curator_seal_0043 = load(resolved_curator_0043["seal"])
        curator_metadata_0043 = load(resolved_curator_0043["metadata"])
        require(curator_seal_0043.get("complete") is True and curator_seal_0043.get("exitCode") == 0 and
                curator_seal_0043.get("changedFiles") == [] and
                curator_seal_0043.get("finalGit", {}).get("head") == "7544c74053fa46de10f2e8cf37c62a55cf7013ab" and
                curator_seal_0043.get("finalGit", {}).get("tree") == "072ee97c70b44caae1825ef11a48d0a046e8a90b",
                "episode 0043 final curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0043.get("agent") == "dataset-curator" and
                curator_metadata_0043.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0043.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0043.get("initialGit", {}).get("head") == "7544c74053fa46de10f2e8cf37c62a55cf7013ab" and
                curator_metadata_0043.get("initialGit", {}).get("tree") == "072ee97c70b44caae1825ef11a48d0a046e8a90b",
                "episode 0043 final curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0043["events"], curator_seal_0043,
                          "episode 0043 final curator")
        require(audit_event_pairs(resolved_curator_0043["events"],
                                  "episode 0043 final curator") == (62, 62, 62),
                "episode 0043 final curator tool proof is not 62/62/62")
        curator_events_text_0043 = resolved_curator_0043["events"].read_text(encoding="utf-8")
        for expected_decision_text_0043 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTION_ELIGIBLE\\"',
            expected_raw_hash_0043,
            expected_sft_hash_0043,
            expected_messages_hash_0043,
            "PASS_NO_FLATTENED_OR_SYNTHETIC_SEAL",
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text_0043 in curator_events_text_0043,
                    f"episode 0043 final curator trace lacks decision binding {expected_decision_text_0043}")

    source_trace_map_0043 = entry_0043.get("sealedTraceArtifacts", {})
    for source_name_0043, expected_trace_id_0043, expected_pairs_0043 in (
        ("primary", expected_primary_trace_0043, (54, 53, 53)),
        ("continuation", expected_continuation_trace_0043, (35, 35, 35)),
    ):
        source_trace_0043 = source_trace_map_0043.get(source_name_0043, {})
        require(source_trace_0043.get("traceId") == expected_trace_id_0043,
                f"episode 0043 {source_name_0043} source trace ID mismatch")
        resolved_source_0043 = {
            name: trace_ref(source_trace_0043.get(name, {}),
                            f"episode 0043 {source_name_0043} source trace", args.sealed_traces)
            for name in ("events", "metadata", "seal")
        }
        if args.sealed_traces and all(resolved_source_0043.values()):
            source_seal_0043 = load(resolved_source_0043["seal"])
            source_metadata_0043 = load(resolved_source_0043["metadata"])
            require(source_seal_0043.get("complete") is True and source_seal_0043.get("exitCode") == 0,
                    f"episode 0043 {source_name_0043} source trace seal is incomplete or failed")
            require(source_metadata_0043.get("agent") == "spec-driven" and
                    source_metadata_0043.get("promptVersion") == "bdd-java-spec-driven-v9" and
                    source_metadata_0043.get("captureMode") == "RAW_EVENT_STREAM",
                    f"episode 0043 {source_name_0043} source agent, prompt, or capture provenance mismatch")
            audit_event_chain(resolved_source_0043["events"], source_seal_0043,
                              f"episode 0043 {source_name_0043} source trace")
            require(audit_event_pairs(
                resolved_source_0043["events"],
                f"episode 0043 {source_name_0043} source trace",
                allowed_unstarted_assistant_calls=1 if source_name_0043 == "primary" else 0,
            ) == expected_pairs_0043,
                    f"episode 0043 {source_name_0043} source trace tool proof mismatch")

    promotion_0043 = load(promotion_0043_path)
    require(promotion_0043.get("approvalId") == "approval0043" and
            promotion_0043.get("status") == "CURATED_SFT" and
            promotion_0043.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0043.get("coPartitionWith") == expected_co_partition_0043 and
            promotion_0043.get("promotionBlocked") is False and
            promotion_0043.get("curatorRereviewRequired") is False,
            "episode 0043 promotion status, partition, or review gate mismatch")
    require(promotion_0043.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0043 and
            promotion_0043.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0043.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0043 and
            promotion_0043.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0043,
            "episode 0043 promotion hash binding mismatch")
    promotion_source_traces_0043 = promotion_0043.get("sourceSealedTraces", [])
    require([item.get("traceId") for item in promotion_source_traces_0043] ==
            [expected_primary_trace_0043, expected_continuation_trace_0043] and
            [item.get("sealSha256") for item in promotion_source_traces_0043] ==
            [expected_primary_seal_0043, expected_continuation_seal_0043] and
            promotion_0043.get("sourceTraceReferencesImmutable") is True and
            promotion_0043.get("chainedProvenance", {}).get("sealsFlattenedOrRewritten") is False,
            "episode 0043 promotion source trace chain binding mismatch")
    require(promotion_0043.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0043.get("outputs") ==
            {"rl": "NOT_EMITTED", "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED"} and
            not (DATASET / "evaluation/0043-signing-uncertain-result-code-only.json").exists() and
            not (DATASET / "rl/v1/sidecars/0043-signing-uncertain-result-code-only.json").exists() and
            not (DATASET / "rl/v1/preferences/0043-signing-uncertain-result-code-only.json").exists(),
            "episode 0043 emitted an unauthorized RL, preference, or evaluation artifact")
    review_ref_0043 = entry_0043.get("independentCuration", {})
    local_ref({"path": review_ref_0043.get("reviewPath"),
               "sha256": review_ref_0043.get("reviewSha256"),
               "byteSize": review_ref_0043.get("reviewByteSize")},
              "episode 0043 final review")
    promotion_ref_0043 = entry_0043.get("promotionEvidence", {})
    local_ref(promotion_ref_0043, "episode 0043 promotion evidence")
    require(promotion_ref_0043.get("sha256") == digest(promotion_0043_path),
            "episode 0043 manifest promotion hash mismatch")

    # Episode 0044 preserves the original non-approval and correction overlay,
    # then applies approval0044 as a fresh append-only rereview plus a byte-identical
    # status-only promotion. No raw, quarantine, prior-review, or correction bytes move.
    episode_0044_id = "0044-signing-terminal-result-closed-union"
    raw_0044_path = DATASET / f"raw/v2/{episode_0044_id}.json"
    quarantine_0044_path = DATASET / f"curated/quarantine/{episode_0044_id}.json"
    promoted_0044_path = DATASET / f"curated/sft/{episode_0044_id}.json"
    prior_review_0044_path = DATASET / "artifacts/final-curation/0044-independent-review.json"
    correction_0044_path = DATASET / f"artifacts/{episode_0044_id}/curator-correction-overlay.json"
    approval_0044_path = DATASET / "artifacts/final-curation/0044-independent-rereview-approval.json"
    promotion_0044_path = DATASET / f"artifacts/{episode_0044_id}/sft-promotion.json"
    expected_raw_hash_0044 = "1ac7a1bd5af9833bd9fb449fd6c10873319a1954b9cc37e3ba33f5ddeceaf1e8"
    expected_sft_hash_0044 = "c5b44ddca193074fba1b8d9fc49961de426b93db8f311b23928696c716d72de5"
    expected_messages_hash_0044 = "140a85701a09f5673f81b1fba44a8e01b4343e8f724bdd25ffba3d74e8418d7d"
    expected_prior_review_hash_0044 = "d4c16963c9f951664e62e7d56b33fe6395cea9aa4d11cdd8c53c0382287281e9"
    expected_correction_hash_0044 = "b6dc0cadb2102324762b26742a32315bbf60e1d36b2bbcbbb380a5b9aa2b5e25"
    expected_approval_hash_0044 = "b705deff0f65f760cde728605f38a749df7bff69a40dbabc28bac97613b85551"
    expected_promotion_hash_0044 = "5fcd390b883bee64715a47e8d4df32aa68f5e2a461e96052e744a75de0a28f34"
    expected_curator_trace_0044 = "1a93e207-0604-4b55-9d29-0ee5d0f14e77"
    expected_curator_events_0044 = "f99b732f3173fabda02550a6789bc87f6685b68cc15dc28aabf4ea070208431b"
    expected_curator_metadata_0044 = "3c661c8006671e33c01967c858c7cb7d5fa590a3e7bd0fe47ec2761e7f2ebc3d"
    expected_curator_seal_0044 = "992a4a2aca7c5d763a53aa9b37ae0c1570ec1dd0bfcc27cc8e3dccc0b2945c3f"
    expected_co_partition_0044 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
        "0043-signing-uncertain-result-code-only",
    ]

    for label_0044, path_0044, expected_hash_0044, expected_size_0044 in (
        ("raw", raw_0044_path, expected_raw_hash_0044, 67994),
        ("quarantine", quarantine_0044_path, expected_sft_hash_0044, 80255),
        ("prior nonapproval review", prior_review_0044_path, expected_prior_review_hash_0044, 6486),
        ("correction overlay", correction_0044_path, expected_correction_hash_0044, 10831),
        ("fresh rereview approval", approval_0044_path, expected_approval_hash_0044, 11711),
        ("promotion overlay", promotion_0044_path, expected_promotion_hash_0044, 6046),
    ):
        require(path_0044.is_file() and digest(path_0044) == expected_hash_0044 and
                path_0044.stat().st_size == expected_size_0044,
                f"episode 0044 {label_0044} hash or size mismatch")
    require(promoted_0044_path.is_file() and digest(promoted_0044_path) == expected_sft_hash_0044 and
            promoted_0044_path.stat().st_size == 80255 and
            promoted_0044_path.read_bytes() == quarantine_0044_path.read_bytes(),
            "episode 0044 export is not byte-identical to reviewed quarantine")

    reviewed_view_0044 = load(quarantine_0044_path)
    reviewed_messages_0044 = reviewed_view_0044.get("messages", [])
    canonical_messages_0044 = hashlib.sha256(json.dumps(
        reviewed_messages_0044, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0044 = {
        call.get("id")
        for message in reviewed_messages_0044 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0044 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0044 if message.get("role") == "tool"
    }
    role_counts_0044 = Counter(message.get("role") for message in reviewed_messages_0044)
    require(len(reviewed_messages_0044) == 63 and
            role_counts_0044 == Counter({"tool": 31, "assistant": 30, "system": 1, "user": 1}) and
            canonical_messages_0044 == expected_messages_hash_0044 and
            len(reviewed_call_ids_0044) == 31 and
            reviewed_call_ids_0044 == reviewed_observation_ids_0044,
            "episode 0044 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0044.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0044.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0044.get("quarantine", {}).get("disposition") == "NEEDS_HUMAN_REVIEW",
            "episode 0044 reviewed quarantine history was rewritten")

    prior_review_0044 = load(prior_review_0044_path)
    correction_0044 = load(correction_0044_path)
    require(prior_review_0044.get("decision") == "NEEDS_HUMAN_REVIEW" and
            prior_review_0044.get("curatorProvenance", {}).get("decisionTraceId") ==
            "730854ab-7b51-4687-b1c0-a005de523a62" and
            prior_review_0044.get("promotionBlocked") is True and
            len(prior_review_0044.get("blockingFindings", [])) == 2,
            "episode 0044 curator nonapproval was not preserved")
    require(correction_0044.get("status") == "CORRECTED_PENDING_REREVIEW" and
            correction_0044.get("effectiveStatus", {}).get("promotionBlocked") is True and
            correction_0044.get("effectiveStatus", {}).get("curatorRereviewRequired") is True and
            correction_0044.get("authoritativePolicyResolution", {}).get("status") ==
            "RESOLVED_WITHOUT_HUMAN_POLICY_CHOICE" and
            correction_0044.get("validatorCorrection", {}).get("derivedSftPrivacyWeakened") is False and
            correction_0044.get("validatorCorrection", {}).get("rawSecretDetectionWeakened") is False,
            "episode 0044 correction history or privacy boundary was rewritten")
    for fixture_ref_0044 in correction_0044.get("regressionFixtures", []):
        local_ref(fixture_ref_0044, "episode 0044 privacy-scope regression fixture")

    approval_0044 = load(approval_0044_path)
    require(approval_0044.get("approvalId") == "approval0044" and
            approval_0044.get("decision") == "CURATED_SFT" and
            approval_0044.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            approval_0044.get("effectiveCurationStatus") == "CURATED_SFT" and
            approval_0044.get("promotionBlocked") is False and
            approval_0044.get("curatorRereviewRequired") is False and
            approval_0044.get("partitionFamily") == "kms-signing-operation-identity" and
            approval_0044.get("coPartitionWith") == expected_co_partition_0044 and
            approval_0044.get("blockingFindings") == [],
            "episode 0044 fresh approval status, partition, or blockers mismatch")
    require(approval_0044.get("approvedExport", {}).get("sha256") == expected_sft_hash_0044 and
            approval_0044.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            approval_0044.get("priorDecisionAndCorrectionChain", {}).get("priorNonapproval", {}).get("reviewSha256") ==
            expected_prior_review_hash_0044 and
            approval_0044.get("priorDecisionAndCorrectionChain", {}).get("correction", {}).get("overlaySha256") ==
            expected_correction_hash_0044,
            "episode 0044 approval export or correction-chain binding mismatch")
    require(approval_0044.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            approval_0044.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0044 approval emitted an unauthorized output")
    for reviewed_ref_0044 in approval_0044.get("reviewedArtifacts", []):
        if reviewed_ref_0044.get("id") in {
            "raw-v2", "quarantined-sft", "prior-nonapproval-review", "correction-overlay",
            "implementation-patch", "trace-validation", "verification-evidence",
        }:
            local_ref(reviewed_ref_0044, "episode 0044 rereviewed artifact")
    historical_manifest_ref_0044 = next(
        (item for item in approval_0044.get("reviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0044.get("sha256") ==
            "7a195d8e07350ea21332f2febde3b45687e54e9fad46a511d81d10c362e96b72" and
            historical_manifest_ref_0044.get("byteSize") == 280159,
            "episode 0044 historical manifest-at-review binding mismatch")

    curator_trace_0044 = approval_0044.get("curatorProvenance", {}).get("sealedTrace", {})
    require(approval_0044.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0044 and
            curator_trace_0044.get("events", {}).get("sha256") == expected_curator_events_0044 and
            curator_trace_0044.get("metadata", {}).get("sha256") == expected_curator_metadata_0044 and
            curator_trace_0044.get("seal", {}).get("sha256") == expected_curator_seal_0044,
            "episode 0044 fresh curator trace hash binding mismatch")
    resolved_curator_0044 = {
        name: trace_ref(curator_trace_0044.get(name, {}), "episode 0044 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0044.values()):
        curator_seal_0044 = load(resolved_curator_0044["seal"])
        curator_metadata_0044 = load(resolved_curator_0044["metadata"])
        require(curator_seal_0044.get("complete") is True and curator_seal_0044.get("exitCode") == 0 and
                curator_seal_0044.get("changedFiles") == [] and
                curator_seal_0044.get("finalGit", {}).get("head") ==
                "5db0db74aa03ce253d7cc378d18ea5599fcd6b25" and
                curator_seal_0044.get("finalGit", {}).get("tree") ==
                "bc7f9266dcc05c6faef5b20f04f7c11627514995",
                "episode 0044 fresh curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0044.get("agent") == "dataset-curator" and
                curator_metadata_0044.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0044.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0044.get("initialGit", {}).get("head") ==
                "5db0db74aa03ce253d7cc378d18ea5599fcd6b25" and
                curator_metadata_0044.get("initialGit", {}).get("tree") ==
                "bc7f9266dcc05c6faef5b20f04f7c11627514995",
                "episode 0044 fresh curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0044["events"], curator_seal_0044,
                          "episode 0044 fresh curator")
        require(audit_event_pairs(resolved_curator_0044["events"],
                                  "episode 0044 fresh curator") == (47, 47, 47),
                "episode 0044 fresh curator tool proof is not 47/47/47")
        curator_events_text_0044 = resolved_curator_0044["events"].read_text(encoding="utf-8")
        for expected_decision_text_0044 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0044,
            expected_sft_hash_0044,
            expected_messages_hash_0044,
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "kms-signing-operation-identity",
        ):
            require(expected_decision_text_0044 in curator_events_text_0044,
                    f"episode 0044 fresh curator trace lacks decision binding {expected_decision_text_0044}")

    source_trace_0044 = by_id.get(episode_0044_id, {}).get("sealedTraceArtifacts", {})
    resolved_source_0044 = {
        name: trace_ref(source_trace_0044.get(name, {}), "episode 0044 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0044.values()):
        source_seal_0044 = load(resolved_source_0044["seal"])
        audit_event_chain(resolved_source_0044["events"], source_seal_0044,
                          "episode 0044 source trace")
        require(audit_event_pairs(resolved_source_0044["events"],
                                  "episode 0044 source trace") == (64, 64, 64),
                "episode 0044 source tool proof is not 64/64/64")

    entry_0044 = by_id.get(episode_0044_id, {})
    require(entry_0044.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0044.get("promotionBlocked") is False and
            entry_0044.get("independentCuratorReviewRequested") is False and
            entry_0044.get("curatorRereviewRequired") is False and
            entry_0044.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0044.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0044.get("coPartitionWith") == expected_co_partition_0044,
            "episode 0044 manifest promotion, rereview gate, or partition mismatch")
    derived_0044 = entry_0044.get("derivedSftView", {})
    local_ref(derived_0044, "episode 0044 promoted SFT")
    require(derived_0044.get("status") == "CURATED_SFT" and
            derived_0044.get("sha256") == expected_sft_hash_0044 and
            derived_0044.get("reviewedArtifactSha256") == expected_sft_hash_0044 and
            derived_0044.get("messagesCanonicalSha256") == expected_messages_hash_0044 and
            derived_0044.get("structuredToolPairs") == 31,
            "episode 0044 manifest promoted SFT reference mismatch")
    curator_decision_0044 = entry_0044.get("curatorDecision", {})
    require(curator_decision_0044.get("approvalId") == "approval0044" and
            curator_decision_0044.get("status") == "APPROVED" and
            curator_decision_0044.get("decision") == "CURATED_SFT" and
            curator_decision_0044.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0044.get("traceId") == expected_curator_trace_0044 and
            curator_decision_0044.get("reviewedRepositoryHead") ==
            "5db0db74aa03ce253d7cc378d18ea5599fcd6b25" and
            curator_decision_0044.get("reviewedRepositoryTree") ==
            "bc7f9266dcc05c6faef5b20f04f7c11627514995" and
            curator_decision_0044.get("reviewedRawSha256") == expected_raw_hash_0044 and
            curator_decision_0044.get("reviewedSftSha256") == expected_sft_hash_0044 and
            curator_decision_0044.get("curatorEventsSha256") == expected_curator_events_0044 and
            curator_decision_0044.get("curatorMetadataSha256") == expected_curator_metadata_0044 and
            curator_decision_0044.get("curatorSealSha256") == expected_curator_seal_0044,
            "episode 0044 manifest curator-decision binding mismatch")
    independent_0044 = entry_0044.get("independentCuration", {})
    local_ref({"path": independent_0044.get("reviewPath"),
               "sha256": independent_0044.get("reviewSha256"),
               "byteSize": independent_0044.get("reviewByteSize")},
              "episode 0044 fresh review")
    require(independent_0044.get("reviewSha256") == expected_approval_hash_0044 and
            independent_0044.get("priorNonapprovalReviewSha256") == expected_prior_review_hash_0044 and
            independent_0044.get("correctionOverlaySha256") == expected_correction_hash_0044,
            "episode 0044 manifest approval/correction chain mismatch")

    promotion_0044 = load(promotion_0044_path)
    require(promotion_0044.get("approvalId") == "approval0044" and
            promotion_0044.get("status") == "CURATED_SFT" and
            promotion_0044.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0044.get("coPartitionWith") == expected_co_partition_0044 and
            promotion_0044.get("promotionBlocked") is False and
            promotion_0044.get("curatorRereviewRequired") is False,
            "episode 0044 promotion status, partition, or review gate mismatch")
    require(promotion_0044.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0044 and
            promotion_0044.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0044.get("independentCuration", {}).get("reviewSha256") == expected_approval_hash_0044 and
            promotion_0044.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0044 and
            promotion_0044.get("correctionBinding", {}).get("priorReviewSha256") == expected_prior_review_hash_0044 and
            promotion_0044.get("correctionBinding", {}).get("correctionOverlaySha256") == expected_correction_hash_0044,
            "episode 0044 promotion hash or correction-chain binding mismatch")
    require(promotion_0044.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0044.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0044_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0044_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0044_id}.json").exists(),
            "episode 0044 emitted an unauthorized RL, preference, or evaluation artifact")
    promotion_ref_0044 = entry_0044.get("promotionEvidence", {})
    local_ref(promotion_ref_0044, "episode 0044 promotion evidence")
    require(promotion_ref_0044.get("sha256") == expected_promotion_hash_0044,
            "episode 0044 manifest promotion hash mismatch")

    # Episode 0045 is a byte-identical status-only promotion after approval0045.
    # Immutable raw/source/quarantine evidence retains the stronger independent-review
    # disposition; effective status exists only in append-only overlays and the manifest.
    episode_0045_id = "0045-signing-operation-state-release-gate"
    raw_0045_path = DATASET / f"raw/v2/{episode_0045_id}.json"
    quarantine_0045_path = DATASET / f"curated/quarantine/{episode_0045_id}.json"
    promoted_0045_path = DATASET / f"curated/sft/{episode_0045_id}.json"
    review_0045_path = DATASET / "artifacts/final-curation/0045-independent-review.json"
    promotion_0045_path = DATASET / f"artifacts/{episode_0045_id}/sft-promotion.json"
    expected_raw_hash_0045 = "bc651d6b8ec6b771ef5862eaf3142466e2b0e31978d67a96cbcae741051d0b71"
    expected_sft_hash_0045 = "7aef79efed7a3c8e884da74ab1d35e0e57c5710670df231c19d0ac4909e044be"
    expected_messages_hash_0045 = "d611c38500607171dd255e75100e12d9ebcc156ed01760fe297ec24c2bd4af6a"
    expected_review_hash_0045 = "18d9b3e3e40815d4674c642973dbb8083da39c258c8add958e62f8e55507f5c8"
    expected_promotion_hash_0045 = "79bcf5cf47356eea0c59008f2bbc6bcbf21df5f6556c44eff1a40a853c0019d0"
    expected_curator_trace_0045 = "175e5f4f-2328-4489-a7f6-e183875215ea"
    expected_curator_events_0045 = "2f034caec3472ce2d2449a8713309145527830fd81ea3b19827810d33fe2959d"
    expected_curator_metadata_0045 = "cc12de89dd66ba2f234265f625bf38d62163fe064d081f851794d71bfee4b575"
    expected_curator_seal_0045 = "7a1ddd19df492a5b3c4729430cc17e339934a5a2168e8376d853aaa827f1f4bc"
    expected_requirement_ids_0045 = [
        "ADR-0011",
        "REQ-KMS-KEY-AUDIT-002",
        "REQ-KMS-KEY-AUDIT-006",
        "REQ-KMS-KEY-AUDIT-007",
        "REQ-KMS-KEY-AUDIT-008",
    ]
    expected_co_partition_0045 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
        "0043-signing-uncertain-result-code-only",
        "0044-signing-terminal-result-closed-union",
    ]

    for label_0045, path_0045, expected_hash_0045, expected_size_0045 in (
        ("raw", raw_0045_path, expected_raw_hash_0045, 87226),
        ("quarantine", quarantine_0045_path, expected_sft_hash_0045, 102188),
        ("independent review", review_0045_path, expected_review_hash_0045, 12947),
        ("promotion overlay", promotion_0045_path, expected_promotion_hash_0045, 6287),
    ):
        require(path_0045.is_file() and digest(path_0045) == expected_hash_0045 and
                path_0045.stat().st_size == expected_size_0045,
                f"episode 0045 {label_0045} hash or size mismatch")
    require(promoted_0045_path.is_file() and digest(promoted_0045_path) == expected_sft_hash_0045 and
            promoted_0045_path.stat().st_size == 102188 and
            promoted_0045_path.read_bytes() == quarantine_0045_path.read_bytes(),
            "episode 0045 export is not byte-identical to reviewed quarantine")

    reviewed_view_0045 = load(quarantine_0045_path)
    reviewed_messages_0045 = reviewed_view_0045.get("messages", [])
    canonical_messages_0045 = hashlib.sha256(json.dumps(
        reviewed_messages_0045, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0045 = {
        call.get("id")
        for message in reviewed_messages_0045 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0045 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0045 if message.get("role") == "tool"
    }
    role_counts_0045 = Counter(message.get("role") for message in reviewed_messages_0045)
    require(len(reviewed_messages_0045) == 76 and
            role_counts_0045 == Counter({"assistant": 37, "tool": 37, "system": 1, "user": 1}) and
            canonical_messages_0045 == expected_messages_hash_0045 and
            len(reviewed_call_ids_0045) == 37 and
            reviewed_call_ids_0045 == reviewed_observation_ids_0045,
            "episode 0045 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0045.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0045.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0045.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            reviewed_view_0045.get("independentApprovalRequired") is True,
            "episode 0045 reviewed independent-curator disposition was rewritten")

    review_0045 = load(review_0045_path)
    require(review_0045.get("approvalId") == "approval0045" and
            review_0045.get("decision") == "CURATED_SFT" and
            review_0045.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0045.get("derivedSftStatus") == "CURATED_SFT" and
            review_0045.get("sftEligibility") == "APPROVED" and
            review_0045.get("promotionBlocked") is False and
            review_0045.get("independentCuratorReviewRequested") is False and
            review_0045.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0045.get("coPartitionWith") == expected_co_partition_0045 and
            review_0045.get("blockingFindings") == [],
            "episode 0045 independent approval status, partition, or blockers mismatch")
    require(review_0045.get("reviewedArtifact", {}).get("sha256") == expected_sft_hash_0045 and
            review_0045.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0045.get("approvedExport", {}).get("sha256") == expected_sft_hash_0045 and
            review_0045.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0045 review did not preserve the exact quarantine/export binding")
    coverage_0045 = review_0045.get("requirementCoverage", {})
    require(coverage_0045.get("canonicalRequirementIds") == expected_requirement_ids_0045 and
            coverage_0045.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            coverage_0045.get("scenarioCompletion") == "NOT_CLAIMED" and
            coverage_0045.get("scenarioIds") == [],
            "episode 0045 review conflates canonical partial-domain evidence with scenario completion")
    require(review_0045.get("recordingAuthorization", {}).get("status") ==
            "PRESERVED_NON_BLOCKING_HANDOFF_POLICY_CONFLICT" and
            review_0045.get("recordingAuthorization", {}).get("implementationHandoffRequested") is False and
            review_0045.get("recordingAuthorization", {}).get("normalizedOrRewritten") is False,
            "episode 0045 false recording-request provenance was normalized or lost")
    require(review_0045.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0045.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0045 review emitted an unauthorized output")
    for reviewed_ref_0045 in review_0045.get("reviewedArtifacts", []):
        if reviewed_ref_0045.get("id") in {
            "raw-v2", "quarantined-sft", "implementation-patch", "trace-validation", "verification-evidence",
        }:
            local_ref(reviewed_ref_0045, "episode 0045 curator-reviewed artifact")
    historical_manifest_ref_0045 = next(
        (item for item in review_0045.get("reviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0045.get("sha256") ==
            "e123bbbad9d48114e5a8601231d4cdb0a9f87f97a1f5aaa443a8e8ba66710a89" and
            historical_manifest_ref_0045.get("byteSize") == 288459 and
            historical_manifest_ref_0045.get("historicalReference") is True,
            "episode 0045 historical manifest-at-review binding mismatch")

    curator_trace_0045 = review_0045.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0045.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0045 and
            review_0045.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "3959a6c6d9823a5ea8697de931188b29107bf47e" and
            review_0045.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "6f73ca470f62ce62cd1d2633364d4312839397c2" and
            curator_trace_0045.get("events", {}).get("sha256") == expected_curator_events_0045 and
            curator_trace_0045.get("metadata", {}).get("sha256") == expected_curator_metadata_0045 and
            curator_trace_0045.get("seal", {}).get("sha256") == expected_curator_seal_0045,
            "episode 0045 curator trace or reviewed repository binding mismatch")
    resolved_curator_0045 = {
        name: trace_ref(curator_trace_0045.get(name, {}), "episode 0045 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0045.values()):
        curator_seal_0045 = load(resolved_curator_0045["seal"])
        curator_metadata_0045 = load(resolved_curator_0045["metadata"])
        require(curator_seal_0045.get("complete") is True and curator_seal_0045.get("exitCode") == 0 and
                curator_seal_0045.get("changedFiles") == [] and
                curator_seal_0045.get("finalGit", {}).get("head") ==
                "3959a6c6d9823a5ea8697de931188b29107bf47e" and
                curator_seal_0045.get("finalGit", {}).get("tree") ==
                "6f73ca470f62ce62cd1d2633364d4312839397c2",
                "episode 0045 curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0045.get("agent") == "dataset-curator" and
                curator_metadata_0045.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0045.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0045.get("initialGit", {}).get("head") ==
                "3959a6c6d9823a5ea8697de931188b29107bf47e" and
                curator_metadata_0045.get("initialGit", {}).get("tree") ==
                "6f73ca470f62ce62cd1d2633364d4312839397c2",
                "episode 0045 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0045["events"], curator_seal_0045,
                          "episode 0045 curator")
        require(audit_event_pairs(resolved_curator_0045["events"],
                                  "episode 0045 curator") == (54, 54, 54),
                "episode 0045 curator tool proof is not 54/54/54")
        curator_events_text_0045 = resolved_curator_0045["events"].read_text(encoding="utf-8")
        for expected_decision_text_0045 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0045,
            expected_sft_hash_0045,
            expected_messages_hash_0045,
            "PARTIAL_DOMAIN_EVIDENCE",
            "PASS_CO_PARTITION_0035_THROUGH_0044",
        ):
            require(expected_decision_text_0045 in curator_events_text_0045,
                    f"episode 0045 curator trace lacks decision binding {expected_decision_text_0045}")

    source_trace_0045 = by_id.get(episode_0045_id, {}).get("sealedTraceArtifacts", {})
    resolved_source_0045 = {
        name: trace_ref(source_trace_0045.get(name, {}), "episode 0045 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0045.values()):
        source_seal_0045 = load(resolved_source_0045["seal"])
        source_metadata_0045 = load(resolved_source_0045["metadata"])
        require(source_seal_0045.get("complete") is True and source_seal_0045.get("exitCode") == 0 and
                source_metadata_0045.get("agent") == "spec-driven" and
                source_metadata_0045.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0045.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0045 source trace eligibility provenance mismatch")
        audit_event_chain(resolved_source_0045["events"], source_seal_0045,
                          "episode 0045 source trace")
        require(audit_event_pairs(resolved_source_0045["events"],
                                  "episode 0045 source trace") == (66, 66, 66),
                "episode 0045 source tool proof is not 66/66/66")

    entry_0045 = by_id.get(episode_0045_id, {})
    require(entry_0045.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0045.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0045.get("promotionBlocked") is False and
            entry_0045.get("independentCuratorReviewRequested") is False and
            entry_0045.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0045.get("coPartitionWith") == expected_co_partition_0045,
            "episode 0045 manifest promotion gate or partition mismatch")
    manifest_coverage_0045 = entry_0045.get("requirementCoverage", {})
    require(manifest_coverage_0045.get("canonicalRequirementIds") == expected_requirement_ids_0045 and
            manifest_coverage_0045.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            manifest_coverage_0045.get("scenarioCompletion") == "NOT_CLAIMED" and
            manifest_coverage_0045.get("scenarioIds") == [],
            "episode 0045 manifest coverage overclaims scenario completion")
    derived_0045 = entry_0045.get("derivedSftView", {})
    local_ref(derived_0045, "episode 0045 promoted SFT")
    require(derived_0045.get("status") == "CURATED_SFT" and
            derived_0045.get("sha256") == expected_sft_hash_0045 and
            derived_0045.get("reviewedArtifactSha256") == expected_sft_hash_0045 and
            derived_0045.get("messagesCanonicalSha256") == expected_messages_hash_0045 and
            derived_0045.get("structuredToolPairs") == 37,
            "episode 0045 manifest promoted SFT reference mismatch")
    curator_decision_0045 = entry_0045.get("curatorDecision", {})
    require(curator_decision_0045.get("approvalId") == "approval0045" and
            curator_decision_0045.get("status") == "APPROVED" and
            curator_decision_0045.get("decision") == "CURATED_SFT" and
            curator_decision_0045.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0045.get("traceId") == expected_curator_trace_0045 and
            curator_decision_0045.get("reviewedRepositoryHead") ==
            "3959a6c6d9823a5ea8697de931188b29107bf47e" and
            curator_decision_0045.get("reviewedRepositoryTree") ==
            "6f73ca470f62ce62cd1d2633364d4312839397c2" and
            curator_decision_0045.get("reviewedRawSha256") == expected_raw_hash_0045 and
            curator_decision_0045.get("reviewedSftSha256") == expected_sft_hash_0045 and
            curator_decision_0045.get("reviewedMessagesSha256") == expected_messages_hash_0045 and
            curator_decision_0045.get("curatorEventsSha256") == expected_curator_events_0045 and
            curator_decision_0045.get("curatorMetadataSha256") == expected_curator_metadata_0045 and
            curator_decision_0045.get("curatorSealSha256") == expected_curator_seal_0045,
            "episode 0045 manifest curator-decision binding mismatch")
    independent_0045 = entry_0045.get("independentCuration", {})
    local_ref({"path": independent_0045.get("reviewPath"),
               "sha256": independent_0045.get("reviewSha256"),
               "byteSize": independent_0045.get("reviewByteSize")},
              "episode 0045 independent review")
    require(independent_0045.get("reviewSha256") == expected_review_hash_0045 and
            independent_0045.get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW",
            "episode 0045 manifest review or preserved quarantine disposition mismatch")

    promotion_0045 = load(promotion_0045_path)
    require(promotion_0045.get("approvalId") == "approval0045" and
            promotion_0045.get("status") == "CURATED_SFT" and
            promotion_0045.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0045.get("coPartitionWith") == expected_co_partition_0045 and
            promotion_0045.get("promotionBlocked") is False and
            promotion_0045.get("independentCuratorReviewRequested") is False and
            promotion_0045.get("quarantineIndependentReviewDispositionPreserved") is True,
            "episode 0045 promotion status, partition, or quarantine-history gate mismatch")
    require(promotion_0045.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0045 and
            promotion_0045.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0045.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            promotion_0045.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0045 and
            promotion_0045.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0045,
            "episode 0045 promotion hash or independent-review binding mismatch")
    promotion_coverage_0045 = promotion_0045.get("requirementCoverage", {})
    require(promotion_coverage_0045.get("canonicalRequirementIds") == expected_requirement_ids_0045 and
            promotion_coverage_0045.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            promotion_coverage_0045.get("scenarioCompletion") == "NOT_CLAIMED" and
            promotion_coverage_0045.get("scenarioIds") == [],
            "episode 0045 promotion coverage overclaims scenario completion")
    require(promotion_0045.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0045.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0045_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0045_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0045_id}.json").exists(),
            "episode 0045 emitted an unauthorized RL, preference, or evaluation artifact")
    promotion_ref_0045 = entry_0045.get("promotionEvidence", {})
    local_ref(promotion_ref_0045, "episode 0045 promotion evidence")
    require(promotion_ref_0045.get("sha256") == expected_promotion_hash_0045,
            "episode 0045 manifest promotion hash mismatch")

    # Episode 0046 is a byte-identical status-only promotion after approval0046.
    # The raw episode and quarantine remain immutable; the final independent review,
    # promotion overlay, promoted export, and manifest provide effective status.
    episode_0046_id = "0046-signing-request-binding-relation"
    raw_0046_path = DATASET / f"raw/v2/{episode_0046_id}.json"
    quarantine_0046_path = DATASET / f"curated/quarantine/{episode_0046_id}.json"
    promoted_0046_path = DATASET / f"curated/sft/{episode_0046_id}.json"
    review_0046_path = DATASET / "artifacts/final-curation/0046-independent-review.json"
    promotion_0046_path = DATASET / f"artifacts/{episode_0046_id}/sft-promotion.json"
    expected_raw_hash_0046 = "c49e086d2e56cc0ea10433a8e188cb14e4407eef6c1cda6c7b5d28983cb537b3"
    expected_sft_hash_0046 = "bccc6ac4ed2fb11f0ff7df3efe68197ea66451f17e29bf1de987fae5c8838e1d"
    expected_messages_hash_0046 = "42d46bb5efff4f1a014ba26cc7f8393ea41ec2c7e31ee9ddda92033c9ed69205"
    expected_review_hash_0046 = "1244fcf47705fa9c34b160a974b96af1daabed911cda160fe590b4721d93521e"
    expected_promotion_hash_0046 = "779cb900b3c3a06dc882a75586bc817cbeffb6c189d1f5557b7019bcbb795e35"
    expected_curator_trace_0046 = "1439c7e4-53a6-40ca-8647-83fa56803470"
    expected_curator_events_0046 = "815d3337458fdd9cc31cb7a7e9510366f6798cbfd9ed6ba12cf92a3fb92348fd"
    expected_curator_metadata_0046 = "52a11e8babaf67360852762fdd99d3402188fa2b6ac0644a9b545891dddc49ec"
    expected_curator_seal_0046 = "1dd352051c9447c3f38988531d7b837a508a849ce8aa2c943701e3abc9b066b6"
    expected_requirement_ids_0046 = [
        "ADR-0011",
        "REQ-KMS-KEY-AUDIT-008",
        "REQ-KMS-KEY-AUDIT-009",
    ]
    expected_co_partition_0046 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
        "0043-signing-uncertain-result-code-only",
        "0044-signing-terminal-result-closed-union",
        "0045-signing-operation-state-release-gate",
    ]

    for label_0046, path_0046, expected_hash_0046, expected_size_0046 in (
        ("raw", raw_0046_path, expected_raw_hash_0046, 84192),
        ("quarantine", quarantine_0046_path, expected_sft_hash_0046, 116955),
        ("independent review", review_0046_path, expected_review_hash_0046, 11482),
        ("promotion overlay", promotion_0046_path, expected_promotion_hash_0046, 6023),
    ):
        require(path_0046.is_file() and digest(path_0046) == expected_hash_0046 and
                path_0046.stat().st_size == expected_size_0046,
                f"episode 0046 {label_0046} hash or size mismatch")
    require(promoted_0046_path.is_file() and digest(promoted_0046_path) == expected_sft_hash_0046 and
            promoted_0046_path.stat().st_size == 116955 and
            promoted_0046_path.read_bytes() == quarantine_0046_path.read_bytes(),
            "episode 0046 export is not byte-identical to reviewed quarantine")

    reviewed_view_0046 = load(quarantine_0046_path)
    reviewed_messages_0046 = reviewed_view_0046.get("messages", [])
    canonical_messages_0046 = hashlib.sha256(json.dumps(
        reviewed_messages_0046, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0046 = {
        call.get("id")
        for message in reviewed_messages_0046 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0046 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0046 if message.get("role") == "tool"
    }
    role_counts_0046 = Counter(message.get("role") for message in reviewed_messages_0046)
    require(len(reviewed_messages_0046) == 84 and
            role_counts_0046 == Counter({"assistant": 41, "tool": 41, "system": 1, "user": 1}) and
            canonical_messages_0046 == expected_messages_hash_0046 and
            len(reviewed_call_ids_0046) == 41 and
            reviewed_call_ids_0046 == reviewed_observation_ids_0046,
            "episode 0046 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0046.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0046.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0046.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            reviewed_view_0046.get("independentApprovalRequired") is True,
            "episode 0046 reviewed independent-curator disposition was rewritten")

    review_0046 = load(review_0046_path)
    require(review_0046.get("approvalId") == "approval0046" and
            review_0046.get("decision") == "CURATED_SFT" and
            review_0046.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0046.get("derivedSftStatus") == "CURATED_SFT" and
            review_0046.get("sftEligibility") == "APPROVED" and
            review_0046.get("promotionBlocked") is False and
            review_0046.get("independentCuratorReviewRequested") is False and
            review_0046.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0046.get("coPartitionWith") == expected_co_partition_0046 and
            review_0046.get("blockingFindings") == [],
            "episode 0046 independent approval status, partition, or blockers mismatch")
    require(review_0046.get("reviewedArtifact", {}).get("sha256") == expected_sft_hash_0046 and
            review_0046.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0046.get("approvedExport", {}).get("sha256") == expected_sft_hash_0046 and
            review_0046.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0046 review did not preserve exact quarantine/export binding")
    coverage_0046 = review_0046.get("requirementCoverage", {})
    require(coverage_0046.get("canonicalRequirementIds") == expected_requirement_ids_0046 and
            coverage_0046.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            coverage_0046.get("scenarioCompletion") == "NOT_CLAIMED" and
            coverage_0046.get("scenarioIds") == [],
            "episode 0046 review overclaims requirement or scenario completion")
    require(review_0046.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0046.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0046 review emitted an unauthorized output")
    for reviewed_ref_0046 in review_0046.get("reviewedArtifacts", []):
        if reviewed_ref_0046.get("id") in {
            "raw-v2", "quarantined-sft", "implementation-patch", "trace-validation", "verification-evidence",
        }:
            local_ref(reviewed_ref_0046, "episode 0046 curator-reviewed artifact")
    historical_manifest_ref_0046 = next(
        (item for item in review_0046.get("reviewedArtifacts", [])
         if item.get("id") == "manifest-at-review"), {}
    )
    require(historical_manifest_ref_0046.get("sha256") ==
            "8b6adcc5acc90dc18df6f15516a22005f1ad57d49dc612900aa8d90300546098" and
            historical_manifest_ref_0046.get("byteSize") == 299739 and
            historical_manifest_ref_0046.get("historicalReference") is True,
            "episode 0046 historical manifest-at-review binding mismatch")
    historical_audit_ref_0046 = next(
        (item for item in review_0046.get("reviewedArtifacts", [])
         if item.get("id") == "audit-validator-at-review"), {}
    )
    require(historical_audit_ref_0046.get("sha256") ==
            "83ab416e56231c19c56d51205742799a0298311d795973aa9f2d8485b6fef0b3" and
            historical_audit_ref_0046.get("byteSize") == 327342 and
            historical_audit_ref_0046.get("historicalReference") is True,
            "episode 0046 historical audit-validator binding mismatch")

    curator_trace_0046 = review_0046.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0046.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0046 and
            review_0046.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "3a06a6309df0c86ba204694e08cb88f450968e51" and
            review_0046.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "f6a89259f0b20a8a0d5118e98eae2e614138bc4d" and
            curator_trace_0046.get("events", {}).get("sha256") == expected_curator_events_0046 and
            curator_trace_0046.get("metadata", {}).get("sha256") == expected_curator_metadata_0046 and
            curator_trace_0046.get("seal", {}).get("sha256") == expected_curator_seal_0046 and
            curator_trace_0046.get("eventCount") == 280 and
            curator_trace_0046.get("finalEventHash") ==
            "5511ceff09d51aab92b49780c119c62f271fdb4f03796076cf4b4cc929205f99",
            "episode 0046 curator trace or reviewed repository binding mismatch")
    resolved_curator_0046 = {
        name: trace_ref(curator_trace_0046.get(name, {}), "episode 0046 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0046.values()):
        curator_seal_0046 = load(resolved_curator_0046["seal"])
        curator_metadata_0046 = load(resolved_curator_0046["metadata"])
        require(curator_seal_0046.get("complete") is True and curator_seal_0046.get("exitCode") == 0 and
                curator_seal_0046.get("changedFiles") == [] and
                curator_seal_0046.get("finalGit", {}).get("head") ==
                "3a06a6309df0c86ba204694e08cb88f450968e51" and
                curator_seal_0046.get("finalGit", {}).get("tree") ==
                "f6a89259f0b20a8a0d5118e98eae2e614138bc4d",
                "episode 0046 curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0046.get("agent") == "dataset-curator" and
                curator_metadata_0046.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0046.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0046.get("initialGit", {}).get("head") ==
                "3a06a6309df0c86ba204694e08cb88f450968e51" and
                curator_metadata_0046.get("initialGit", {}).get("tree") ==
                "f6a89259f0b20a8a0d5118e98eae2e614138bc4d",
                "episode 0046 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0046["events"], curator_seal_0046,
                          "episode 0046 curator")
        require(audit_event_pairs(resolved_curator_0046["events"],
                                  "episode 0046 curator") == (69, 69, 69),
                "episode 0046 curator tool proof is not 69/69/69")
        curator_events_text_0046 = resolved_curator_0046["events"].read_text(encoding="utf-8")
        for expected_decision_text_0046 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0046,
            expected_sft_hash_0046,
            expected_messages_hash_0046,
            "PASS_CO_PARTITION_0035_THROUGH_0045",
            "No RL, preference, or evaluation output is authorized",
        ):
            require(expected_decision_text_0046 in curator_events_text_0046,
                    f"episode 0046 curator trace lacks decision binding {expected_decision_text_0046}")

    source_trace_0046 = by_id.get(episode_0046_id, {}).get("sealedTraceArtifacts", {})
    resolved_source_0046 = {
        name: trace_ref(source_trace_0046.get(name, {}), "episode 0046 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0046.values()):
        source_seal_0046 = load(resolved_source_0046["seal"])
        source_metadata_0046 = load(resolved_source_0046["metadata"])
        require(source_seal_0046.get("complete") is True and source_seal_0046.get("exitCode") == 0 and
                source_metadata_0046.get("agent") == "spec-driven" and
                source_metadata_0046.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0046.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0046 source trace eligibility provenance mismatch")
        audit_event_chain(resolved_source_0046["events"], source_seal_0046,
                          "episode 0046 source trace")
        require(audit_event_pairs(resolved_source_0046["events"],
                                  "episode 0046 source trace") == (83, 83, 83),
                "episode 0046 source tool proof is not 83/83/83")

    entry_0046 = by_id.get(episode_0046_id, {})
    require(entry_0046.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0046.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0046.get("promotionBlocked") is False and
            entry_0046.get("independentCuratorReviewRequested") is False and
            entry_0046.get("curatorRereviewRequired") is False and
            entry_0046.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0046.get("coPartitionWith") == expected_co_partition_0046,
            "episode 0046 manifest promotion gate or partition mismatch")
    manifest_coverage_0046 = entry_0046.get("requirementCoverage", {})
    require(manifest_coverage_0046.get("canonicalRequirementIds") == expected_requirement_ids_0046 and
            manifest_coverage_0046.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            manifest_coverage_0046.get("scenarioCompletion") == "NOT_CLAIMED" and
            manifest_coverage_0046.get("scenarioIds") == [],
            "episode 0046 manifest coverage overclaims scenario completion")
    derived_0046 = entry_0046.get("derivedSftView", {})
    local_ref(derived_0046, "episode 0046 promoted SFT")
    require(derived_0046.get("status") == "CURATED_SFT" and
            derived_0046.get("sha256") == expected_sft_hash_0046 and
            derived_0046.get("reviewedArtifactSha256") == expected_sft_hash_0046 and
            derived_0046.get("messagesCanonicalSha256") == expected_messages_hash_0046 and
            derived_0046.get("structuredToolPairs") == 41,
            "episode 0046 manifest promoted SFT reference mismatch")
    curator_decision_0046 = entry_0046.get("curatorDecision", {})
    require(curator_decision_0046.get("approvalId") == "approval0046" and
            curator_decision_0046.get("status") == "APPROVED" and
            curator_decision_0046.get("decision") == "CURATED_SFT" and
            curator_decision_0046.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0046.get("traceId") == expected_curator_trace_0046 and
            curator_decision_0046.get("reviewedRepositoryHead") ==
            "3a06a6309df0c86ba204694e08cb88f450968e51" and
            curator_decision_0046.get("reviewedRepositoryTree") ==
            "f6a89259f0b20a8a0d5118e98eae2e614138bc4d" and
            curator_decision_0046.get("reviewedRawSha256") == expected_raw_hash_0046 and
            curator_decision_0046.get("reviewedSftSha256") == expected_sft_hash_0046 and
            curator_decision_0046.get("reviewedMessagesSha256") == expected_messages_hash_0046 and
            curator_decision_0046.get("curatorEventsSha256") == expected_curator_events_0046 and
            curator_decision_0046.get("curatorMetadataSha256") == expected_curator_metadata_0046 and
            curator_decision_0046.get("curatorSealSha256") == expected_curator_seal_0046,
            "episode 0046 manifest curator-decision binding mismatch")
    independent_0046 = entry_0046.get("independentCuration", {})
    local_ref({"path": independent_0046.get("reviewPath"),
               "sha256": independent_0046.get("reviewSha256"),
               "byteSize": independent_0046.get("reviewByteSize")},
              "episode 0046 independent review")
    require(independent_0046.get("reviewSha256") == expected_review_hash_0046 and
            independent_0046.get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW",
            "episode 0046 manifest review or preserved quarantine disposition mismatch")

    promotion_0046 = load(promotion_0046_path)
    require(promotion_0046.get("approvalId") == "approval0046" and
            promotion_0046.get("status") == "CURATED_SFT" and
            promotion_0046.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0046.get("coPartitionWith") == expected_co_partition_0046 and
            promotion_0046.get("promotionBlocked") is False and
            promotion_0046.get("independentCuratorReviewRequested") is False and
            promotion_0046.get("quarantineIndependentReviewDispositionPreserved") is True,
            "episode 0046 promotion status, partition, or quarantine-history gate mismatch")
    require(promotion_0046.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0046 and
            promotion_0046.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0046.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            promotion_0046.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0046 and
            promotion_0046.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0046,
            "episode 0046 promotion hash or independent-review binding mismatch")
    promotion_coverage_0046 = promotion_0046.get("requirementCoverage", {})
    require(promotion_coverage_0046.get("canonicalRequirementIds") == expected_requirement_ids_0046 and
            promotion_coverage_0046.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            promotion_coverage_0046.get("scenarioCompletion") == "NOT_CLAIMED" and
            promotion_coverage_0046.get("scenarioIds") == [],
            "episode 0046 promotion coverage overclaims scenario completion")
    require(promotion_0046.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0046.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0046_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0046_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0046_id}.json").exists(),
            "episode 0046 emitted an unauthorized RL, preference, or evaluation artifact")
    promotion_ref_0046 = entry_0046.get("promotionEvidence", {})
    local_ref(promotion_ref_0046, "episode 0046 promotion evidence")
    require(promotion_ref_0046.get("sha256") == expected_promotion_hash_0046,
            "episode 0046 manifest promotion hash mismatch")

    # Episode 0047 is a byte-identical status-only promotion after approval0047.
    # Raw and quarantine evidence remain immutable; overlays and manifest supply status.
    episode_0047_id = "0047-signing-audit-event-id"
    raw_0047_path = DATASET / f"raw/v2/{episode_0047_id}.json"
    quarantine_0047_path = DATASET / f"curated/quarantine/{episode_0047_id}.json"
    promoted_0047_path = DATASET / f"curated/sft/{episode_0047_id}.json"
    review_0047_path = DATASET / "artifacts/final-curation/0047-independent-review.json"
    promotion_0047_path = DATASET / f"artifacts/{episode_0047_id}/sft-promotion.json"
    expected_raw_hash_0047 = "b7ad53d519838de8a6de8851268680b691a77780feaf26f0377b84390a2fb6aa"
    expected_sft_hash_0047 = "ef080ae3ebb8eca585358e259a0c5bd43dcccfbe5113610544ce63bd067106ac"
    expected_messages_hash_0047 = "4fdc6e754135411f058ae86abe765f5002db7c941bd6ef1f7df7c7ea834de455"
    expected_review_hash_0047 = "40bd75f918926dac5a9bd2c4dbbb84ad2de5c0fdc48a8b2496e2392269dbc268"
    expected_promotion_hash_0047 = "24093137219b7ee835d98d02392885ca540d7d8a1a1a703b04a5c121bcaf9f2a"
    expected_curator_trace_0047 = "95057078-926d-4eef-87e6-eb11cc59ae34"
    expected_curator_events_0047 = "20f9e9ec1809adb40db4851058f6a6ac1e7e9cd7879db0f7690de010c3691ae9"
    expected_curator_metadata_0047 = "a3eb34b82358865943b2d95258e2770be15b111708c2507748d5193934880ff6"
    expected_curator_seal_0047 = "d26b71a851892c12082602b8a0b40022ad6dc15c26826b3b5ccc2466b4d0cbdb"
    expected_requirement_ids_0047 = [
        "ADR-0011",
        "REQ-KMS-KEY-AUDIT-002",
        "REQ-KMS-KEY-AUDIT-006",
        "REQ-KMS-KEY-AUDIT-007",
        "REQ-KMS-KEY-AUDIT-008",
    ]
    expected_co_partition_0047 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
        "0043-signing-uncertain-result-code-only",
        "0044-signing-terminal-result-closed-union",
        "0045-signing-operation-state-release-gate",
        "0046-signing-request-binding-relation",
    ]

    for label_0047, path_0047, expected_hash_0047, expected_size_0047 in (
        ("raw", raw_0047_path, expected_raw_hash_0047, 77139),
        ("quarantine", quarantine_0047_path, expected_sft_hash_0047, 103774),
        ("independent review", review_0047_path, expected_review_hash_0047, 11602),
        ("promotion overlay", promotion_0047_path, expected_promotion_hash_0047, 6042),
    ):
        require(path_0047.is_file() and digest(path_0047) == expected_hash_0047 and
                path_0047.stat().st_size == expected_size_0047,
                f"episode 0047 {label_0047} hash or size mismatch")
    require(promoted_0047_path.is_file() and digest(promoted_0047_path) == expected_sft_hash_0047 and
            promoted_0047_path.stat().st_size == 103774 and
            promoted_0047_path.read_bytes() == quarantine_0047_path.read_bytes(),
            "episode 0047 export is not byte-identical to reviewed quarantine")

    reviewed_view_0047 = load(quarantine_0047_path)
    reviewed_messages_0047 = reviewed_view_0047.get("messages", [])
    canonical_messages_0047 = hashlib.sha256(json.dumps(
        reviewed_messages_0047, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0047 = {
        call.get("id")
        for message in reviewed_messages_0047 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0047 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0047 if message.get("role") == "tool"
    }
    role_counts_0047 = Counter(message.get("role") for message in reviewed_messages_0047)
    require(len(reviewed_messages_0047) == 82 and
            role_counts_0047 == Counter({"tool": 45, "assistant": 35, "system": 1, "user": 1}) and
            canonical_messages_0047 == expected_messages_hash_0047 and
            len(reviewed_call_ids_0047) == 45 and
            reviewed_call_ids_0047 == reviewed_observation_ids_0047,
            "episode 0047 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0047.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0047.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0047.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            reviewed_view_0047.get("independentApprovalRequired") is True,
            "episode 0047 reviewed independent-curator disposition was rewritten")

    review_0047 = load(review_0047_path)
    require(review_0047.get("approvalId") == "approval0047" and
            review_0047.get("decision") == "CURATED_SFT" and
            review_0047.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0047.get("sftEligibility") == "APPROVED" and
            review_0047.get("promotionBlocked") is False and
            review_0047.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0047.get("coPartitionWith") == expected_co_partition_0047 and
            review_0047.get("blockingFindings") == [],
            "episode 0047 independent approval status, partition, or blockers mismatch")
    require(review_0047.get("reviewedArtifact", {}).get("sha256") == expected_sft_hash_0047 and
            review_0047.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0047.get("approvedExport", {}).get("sha256") == expected_sft_hash_0047 and
            review_0047.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0047 review did not preserve exact quarantine/export binding")
    coverage_0047 = review_0047.get("requirementCoverage", {})
    require(coverage_0047.get("canonicalRequirementIds") == expected_requirement_ids_0047 and
            coverage_0047.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            coverage_0047.get("scenarioCompletion") == "NOT_CLAIMED" and
            coverage_0047.get("scenarioIds") == [],
            "episode 0047 review overclaims requirement or scenario completion")
    require(review_0047.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0047.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0047 review emitted an unauthorized output")
    for reviewed_ref_0047 in review_0047.get("reviewedArtifacts", []):
        if reviewed_ref_0047.get("id") in {
            "raw-v2", "quarantined-sft", "implementation-patch", "trace-validation", "verification-evidence",
        }:
            local_ref(reviewed_ref_0047, "episode 0047 curator-reviewed artifact")

    curator_trace_0047 = review_0047.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0047.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0047 and
            review_0047.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "b8128897d41758a786e76c59e292b6df527d6bab" and
            review_0047.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "794859ff916540e1df44dc05313df9bed402b50c" and
            curator_trace_0047.get("events", {}).get("sha256") == expected_curator_events_0047 and
            curator_trace_0047.get("metadata", {}).get("sha256") == expected_curator_metadata_0047 and
            curator_trace_0047.get("seal", {}).get("sha256") == expected_curator_seal_0047 and
            curator_trace_0047.get("eventCount") == 300 and
            curator_trace_0047.get("finalEventHash") ==
            "0eb917948a204ee0e69296afee8d85d37d72301f06fb8653bb9103fdd34bd117",
            "episode 0047 curator trace or reviewed repository binding mismatch")
    resolved_curator_0047 = {
        name: trace_ref(curator_trace_0047.get(name, {}), "episode 0047 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0047.values()):
        curator_seal_0047 = load(resolved_curator_0047["seal"])
        curator_metadata_0047 = load(resolved_curator_0047["metadata"])
        require(curator_seal_0047.get("complete") is True and curator_seal_0047.get("exitCode") == 0 and
                curator_seal_0047.get("changedFiles") == [] and
                curator_seal_0047.get("finalGit", {}).get("head") ==
                "b8128897d41758a786e76c59e292b6df527d6bab" and
                curator_seal_0047.get("finalGit", {}).get("tree") ==
                "794859ff916540e1df44dc05313df9bed402b50c",
                "episode 0047 curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0047.get("agent") == "dataset-curator" and
                curator_metadata_0047.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0047.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0047.get("initialGit", {}).get("head") ==
                "b8128897d41758a786e76c59e292b6df527d6bab" and
                curator_metadata_0047.get("initialGit", {}).get("tree") ==
                "794859ff916540e1df44dc05313df9bed402b50c",
                "episode 0047 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0047["events"], curator_seal_0047,
                          "episode 0047 curator")
        require(audit_event_pairs(resolved_curator_0047["events"],
                                  "episode 0047 curator") == (64, 64, 64),
                "episode 0047 curator tool proof is not 64/64/64")
        curator_events_text_0047 = resolved_curator_0047["events"].read_text(encoding="utf-8")
        for expected_decision_text_0047 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0047,
            expected_sft_hash_0047,
            expected_messages_hash_0047,
            "PASS_CO_PARTITION_0035_THROUGH_0046",
        ):
            require(expected_decision_text_0047 in curator_events_text_0047,
                    f"episode 0047 curator trace lacks decision binding {expected_decision_text_0047}")

    source_trace_0047 = by_id.get(episode_0047_id, {}).get("sealedTraceArtifacts", {})
    resolved_source_0047 = {
        name: trace_ref(source_trace_0047.get(name, {}), "episode 0047 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0047.values()):
        source_seal_0047 = load(resolved_source_0047["seal"])
        source_metadata_0047 = load(resolved_source_0047["metadata"])
        require(source_seal_0047.get("complete") is True and source_seal_0047.get("exitCode") == 0 and
                source_metadata_0047.get("agent") == "spec-driven" and
                source_metadata_0047.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0047.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0047 source trace eligibility provenance mismatch")
        audit_event_chain(resolved_source_0047["events"], source_seal_0047,
                          "episode 0047 source trace")
        require(audit_event_pairs(resolved_source_0047["events"],
                                  "episode 0047 source trace") == (78, 78, 78),
                "episode 0047 source tool proof is not 78/78/78")

    entry_0047 = by_id.get(episode_0047_id, {})
    require(entry_0047.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0047.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0047.get("promotionBlocked") is False and
            entry_0047.get("independentCuratorReviewRequested") is False and
            entry_0047.get("curatorRereviewRequired") is False and
            entry_0047.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0047.get("coPartitionWith") == expected_co_partition_0047,
            "episode 0047 manifest promotion gate or partition mismatch")
    manifest_coverage_0047 = entry_0047.get("requirementCoverage", {})
    require(manifest_coverage_0047.get("canonicalRequirementIds") == expected_requirement_ids_0047 and
            manifest_coverage_0047.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            manifest_coverage_0047.get("scenarioCompletion") == "NOT_CLAIMED" and
            manifest_coverage_0047.get("scenarioIds") == [],
            "episode 0047 manifest coverage overclaims scenario completion")
    derived_0047 = entry_0047.get("derivedSftView", {})
    local_ref(derived_0047, "episode 0047 promoted SFT")
    require(derived_0047.get("status") == "CURATED_SFT" and
            derived_0047.get("sha256") == expected_sft_hash_0047 and
            derived_0047.get("reviewedArtifactSha256") == expected_sft_hash_0047 and
            derived_0047.get("messagesCanonicalSha256") == expected_messages_hash_0047 and
            derived_0047.get("structuredToolPairs") == 45,
            "episode 0047 manifest promoted SFT reference mismatch")
    curator_decision_0047 = entry_0047.get("curatorDecision", {})
    require(curator_decision_0047.get("approvalId") == "approval0047" and
            curator_decision_0047.get("status") == "APPROVED" and
            curator_decision_0047.get("decision") == "CURATED_SFT" and
            curator_decision_0047.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0047.get("traceId") == expected_curator_trace_0047 and
            curator_decision_0047.get("reviewedRepositoryHead") ==
            "b8128897d41758a786e76c59e292b6df527d6bab" and
            curator_decision_0047.get("reviewedRepositoryTree") ==
            "794859ff916540e1df44dc05313df9bed402b50c" and
            curator_decision_0047.get("reviewedRawSha256") == expected_raw_hash_0047 and
            curator_decision_0047.get("reviewedSftSha256") == expected_sft_hash_0047 and
            curator_decision_0047.get("reviewedMessagesSha256") == expected_messages_hash_0047 and
            curator_decision_0047.get("curatorEventsSha256") == expected_curator_events_0047 and
            curator_decision_0047.get("curatorMetadataSha256") == expected_curator_metadata_0047 and
            curator_decision_0047.get("curatorSealSha256") == expected_curator_seal_0047,
            "episode 0047 manifest curator-decision binding mismatch")
    independent_0047 = entry_0047.get("independentCuration", {})
    local_ref({"path": independent_0047.get("reviewPath"),
               "sha256": independent_0047.get("reviewSha256"),
               "byteSize": independent_0047.get("reviewByteSize")},
              "episode 0047 independent review")
    require(independent_0047.get("reviewSha256") == expected_review_hash_0047 and
            independent_0047.get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW",
            "episode 0047 manifest review or preserved quarantine disposition mismatch")

    promotion_0047 = load(promotion_0047_path)
    require(promotion_0047.get("approvalId") == "approval0047" and
            promotion_0047.get("status") == "CURATED_SFT" and
            promotion_0047.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0047.get("coPartitionWith") == expected_co_partition_0047 and
            promotion_0047.get("promotionBlocked") is False and
            promotion_0047.get("independentCuratorReviewRequested") is False and
            promotion_0047.get("quarantineIndependentReviewDispositionPreserved") is True,
            "episode 0047 promotion status, partition, or quarantine-history gate mismatch")
    require(promotion_0047.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0047 and
            promotion_0047.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0047 and
            promotion_0047.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0047.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            promotion_0047.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0047 and
            promotion_0047.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0047,
            "episode 0047 promotion hash or independent-review binding mismatch")
    promotion_coverage_0047 = promotion_0047.get("requirementCoverage", {})
    require(promotion_coverage_0047.get("canonicalRequirementIds") == expected_requirement_ids_0047 and
            promotion_coverage_0047.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            promotion_coverage_0047.get("scenarioCompletion") == "NOT_CLAIMED" and
            promotion_coverage_0047.get("scenarioIds") == [],
            "episode 0047 promotion coverage overclaims scenario completion")
    require(promotion_0047.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0047.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0047_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0047_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0047_id}.json").exists(),
            "episode 0047 emitted an unauthorized RL, preference, or evaluation artifact")
    promotion_ref_0047 = entry_0047.get("promotionEvidence", {})
    local_ref(promotion_ref_0047, "episode 0047 promotion evidence")
    require(promotion_ref_0047.get("sha256") == expected_promotion_hash_0047,
            "episode 0047 manifest promotion hash mismatch")

    # Episode 0048 is a byte-identical status-only promotion after approval0048.
    # Raw, quarantine, and the fingerprint discrepancy remain preserved.
    episode_0048_id = "0048-signing-audit-event-type"
    raw_0048_path = DATASET / f"raw/v2/{episode_0048_id}.json"
    quarantine_0048_path = DATASET / f"curated/quarantine/{episode_0048_id}.json"
    promoted_0048_path = DATASET / f"curated/sft/{episode_0048_id}.json"
    review_0048_path = DATASET / "artifacts/final-curation/0048-independent-review.json"
    promotion_0048_path = DATASET / f"artifacts/{episode_0048_id}/sft-promotion.json"
    expected_raw_hash_0048 = "144d759921f5edbd184429522a76e83a30b216ab177f311eaf4b47fc4d32e3aa"
    expected_sft_hash_0048 = "07498423f96120cf466e41229a7c1ce407fa543419ba02c580cd8d5e455bb483"
    expected_messages_hash_0048 = "7a6dbff8f29672cd4daa1c139258fc18c890c61b21fc3b1a6ead31fa5edf3507"
    expected_review_hash_0048 = "9cd2576f0e02ef9dff2ff0fc15476aad49c6ac246eb3695974040d5b5fb83be6"
    expected_promotion_hash_0048 = "92cefdd1ace4951f69eb9e0323acbeb7f18bdb0339b2e4db9151afecf18c5bfb"
    expected_curator_trace_0048 = "8fe4901a-d73a-459b-945a-fc9c1051b3a8"
    expected_curator_events_0048 = "5a01c0cdec275ed1a162246a59e36f0585eb9351232afe5695bbfbd4021727cc"
    expected_curator_metadata_0048 = "c221219f014b6de446fd8d6c0ce8f68fd3ae5c80c2936dbb9c6b76228b12c406"
    expected_curator_seal_0048 = "1579022151024672ec8b9166c61d8c5db3fce4f88d4399718d0c0c40c69bd936"
    expected_runtime_fingerprint_0048 = "7396c818b198ba81e4d224ef9f0880f873be7bcba2d016a9513ad9a20861ff69"
    expected_metadata_fingerprint_0048 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_requirement_ids_0048 = [
        "ADR-0011",
        "REQ-KMS-KEY-AUDIT-002",
        "REQ-KMS-KEY-AUDIT-006",
        "REQ-KMS-KEY-AUDIT-007",
        "REQ-KMS-KEY-AUDIT-008",
    ]
    expected_co_partition_0048 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
        "0043-signing-uncertain-result-code-only",
        "0044-signing-terminal-result-closed-union",
        "0045-signing-operation-state-release-gate",
        "0046-signing-request-binding-relation",
        "0047-signing-audit-event-id",
    ]

    for label_0048, path_0048, expected_hash_0048, expected_size_0048 in (
        ("raw", raw_0048_path, expected_raw_hash_0048, 63875),
        ("quarantine", quarantine_0048_path, expected_sft_hash_0048, 84213),
        ("independent review", review_0048_path, expected_review_hash_0048, 11895),
        ("promotion overlay", promotion_0048_path, expected_promotion_hash_0048, 6492),
    ):
        require(path_0048.is_file() and digest(path_0048) == expected_hash_0048 and
                path_0048.stat().st_size == expected_size_0048,
                f"episode 0048 {label_0048} hash or size mismatch")
    require(promoted_0048_path.is_file() and digest(promoted_0048_path) == expected_sft_hash_0048 and
            promoted_0048_path.stat().st_size == 84213 and
            promoted_0048_path.read_bytes() == quarantine_0048_path.read_bytes(),
            "episode 0048 export is not byte-identical to reviewed quarantine")

    reviewed_view_0048 = load(quarantine_0048_path)
    reviewed_messages_0048 = reviewed_view_0048.get("messages", [])
    canonical_messages_0048 = hashlib.sha256(json.dumps(
        reviewed_messages_0048, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0048 = {
        call.get("id")
        for message in reviewed_messages_0048 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0048 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0048 if message.get("role") == "tool"
    }
    role_counts_0048 = Counter(message.get("role") for message in reviewed_messages_0048)
    require(len(reviewed_messages_0048) == 52 and
            role_counts_0048 == Counter({"tool": 27, "assistant": 23, "system": 1, "user": 1}) and
            canonical_messages_0048 == expected_messages_hash_0048 and
            len(reviewed_call_ids_0048) == 27 and
            reviewed_call_ids_0048 == reviewed_observation_ids_0048,
            "episode 0048 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0048.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0048.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0048.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            reviewed_view_0048.get("independentApprovalRequired") is True,
            "episode 0048 reviewed independent-curator disposition was rewritten")

    review_0048 = load(review_0048_path)
    require(review_0048.get("approvalId") == "approval0048" and
            review_0048.get("decision") == "CURATED_SFT" and
            review_0048.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0048.get("sftEligibility") == "APPROVED" and
            review_0048.get("promotionBlocked") is False and
            review_0048.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0048.get("coPartitionWith") == expected_co_partition_0048 and
            review_0048.get("blockingFindings") == [],
            "episode 0048 independent approval status, partition, or blockers mismatch")
    require(review_0048.get("reviewedArtifact", {}).get("sha256") == expected_sft_hash_0048 and
            review_0048.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0048.get("approvedExport", {}).get("sha256") == expected_sft_hash_0048 and
            review_0048.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0048 review did not preserve exact quarantine/export binding")
    coverage_0048 = review_0048.get("requirementCoverage", {})
    require(coverage_0048.get("canonicalRequirementIds") == expected_requirement_ids_0048 and
            coverage_0048.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            coverage_0048.get("scenarioCompletion") == "NOT_CLAIMED" and
            coverage_0048.get("scenarioIds") == [],
            "episode 0048 review overclaims requirement or scenario completion")
    require(review_0048.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0048.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0048 review emitted an unauthorized output")
    review_registry_0048 = review_0048.get("toolRegistryProvenance", {})
    require(review_registry_0048.get("runtimeFingerprint") == expected_runtime_fingerprint_0048 and
            review_registry_0048.get("metadataFingerprint") == expected_metadata_fingerprint_0048 and
            review_registry_0048.get("handoffFingerprint") == expected_metadata_fingerprint_0048 and
            review_registry_0048.get("valuesAgree") is False and
            review_registry_0048.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0048.get("disposition") == "PRESERVED_NON_BLOCKING",
            "episode 0048 review normalized or dropped the fingerprint warning")
    for reviewed_ref_0048 in review_0048.get("reviewedArtifacts", []):
        if reviewed_ref_0048.get("id") in {
            "raw-v2", "quarantined-sft", "implementation-patch", "trace-validation", "verification-evidence",
        }:
            local_ref(reviewed_ref_0048, "episode 0048 curator-reviewed artifact")

    curator_trace_0048 = review_0048.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0048.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0048 and
            review_0048.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "f40e4fea463efb1e17b23089ffd4b04c5b24d5dd" and
            review_0048.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "47f842a26f159cfdbcad82577758a21862a08b72" and
            curator_trace_0048.get("events", {}).get("sha256") == expected_curator_events_0048 and
            curator_trace_0048.get("metadata", {}).get("sha256") == expected_curator_metadata_0048 and
            curator_trace_0048.get("seal", {}).get("sha256") == expected_curator_seal_0048 and
            curator_trace_0048.get("eventCount") == 250 and
            curator_trace_0048.get("finalEventHash") ==
            "f1a09be8d1c609527a82098ef72ac54cf9c8f19da3e9fa2af68fd20db8c77e6e",
            "episode 0048 curator trace or reviewed repository binding mismatch")
    resolved_curator_0048 = {
        name: trace_ref(curator_trace_0048.get(name, {}), "episode 0048 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0048.values()):
        curator_seal_0048 = load(resolved_curator_0048["seal"])
        curator_metadata_0048 = load(resolved_curator_0048["metadata"])
        require(curator_seal_0048.get("complete") is True and curator_seal_0048.get("exitCode") == 0 and
                curator_seal_0048.get("changedFiles") == [] and
                curator_seal_0048.get("finalGit", {}).get("head") ==
                "f40e4fea463efb1e17b23089ffd4b04c5b24d5dd" and
                curator_seal_0048.get("finalGit", {}).get("tree") ==
                "47f842a26f159cfdbcad82577758a21862a08b72",
                "episode 0048 curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0048.get("agent") == "dataset-curator" and
                curator_metadata_0048.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0048.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0048.get("initialGit", {}).get("head") ==
                "f40e4fea463efb1e17b23089ffd4b04c5b24d5dd" and
                curator_metadata_0048.get("initialGit", {}).get("tree") ==
                "47f842a26f159cfdbcad82577758a21862a08b72",
                "episode 0048 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0048["events"], curator_seal_0048,
                          "episode 0048 curator")
        require(audit_event_pairs(resolved_curator_0048["events"],
                                  "episode 0048 curator") == (60, 60, 60),
                "episode 0048 curator tool proof is not 60/60/60")
        curator_events_text_0048 = resolved_curator_0048["events"].read_text(encoding="utf-8")
        for expected_decision_text_0048 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0048,
            expected_sft_hash_0048,
            expected_messages_hash_0048,
            "PASS_CO_PARTITION_0035_THROUGH_0047",
            "0048-TOOL-REGISTRY-FINGERPRINT",
        ):
            require(expected_decision_text_0048 in curator_events_text_0048,
                    f"episode 0048 curator trace lacks decision binding {expected_decision_text_0048}")

    source_trace_0048 = by_id.get(episode_0048_id, {}).get("sealedTraceArtifacts", {})
    resolved_source_0048 = {
        name: trace_ref(source_trace_0048.get(name, {}), "episode 0048 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0048.values()):
        source_seal_0048 = load(resolved_source_0048["seal"])
        source_metadata_0048 = load(resolved_source_0048["metadata"])
        require(source_seal_0048.get("complete") is True and source_seal_0048.get("exitCode") == 0 and
                source_metadata_0048.get("agent") == "spec-driven" and
                source_metadata_0048.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0048.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0048 source trace eligibility provenance mismatch")
        audit_event_chain(resolved_source_0048["events"], source_seal_0048,
                          "episode 0048 source trace")
        require(audit_event_pairs(resolved_source_0048["events"],
                                  "episode 0048 source trace") == (51, 51, 51),
                "episode 0048 source tool proof is not 51/51/51")

    entry_0048 = by_id.get(episode_0048_id, {})
    require(entry_0048.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0048.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0048.get("promotionBlocked") is False and
            entry_0048.get("independentCuratorReviewRequested") is False and
            entry_0048.get("curatorRereviewRequired") is False and
            entry_0048.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0048.get("coPartitionWith") == expected_co_partition_0048,
            "episode 0048 manifest promotion gate or partition mismatch")
    manifest_registry_0048 = entry_0048.get("toolRegistryProvenance", {})
    require(manifest_registry_0048.get("runtimeFingerprint") == expected_runtime_fingerprint_0048 and
            manifest_registry_0048.get("metadataFingerprint") == expected_metadata_fingerprint_0048 and
            manifest_registry_0048.get("handoffFingerprint") == expected_metadata_fingerprint_0048 and
            manifest_registry_0048.get("valuesAgree") is False and
            manifest_registry_0048.get("valuesPreservedWithoutNormalization") is True and
            "PRESERVED_AFTER_INDEPENDENT_REVIEW" in manifest_registry_0048.get("disposition", ""),
            "episode 0048 manifest normalized or dropped the fingerprint warning")
    manifest_coverage_0048 = entry_0048.get("requirementCoverage", {})
    require(manifest_coverage_0048.get("canonicalRequirementIds") == expected_requirement_ids_0048 and
            manifest_coverage_0048.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            manifest_coverage_0048.get("scenarioCompletion") == "NOT_CLAIMED" and
            manifest_coverage_0048.get("scenarioIds") == [],
            "episode 0048 manifest coverage overclaims scenario completion")
    derived_0048 = entry_0048.get("derivedSftView", {})
    local_ref(derived_0048, "episode 0048 promoted SFT")
    require(derived_0048.get("status") == "CURATED_SFT" and
            derived_0048.get("sha256") == expected_sft_hash_0048 and
            derived_0048.get("reviewedArtifactSha256") == expected_sft_hash_0048 and
            derived_0048.get("messagesCanonicalSha256") == expected_messages_hash_0048 and
            derived_0048.get("structuredToolPairs") == 27,
            "episode 0048 manifest promoted SFT reference mismatch")
    curator_decision_0048 = entry_0048.get("curatorDecision", {})
    require(curator_decision_0048.get("approvalId") == "approval0048" and
            curator_decision_0048.get("status") == "APPROVED" and
            curator_decision_0048.get("decision") == "CURATED_SFT" and
            curator_decision_0048.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0048.get("traceId") == expected_curator_trace_0048 and
            curator_decision_0048.get("reviewedRepositoryHead") ==
            "f40e4fea463efb1e17b23089ffd4b04c5b24d5dd" and
            curator_decision_0048.get("reviewedRepositoryTree") ==
            "47f842a26f159cfdbcad82577758a21862a08b72" and
            curator_decision_0048.get("reviewedRawSha256") == expected_raw_hash_0048 and
            curator_decision_0048.get("reviewedSftSha256") == expected_sft_hash_0048 and
            curator_decision_0048.get("reviewedMessagesSha256") == expected_messages_hash_0048 and
            curator_decision_0048.get("curatorEventsSha256") == expected_curator_events_0048 and
            curator_decision_0048.get("curatorMetadataSha256") == expected_curator_metadata_0048 and
            curator_decision_0048.get("curatorSealSha256") == expected_curator_seal_0048,
            "episode 0048 manifest curator-decision binding mismatch")
    independent_0048 = entry_0048.get("independentCuration", {})
    local_ref({"path": independent_0048.get("reviewPath"),
               "sha256": independent_0048.get("reviewSha256"),
               "byteSize": independent_0048.get("reviewByteSize")},
              "episode 0048 independent review")
    require(independent_0048.get("reviewSha256") == expected_review_hash_0048 and
            independent_0048.get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            independent_0048.get("toolRegistryFingerprintWarning") == "PRESERVED_NON_BLOCKING",
            "episode 0048 manifest review, quarantine history, or warning mismatch")

    promotion_0048 = load(promotion_0048_path)
    require(promotion_0048.get("approvalId") == "approval0048" and
            promotion_0048.get("status") == "CURATED_SFT" and
            promotion_0048.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0048.get("coPartitionWith") == expected_co_partition_0048 and
            promotion_0048.get("promotionBlocked") is False and
            promotion_0048.get("independentCuratorReviewRequested") is False and
            promotion_0048.get("quarantineIndependentReviewDispositionPreserved") is True,
            "episode 0048 promotion status, partition, or quarantine-history gate mismatch")
    require(promotion_0048.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0048 and
            promotion_0048.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0048 and
            promotion_0048.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0048.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            promotion_0048.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0048 and
            promotion_0048.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0048,
            "episode 0048 promotion hash or independent-review binding mismatch")
    promotion_registry_0048 = promotion_0048.get("toolRegistryProvenance", {})
    require(promotion_registry_0048.get("runtimeFingerprint") == expected_runtime_fingerprint_0048 and
            promotion_registry_0048.get("metadataFingerprint") == expected_metadata_fingerprint_0048 and
            promotion_registry_0048.get("valuesAgree") is False and
            promotion_registry_0048.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0048.get("disposition") == "PRESERVED_NON_BLOCKING",
            "episode 0048 promotion normalized or dropped the fingerprint warning")
    promotion_coverage_0048 = promotion_0048.get("requirementCoverage", {})
    require(promotion_coverage_0048.get("canonicalRequirementIds") == expected_requirement_ids_0048 and
            promotion_coverage_0048.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            promotion_coverage_0048.get("scenarioCompletion") == "NOT_CLAIMED" and
            promotion_coverage_0048.get("scenarioIds") == [],
            "episode 0048 promotion coverage overclaims scenario completion")
    require(promotion_0048.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0048.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0048_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0048_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0048_id}.json").exists(),
            "episode 0048 emitted an unauthorized RL, preference, or evaluation artifact")
    promotion_ref_0048 = entry_0048.get("promotionEvidence", {})
    local_ref(promotion_ref_0048, "episode 0048 promotion evidence")
    require(promotion_ref_0048.get("sha256") == expected_promotion_hash_0048,
            "episode 0048 manifest promotion hash mismatch")

    # Episode 0049 is a byte-identical status-only promotion after approval0049.
    # Raw, quarantine, parent 0036, the 0035-0048 family, and the fingerprint warning stay preserved.
    episode_0049_id = "0049-signing-operation-kind-sign-prehashed"
    raw_0049_path = DATASET / f"raw/v2/{episode_0049_id}.json"
    quarantine_0049_path = DATASET / f"curated/quarantine/{episode_0049_id}.json"
    promoted_0049_path = DATASET / f"curated/sft/{episode_0049_id}.json"
    review_0049_path = DATASET / "artifacts/final-curation/0049-independent-review.json"
    promotion_0049_path = DATASET / f"artifacts/{episode_0049_id}/sft-promotion.json"
    expected_raw_hash_0049 = "3cc03df03886837bddc177790ce986d91d0d68d37cb3a85612164a80be5435c7"
    expected_sft_hash_0049 = "600a60e93f36c51c74b3524ade133ec554a80ae9bdd27ff75d6f768ea9f4d279"
    expected_messages_hash_0049 = "c3a1aa12c6f437bc1efb0ab24d5eb32cc1e8ea879c3e5dc9282032c6ac363cd5"
    expected_review_hash_0049 = "fa899c26ef4aefd908fe4ca20aeb2083b70d277f7d8d9a2edaefa6db0861b444"
    expected_promotion_hash_0049 = "29a525f33eb86e742aeea9a22ac0c1bf4dc91727d5d3ceb15eae01775e2f7101"
    expected_curator_trace_0049 = "6751e38d-44b7-4565-bf4e-4d2c17745680"
    expected_curator_events_0049 = "3eba798eb74ab4e594380d6c581356cd12ddd6b66b70e5d80792901a0d0f05a8"
    expected_curator_metadata_0049 = "06e765e57bb863f337954ad417352cc8ad534475697f99e55896fd37bb74268c"
    expected_curator_seal_0049 = "3cf97362af741e7938a098061d36db2c5507ce8feb364e75be73a9f91bb38536"
    expected_runtime_fingerprint_0049 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0049 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_requirement_ids_0049 = ["ADR-0011", "REQ-KMS-KEY-AUDIT-009"]
    expected_co_partition_0049 = [
        "0035-signing-operation-id-canonical-base64url",
        "0036-signing-operation-kind-sign-content",
        "0037-signing-request-fingerprint-opaque-32-byte",
        "0038-signing-scheme-stable-vocabulary",
        "0039-signing-request-binding-exact-identity",
        "0040-signing-terminal-outcome-stable-vocabulary",
        "0041-signing-success-result-exact-p256-der",
        "0042-signing-failure-result-code-only",
        "0043-signing-uncertain-result-code-only",
        "0044-signing-terminal-result-closed-union",
        "0045-signing-operation-state-release-gate",
        "0046-signing-request-binding-relation",
        "0047-signing-audit-event-id",
        "0048-signing-audit-event-type",
    ]

    for label_0049, path_0049, expected_hash_0049, expected_size_0049 in (
        ("raw", raw_0049_path, expected_raw_hash_0049, 81535),
        ("quarantine", quarantine_0049_path, expected_sft_hash_0049, 63398),
        ("independent review", review_0049_path, expected_review_hash_0049, 11991),
        ("promotion overlay", promotion_0049_path, expected_promotion_hash_0049, 6581),
    ):
        require(path_0049.is_file() and digest(path_0049) == expected_hash_0049 and
                path_0049.stat().st_size == expected_size_0049,
                f"episode 0049 {label_0049} hash or size mismatch")
    require(promoted_0049_path.is_file() and digest(promoted_0049_path) == expected_sft_hash_0049 and
            promoted_0049_path.stat().st_size == 63398 and
            promoted_0049_path.read_bytes() == quarantine_0049_path.read_bytes(),
            "episode 0049 export is not byte-identical to reviewed quarantine")

    reviewed_view_0049 = load(quarantine_0049_path)
    reviewed_messages_0049 = reviewed_view_0049.get("messages", [])
    canonical_messages_0049 = hashlib.sha256(json.dumps(
        reviewed_messages_0049, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")).hexdigest()
    reviewed_call_ids_0049 = {
        call.get("id")
        for message in reviewed_messages_0049 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    }
    reviewed_observation_ids_0049 = {
        message.get("tool_call_id")
        for message in reviewed_messages_0049 if message.get("role") == "tool"
    }
    role_counts_0049 = Counter(message.get("role") for message in reviewed_messages_0049)
    require(len(reviewed_messages_0049) == 44 and
            role_counts_0049 == Counter({"assistant": 21, "tool": 21, "system": 1, "user": 1}) and
            canonical_messages_0049 == expected_messages_hash_0049 and
            len(reviewed_call_ids_0049) == 21 and
            reviewed_call_ids_0049 == reviewed_observation_ids_0049,
            "episode 0049 candidate shape, canonical hash, or pairing mismatch")
    require(reviewed_view_0049.get("curationStatus") == "QUARANTINED" and
            reviewed_view_0049.get("quarantine", {}).get("promotionBlocked") is True and
            reviewed_view_0049.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            reviewed_view_0049.get("independentApprovalRequired") is True and
            reviewed_view_0049.get("coPartitionWith") == expected_co_partition_0049,
            "episode 0049 reviewed quarantine status, partition, or disposition was rewritten")

    review_0049 = load(review_0049_path)
    require(review_0049.get("approvalId") == "approval0049" and
            review_0049.get("decision") == "CURATED_SFT" and
            review_0049.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0049.get("sftEligibility") == "APPROVED" and
            review_0049.get("promotionBlocked") is False and
            review_0049.get("parentEpisodeId") == "0036-signing-operation-kind-sign-content" and
            review_0049.get("partitionFamily") == "kms-signing-operation-identity" and
            review_0049.get("coPartitionWith") == expected_co_partition_0049 and
            review_0049.get("blockingFindings") == [],
            "episode 0049 independent approval, parent, partition, or blockers mismatch")
    require(review_0049.get("reviewedArtifact", {}).get("sha256") == expected_sft_hash_0049 and
            review_0049.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0049.get("approvedExport", {}).get("sha256") == expected_sft_hash_0049 and
            review_0049.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True,
            "episode 0049 review did not preserve exact quarantine/export binding")
    coverage_0049 = review_0049.get("requirementCoverage", {})
    require(coverage_0049.get("canonicalRequirementIds") == expected_requirement_ids_0049 and
            coverage_0049.get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            coverage_0049.get("scenarioCompletion") == "NOT_CLAIMED" and
            coverage_0049.get("scenarioIds") == [],
            "episode 0049 review overclaims requirement or scenario completion")
    require(review_0049.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0049.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0049 review emitted an unauthorized output")
    review_registry_0049 = review_0049.get("toolRegistryProvenance", {})
    require(review_registry_0049.get("runtimeFingerprint") == expected_runtime_fingerprint_0049 and
            review_registry_0049.get("metadataFingerprint") == expected_metadata_fingerprint_0049 and
            review_registry_0049.get("handoffFingerprint") == expected_metadata_fingerprint_0049 and
            review_registry_0049.get("valuesAgree") is False and
            review_registry_0049.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0049.get("disposition") == "PRESERVED_NON_BLOCKING",
            "episode 0049 review normalized or dropped the fingerprint warning")
    for reviewed_ref_0049 in review_0049.get("reviewedArtifacts", []):
        if reviewed_ref_0049.get("id") in {
            "raw-v2", "quarantined-sft", "implementation-patch", "trace-validation", "verification-evidence",
        }:
            local_ref(reviewed_ref_0049, "episode 0049 curator-reviewed artifact")

    curator_trace_0049 = review_0049.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0049.get("curatorProvenance", {}).get("decisionTraceId") == expected_curator_trace_0049 and
            review_0049.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "a71f1e125477e71c999b217a6097fbeb61c06452" and
            review_0049.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "9d81a38ea0e1157d86c68cd0214d08c63a9daa0b" and
            curator_trace_0049.get("events", {}).get("sha256") == expected_curator_events_0049 and
            curator_trace_0049.get("metadata", {}).get("sha256") == expected_curator_metadata_0049 and
            curator_trace_0049.get("seal", {}).get("sha256") == expected_curator_seal_0049 and
            curator_trace_0049.get("eventCount") == 208 and
            curator_trace_0049.get("finalEventHash") ==
            "d3d69bd3b164aa9aa88308c86ccd2ed17d29cd29f2fc1d16ddee222d78eeed62",
            "episode 0049 curator trace or reviewed repository binding mismatch")
    resolved_curator_0049 = {
        name: trace_ref(curator_trace_0049.get(name, {}), "episode 0049 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0049.values()):
        curator_seal_0049 = load(resolved_curator_0049["seal"])
        curator_metadata_0049 = load(resolved_curator_0049["metadata"])
        require(curator_seal_0049.get("complete") is True and curator_seal_0049.get("exitCode") == 0 and
                curator_seal_0049.get("changedFiles") == [] and
                curator_seal_0049.get("finalGit", {}).get("head") ==
                "a71f1e125477e71c999b217a6097fbeb61c06452" and
                curator_seal_0049.get("finalGit", {}).get("tree") ==
                "9d81a38ea0e1157d86c68cd0214d08c63a9daa0b",
                "episode 0049 curator trace is incomplete, failed, mutating, or moved from reviewed state")
        require(curator_metadata_0049.get("agent") == "dataset-curator" and
                curator_metadata_0049.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0049.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0049.get("initialGit", {}).get("head") ==
                "a71f1e125477e71c999b217a6097fbeb61c06452" and
                curator_metadata_0049.get("initialGit", {}).get("tree") ==
                "9d81a38ea0e1157d86c68cd0214d08c63a9daa0b",
                "episode 0049 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0049["events"], curator_seal_0049,
                          "episode 0049 curator")
        require(audit_event_pairs(resolved_curator_0049["events"],
                                  "episode 0049 curator") == (49, 49, 49),
                "episode 0049 curator tool proof is not 49/49/49")
        curator_events_text_0049 = resolved_curator_0049["events"].read_text(encoding="utf-8")
        for expected_decision_text_0049 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0049,
            expected_sft_hash_0049,
            expected_messages_hash_0049,
            "PASS_0035_THROUGH_0048",
            "TOOL_REGISTRY_FINGERPRINT_MISMATCH",
        ):
            require(expected_decision_text_0049 in curator_events_text_0049,
                    f"episode 0049 curator trace lacks decision binding {expected_decision_text_0049}")

    entry_0049 = by_id.get(episode_0049_id, {})
    require(entry_0049.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0049.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0049.get("promotionBlocked") is False and
            entry_0049.get("independentCuratorReviewRequested") is False and
            entry_0049.get("curatorRereviewRequired") is False and
            entry_0049.get("parentEpisodeId") == "0036-signing-operation-kind-sign-content" and
            entry_0049.get("partitionFamily") == "kms-signing-operation-identity" and
            entry_0049.get("coPartitionWith") == expected_co_partition_0049,
            "episode 0049 manifest promotion gate, parent, or partition mismatch")
    manifest_registry_0049 = entry_0049.get("toolRegistryProvenance", {})
    require(manifest_registry_0049.get("runtimeFingerprint") == expected_runtime_fingerprint_0049 and
            manifest_registry_0049.get("metadataFingerprint") == expected_metadata_fingerprint_0049 and
            manifest_registry_0049.get("handoffFingerprint") == expected_metadata_fingerprint_0049 and
            manifest_registry_0049.get("valuesAgree") is False and
            manifest_registry_0049.get("valuesPreservedWithoutNormalization") is True and
            "PRESERVED_AFTER_INDEPENDENT_REVIEW" in manifest_registry_0049.get("disposition", ""),
            "episode 0049 manifest normalized or dropped the fingerprint warning")
    derived_0049 = entry_0049.get("derivedSftView", {})
    local_ref(derived_0049, "episode 0049 promoted SFT")
    require(derived_0049.get("status") == "CURATED_SFT" and
            derived_0049.get("sha256") == expected_sft_hash_0049 and
            derived_0049.get("reviewedArtifactSha256") == expected_sft_hash_0049 and
            derived_0049.get("messagesCanonicalSha256") == expected_messages_hash_0049 and
            derived_0049.get("structuredToolPairs") == 21,
            "episode 0049 manifest promoted SFT reference mismatch")
    curator_decision_0049 = entry_0049.get("curatorDecision", {})
    require(curator_decision_0049.get("approvalId") == "approval0049" and
            curator_decision_0049.get("status") == "APPROVED" and
            curator_decision_0049.get("decision") == "CURATED_SFT" and
            curator_decision_0049.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0049.get("traceId") == expected_curator_trace_0049 and
            curator_decision_0049.get("reviewedRepositoryHead") ==
            "a71f1e125477e71c999b217a6097fbeb61c06452" and
            curator_decision_0049.get("reviewedRepositoryTree") ==
            "9d81a38ea0e1157d86c68cd0214d08c63a9daa0b" and
            curator_decision_0049.get("reviewedRawSha256") == expected_raw_hash_0049 and
            curator_decision_0049.get("reviewedSftSha256") == expected_sft_hash_0049 and
            curator_decision_0049.get("reviewedMessagesSha256") == expected_messages_hash_0049 and
            curator_decision_0049.get("curatorEventsSha256") == expected_curator_events_0049 and
            curator_decision_0049.get("curatorMetadataSha256") == expected_curator_metadata_0049 and
            curator_decision_0049.get("curatorSealSha256") == expected_curator_seal_0049,
            "episode 0049 manifest curator-decision binding mismatch")
    independent_0049 = entry_0049.get("independentCuration", {})
    local_ref({"path": independent_0049.get("reviewPath"),
               "sha256": independent_0049.get("reviewSha256"),
               "byteSize": independent_0049.get("reviewByteSize")},
              "episode 0049 independent review")
    require(independent_0049.get("reviewSha256") == expected_review_hash_0049 and
            independent_0049.get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            independent_0049.get("toolRegistryFingerprintWarning") == "PRESERVED_NON_BLOCKING",
            "episode 0049 manifest review, quarantine history, or warning mismatch")

    promotion_0049 = load(promotion_0049_path)
    require(promotion_0049.get("approvalId") == "approval0049" and
            promotion_0049.get("status") == "CURATED_SFT" and
            promotion_0049.get("parentEpisodeId") == "0036-signing-operation-kind-sign-content" and
            promotion_0049.get("partitionFamily") == "kms-signing-operation-identity" and
            promotion_0049.get("coPartitionWith") == expected_co_partition_0049 and
            promotion_0049.get("promotionBlocked") is False and
            promotion_0049.get("independentCuratorReviewRequested") is False and
            promotion_0049.get("quarantineIndependentReviewDispositionPreserved") is True,
            "episode 0049 promotion status, parent, partition, or quarantine-history gate mismatch")
    require(promotion_0049.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0049 and
            promotion_0049.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0049 and
            promotion_0049.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0049.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            promotion_0049.get("independentCuration", {}).get("reviewSha256") == expected_review_hash_0049 and
            promotion_0049.get("independentCuration", {}).get("curatorSealSha256") == expected_curator_seal_0049,
            "episode 0049 promotion hash or independent-review binding mismatch")
    promotion_registry_0049 = promotion_0049.get("toolRegistryProvenance", {})
    require(promotion_registry_0049.get("runtimeFingerprint") == expected_runtime_fingerprint_0049 and
            promotion_registry_0049.get("metadataFingerprint") == expected_metadata_fingerprint_0049 and
            promotion_registry_0049.get("valuesAgree") is False and
            promotion_registry_0049.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0049.get("disposition") == "PRESERVED_NON_BLOCKING",
            "episode 0049 promotion normalized or dropped the fingerprint warning")
    require(promotion_0049.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0049.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0049_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0049_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0049_id}.json").exists(),
            "episode 0049 emitted an unauthorized RL, preference, or evaluation artifact")
    promotion_ref_0049 = entry_0049.get("promotionEvidence", {})
    local_ref(promotion_ref_0049, "episode 0049 promotion evidence")
    require(promotion_ref_0049.get("sha256") == expected_promotion_hash_0049,
            "episode 0049 manifest promotion hash mismatch")

    # Episode 0050 preserves its initial nonapproval and correction overlay, then
    # applies approval0050 as a fresh append-only rereview plus byte-identical
    # status-only promotion. Raw, quarantine, prior review, and correction bytes
    # remain immutable, including the disclosed tool-registry mismatch.
    episode_0050_id = "0050-policy-id-canonical-base64url"
    expected_raw_hash_0050 = "affaa85bd981fe9ab0e68522a2d1354558d426e56805ee1dffa99e327e69ea51"
    expected_sft_hash_0050 = "800a0f5575e212c60186422bb07f2c41ea6f076eb8ca11270a649175a924be40"
    expected_messages_hash_0050 = "099bca8012d04dfbef6a9f4a2a02ee489851fa0d2e5ead0a06032ef6a6c65110"
    expected_runtime_fingerprint_0050 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0050 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_prior_curator_trace_0050 = "519397f1-42ab-407f-a12f-e53d688d2872"
    expected_fresh_curator_trace_0050 = "900127d9-a755-4c12-baec-2d8b9b8d89c3"
    expected_fresh_curator_events_0050 = "8261c6312d9643f62d4024b6419fab341c829fa1ab75a05aa6b3e6e198b8aa8f"
    expected_fresh_curator_metadata_0050 = "e09000efc807d7fe7ca9aa7aa7890d06ae28d150eae127329acb3040c2df223d"
    expected_fresh_curator_seal_0050 = "a5e6209526e6d0408bcca633be947b234ae178fc81fc1936e9f4c67399a45060"
    expected_prior_review_hash_0050 = "21a51e89938e3b78ba509d7bdfe8e051ce46f75bf49b6cfc2622941ddf37a227"
    expected_correction_hash_0050 = "627f656a6237275dbc0d20923a5c80fafc588a0513e7bc7cb9f181162c99becd"
    expected_approval_hash_0050 = "129109636b86ad50162a6ccd804d0f4aa3c3243cb472cff2381528a15c326870"
    expected_promotion_hash_0050 = "eed949f95d4e8bcf5d4a4d8a708ed2bae1026ac4531ff070fdbed36381bc12a2"
    review_0050_path = DATASET / "artifacts/final-curation/0050-independent-review.json"
    overlay_0050_path = DATASET / f"artifacts/{episode_0050_id}/curator-correction-overlay.json"
    approval_0050_path = DATASET / "artifacts/final-curation/0050-independent-rereview-approval.json"
    promotion_0050_path = DATASET / f"artifacts/{episode_0050_id}/sft-promotion.json"
    raw_0050_path = DATASET / f"raw/v2/{episode_0050_id}.json"
    quarantine_0050_path = DATASET / f"curated/quarantine/{episode_0050_id}.messages.json"
    promoted_0050_path = DATASET / f"curated/sft/{episode_0050_id}.messages.json"

    for label_0050, path_0050, expected_hash_0050, expected_size_0050 in (
        ("raw", raw_0050_path, expected_raw_hash_0050, 157049),
        ("quarantine", quarantine_0050_path, expected_sft_hash_0050, 128835),
        ("prior nonapproval review", review_0050_path, expected_prior_review_hash_0050, 7293),
        ("correction overlay", overlay_0050_path, expected_correction_hash_0050, 9009),
        ("fresh rereview approval", approval_0050_path, expected_approval_hash_0050, 12016),
        ("promotion overlay", promotion_0050_path, expected_promotion_hash_0050, 7208),
    ):
        require(path_0050.is_file() and digest(path_0050) == expected_hash_0050 and
                path_0050.stat().st_size == expected_size_0050,
                f"episode 0050 {label_0050} hash or size mismatch")
    require(promoted_0050_path.is_file() and digest(promoted_0050_path) == expected_sft_hash_0050 and
            promoted_0050_path.stat().st_size == 128835 and
            promoted_0050_path.read_bytes() == quarantine_0050_path.read_bytes(),
            "episode 0050 export is not byte-identical to reviewed quarantine")
    view_0050 = load(quarantine_0050_path)
    canonical_messages_0050 = hashlib.sha256(
        json.dumps(view_0050.get("messages", []), sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    require(canonical_messages_0050 == expected_messages_hash_0050 and
            view_0050.get("curationStatus") == "QUARANTINED" and
            view_0050.get("quarantine", {}).get("promotionBlocked") is True,
            "episode 0050 quarantine shape, message hash, or promotion block changed")

    review_0050 = load(review_0050_path)
    require(review_0050.get("decision") == "NEEDS_HUMAN_REVIEW" and
            review_0050.get("curatorProvenance", {}).get("decision") == "CORRECTION_REQUIRED" and
            review_0050.get("curatorProvenance", {}).get("decisionTraceId") == expected_prior_curator_trace_0050 and
            review_0050.get("rawCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0050.get("effectiveCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0050.get("derivedSftStatus") == "QUARANTINED" and
            review_0050.get("sftEligibility") == "NEEDS_HUMAN_REVIEW" and
            review_0050.get("promotionBlocked") is True and
            review_0050.get("curatorRereviewRequired") is True,
            "episode 0050 non-approval review status or curator binding mismatch")
    require(review_0050.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0050 review emitted an unauthorized output")
    review_registry_0050 = review_0050.get("toolRegistryProvenance", {})
    require(review_registry_0050.get("runtimeFingerprint") == expected_runtime_fingerprint_0050 and
            review_registry_0050.get("metadataFingerprint") == expected_metadata_fingerprint_0050 and
            review_registry_0050.get("handoffFingerprint") == expected_metadata_fingerprint_0050 and
            review_registry_0050.get("valuesAgree") is False and
            review_registry_0050.get("disposition") ==
            "PROVENANCE_WARNING_PENDING_INDEPENDENT_REREVIEW",
            "episode 0050 review normalized or dropped the runtime fingerprint mismatch")
    for reviewed_ref_0050 in review_0050.get("reviewedArtifacts", []):
        local_ref(reviewed_ref_0050, "episode 0050 curator-reviewed artifact")

    overlay_0050 = load(overlay_0050_path)
    require(overlay_0050.get("status") == "CORRECTED_PENDING_REREVIEW" and
            overlay_0050.get("effectiveStatus", {}).get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            overlay_0050.get("effectiveStatus", {}).get("effectiveCurationStatus") == "BEHAVIOR_VERIFIED" and
            overlay_0050.get("effectiveStatus", {}).get("derivedSftViewStatus") == "QUARANTINED" and
            overlay_0050.get("effectiveStatus", {}).get("sftEligibility") == "NEEDS_HUMAN_REVIEW" and
            overlay_0050.get("effectiveStatus", {}).get("promotionBlocked") is True and
            overlay_0050.get("effectiveStatus", {}).get("curatorRereviewRequired") is True and
            overlay_0050.get("effectiveStatus", {}).get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0050 correction overlay effective status mismatch")
    overlay_registry_0050 = overlay_0050.get("toolRegistryProvenanceCorrection", {})
    require(overlay_registry_0050.get("runtimeEventSequence") == 0 and
            overlay_registry_0050.get("runtimeFingerprint") == expected_runtime_fingerprint_0050 and
            overlay_registry_0050.get("metadataFingerprint") == expected_metadata_fingerprint_0050 and
            overlay_registry_0050.get("handoffFingerprint") == expected_metadata_fingerprint_0050 and
            overlay_registry_0050.get("valuesAgree") is False and
            overlay_registry_0050.get("effectiveDisposition") ==
            "PROVENANCE_WARNING_PENDING_INDEPENDENT_REREVIEW",
            "episode 0050 correction overlay does not supersede PASS_VALUES_AGREE")
    require(overlay_0050.get("freshRereviewHandoff", {}).get("required") is True and
            overlay_0050.get("freshRereviewHandoff", {}).get("artifactSha256") == expected_sft_hash_0050 and
            overlay_0050.get("freshRereviewHandoff", {}).get("rawEpisodeSha256") == expected_raw_hash_0050 and
            overlay_0050.get("freshRereviewHandoff", {}).get("partitionFamily") ==
            "kms-key-policy-identity",
            "episode 0050 fresh curator handoff is missing or unbound")

    entry_0050 = by_id.get(episode_0050_id, {})
    registry_0050 = entry_0050.get("toolRegistryProvenance", {})
    require(entry_0050.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0050.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0050.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0050.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0050.get("promotionBlocked") is False and
            entry_0050.get("independentCuratorReviewRequested") is False and
            entry_0050.get("curatorRereviewRequired") is False and
            entry_0050.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0050.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0050.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0050 manifest promotion, rereview, correction, or output status mismatch")
    require(registry_0050.get("runtimeFingerprint") == expected_runtime_fingerprint_0050 and
            registry_0050.get("metadataFingerprint") == expected_metadata_fingerprint_0050 and
            registry_0050.get("handoffFingerprint") == expected_metadata_fingerprint_0050 and
            registry_0050.get("valuesAgree") is False and
            registry_0050.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0050 manifest normalized or dropped the reviewed fingerprint warning")
    correction_refs_0050 = entry_0050.get("evidenceCorrections", [])
    require(len(correction_refs_0050) == 1, "episode 0050 manifest correction overlay reference missing")
    for correction_ref_0050 in correction_refs_0050:
        local_ref(correction_ref_0050, "episode 0050 correction overlay")
    derived_0050 = entry_0050.get("derivedSftView", {})
    local_ref(derived_0050, "episode 0050 promoted SFT")
    require(derived_0050.get("sha256") == expected_sft_hash_0050 and
            derived_0050.get("reviewedArtifactSha256") == expected_sft_hash_0050 and
            derived_0050.get("messagesCanonicalSha256") == expected_messages_hash_0050 and
            derived_0050.get("structuredToolPairs") == 33,
            "episode 0050 manifest promoted SFT reference mismatch")
    curator_decision_0050 = entry_0050.get("curatorDecision", {})
    require(curator_decision_0050.get("approvalId") == "approval0050" and
            curator_decision_0050.get("status") == "APPROVED" and
            curator_decision_0050.get("decision") == "CURATED_SFT" and
            curator_decision_0050.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0050.get("traceId") == expected_fresh_curator_trace_0050 and
            curator_decision_0050.get("reviewedRepositoryHead") ==
            "4a83b6be08cf872626a68f1daa427d0b4f1bc8c4" and
            curator_decision_0050.get("reviewedRepositoryTree") ==
            "1df7376b56cc87bf0c082ac269c1245520533719" and
            curator_decision_0050.get("reviewedRawSha256") == expected_raw_hash_0050 and
            curator_decision_0050.get("reviewedSftSha256") == expected_sft_hash_0050 and
            curator_decision_0050.get("reviewedMessagesSha256") == expected_messages_hash_0050 and
            curator_decision_0050.get("curatorEventsSha256") == expected_fresh_curator_events_0050 and
            curator_decision_0050.get("curatorMetadataSha256") == expected_fresh_curator_metadata_0050 and
            curator_decision_0050.get("curatorSealSha256") == expected_fresh_curator_seal_0050,
            "episode 0050 manifest fresh curator-decision binding mismatch")
    independent_0050 = entry_0050.get("independentCuration", {})
    local_ref({"path": independent_0050.get("reviewPath"),
               "sha256": independent_0050.get("reviewSha256"),
               "byteSize": independent_0050.get("reviewByteSize")},
              "episode 0050 fresh independent approval")
    require(independent_0050.get("decision") == "CURATED_SFT" and
            independent_0050.get("decisionTraceId") == expected_fresh_curator_trace_0050 and
            independent_0050.get("reviewSha256") == expected_approval_hash_0050 and
            independent_0050.get("priorNonapprovalReviewSha256") == expected_prior_review_hash_0050 and
            independent_0050.get("correctionOverlaySha256") == expected_correction_hash_0050 and
            independent_0050.get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0050 manifest fresh approval/correction-chain binding mismatch")
    promotion_ref_0050 = entry_0050.get("promotionEvidence", {})
    local_ref(promotion_ref_0050, "episode 0050 promotion evidence")
    require(promotion_ref_0050.get("sha256") == expected_promotion_hash_0050,
            "episode 0050 manifest promotion hash mismatch")
    require(not (DATASET / f"evaluation/{episode_0050_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0050_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0050_id}.json").exists(),
            "episode 0050 emitted a prohibited RL, preference, or evaluation artifact")

    source_trace_0050 = entry_0050.get("sealedTraceArtifacts", {})
    resolved_source_0050 = {
        name: trace_ref(source_trace_0050.get(name, {}), "episode 0050 source trace", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0050.values()):
        source_seal_0050 = load(resolved_source_0050["seal"])
        source_metadata_0050 = load(resolved_source_0050["metadata"])
        audit_event_chain(resolved_source_0050["events"], source_seal_0050,
                          "episode 0050 source trace")
        require(audit_event_pairs(resolved_source_0050["events"],
                                  "episode 0050 source trace") == (51, 51, 51),
                "episode 0050 source tool proof is not 51/51/51")
        runtime_fingerprint_0050 = runtime_tool_registry_fingerprint(
            resolved_source_0050["events"], "episode 0050 source trace")
        metadata_fingerprint_0050 = source_metadata_0050.get("toolRegistryFingerprint")
        require(runtime_fingerprint_0050 == expected_runtime_fingerprint_0050 and
                metadata_fingerprint_0050 == expected_metadata_fingerprint_0050 and
                runtime_fingerprint_0050 != metadata_fingerprint_0050 and
                registry_0050.get("valuesAgree") is False and
                registry_0050.get("disposition") != "PASS_VALUES_AGREE",
                "episode 0050 PASS_VALUES_AGREE contradicts sealed sequence-0 runtime metadata")

    curator_trace_0050 = review_0050.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0050 = {
        name: trace_ref(curator_trace_0050.get(name, {}), "episode 0050 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0050.values()):
        curator_seal_0050 = load(resolved_curator_0050["seal"])
        curator_metadata_0050 = load(resolved_curator_0050["metadata"])
        require(curator_seal_0050.get("complete") is True and
                curator_seal_0050.get("exitCode") == 0 and
                curator_seal_0050.get("changedFiles") == [] and
                curator_seal_0050.get("finalGit", {}).get("head") ==
                "bbbe20bb764dcddc3f65bc8a980479dab0b04615" and
                curator_metadata_0050.get("agent") == "dataset-curator" and
                curator_metadata_0050.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0050.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0050 curator trace is incomplete, mutating, or has invalid provenance")
        audit_event_chain(resolved_curator_0050["events"], curator_seal_0050,
                          "episode 0050 curator")
        require(audit_event_pairs(resolved_curator_0050["events"],
                                  "episode 0050 curator") == (49, 49, 49),
                "episode 0050 curator tool proof is not 49/49/49")
        curator_events_text_0050 = resolved_curator_0050["events"].read_text(encoding="utf-8")
        for expected_decision_text_0050 in (
            '\\"decision\\": \\"CORRECTION_REQUIRED\\"',
            '\\"curatorStatus\\": \\"NEEDS_HUMAN_REVIEW\\"',
            expected_raw_hash_0050,
            expected_sft_hash_0050,
            expected_runtime_fingerprint_0050,
            expected_metadata_fingerprint_0050,
            "UNDISCLOSED_TOOL_REGISTRY_FINGERPRINT_MISMATCH",
        ):
            require(expected_decision_text_0050 in curator_events_text_0050,
                    f"episode 0050 curator trace lacks decision binding {expected_decision_text_0050}")

    approval_0050 = load(approval_0050_path)
    require(approval_0050.get("approvalId") == "approval0050" and
            approval_0050.get("decision") == "CURATED_SFT" and
            approval_0050.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            approval_0050.get("effectiveCurationStatus") == "CURATED_SFT" and
            approval_0050.get("derivedSftStatus") == "CURATED_SFT" and
            approval_0050.get("sftEligibility") == "APPROVED" and
            approval_0050.get("promotionBlocked") is False and
            approval_0050.get("curatorRereviewRequired") is False and
            approval_0050.get("partitionFamily") == "kms-key-policy-identity" and
            approval_0050.get("coPartitionWith") == [] and
            approval_0050.get("blockingFindings") == [],
            "episode 0050 fresh approval status, partition, or blockers mismatch")
    require(approval_0050.get("approvedExport", {}).get("sha256") == expected_sft_hash_0050 and
            approval_0050.get("approvedExport", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0050 and
            approval_0050.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            approval_0050.get("priorDecisionAndCorrectionChain", {}).get("priorNonapproval", {}).get(
                "reviewSha256") == expected_prior_review_hash_0050 and
            approval_0050.get("priorDecisionAndCorrectionChain", {}).get("correction", {}).get(
                "overlaySha256") == expected_correction_hash_0050,
            "episode 0050 approval export or correction-chain binding mismatch")
    approval_registry_0050 = approval_0050.get("toolRegistryProvenance", {})
    require(approval_registry_0050.get("runtimeFingerprint") == expected_runtime_fingerprint_0050 and
            approval_registry_0050.get("metadataFingerprint") == expected_metadata_fingerprint_0050 and
            approval_registry_0050.get("handoffFingerprint") == expected_metadata_fingerprint_0050 and
            approval_registry_0050.get("valuesAgree") is False and
            approval_registry_0050.get("valuesPreservedWithoutNormalization") is True and
            approval_registry_0050.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0050 fresh approval normalized or dropped the provenance warning")
    require(approval_0050.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            approval_0050.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0050 approval emitted an unauthorized output")
    for reviewed_ref_0050 in approval_0050.get("reviewedArtifacts", []):
        local_ref(reviewed_ref_0050, "episode 0050 rereviewed artifact")

    fresh_curator_trace_0050 = approval_0050.get("curatorProvenance", {}).get("sealedTrace", {})
    require(approval_0050.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_fresh_curator_trace_0050 and
            approval_0050.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "4a83b6be08cf872626a68f1daa427d0b4f1bc8c4" and
            approval_0050.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "1df7376b56cc87bf0c082ac269c1245520533719" and
            fresh_curator_trace_0050.get("events", {}).get("sha256") ==
            expected_fresh_curator_events_0050 and
            fresh_curator_trace_0050.get("metadata", {}).get("sha256") ==
            expected_fresh_curator_metadata_0050 and
            fresh_curator_trace_0050.get("seal", {}).get("sha256") ==
            expected_fresh_curator_seal_0050 and
            fresh_curator_trace_0050.get("eventCount") == 211 and
            fresh_curator_trace_0050.get("finalEventHash") ==
            "fe7a20bd35a340ee223bde06045f94a26608c28af0586f34261fffc06c83b2df",
            "episode 0050 fresh curator trace or reviewed repository binding mismatch")
    resolved_fresh_curator_0050 = {
        name: trace_ref(fresh_curator_trace_0050.get(name, {}),
                        "episode 0050 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0050.values()):
        fresh_curator_seal_0050 = load(resolved_fresh_curator_0050["seal"])
        fresh_curator_metadata_0050 = load(resolved_fresh_curator_0050["metadata"])
        require(fresh_curator_seal_0050.get("complete") is True and
                fresh_curator_seal_0050.get("exitCode") == 0 and
                fresh_curator_seal_0050.get("changedFiles") == [] and
                fresh_curator_seal_0050.get("finalGit", {}).get("head") ==
                "4a83b6be08cf872626a68f1daa427d0b4f1bc8c4" and
                fresh_curator_seal_0050.get("finalGit", {}).get("tree") ==
                "1df7376b56cc87bf0c082ac269c1245520533719",
                "episode 0050 fresh curator trace is incomplete, failed, mutating, or moved")
        require(fresh_curator_metadata_0050.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0050.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0050.get("captureMode") == "RAW_EVENT_STREAM" and
                fresh_curator_metadata_0050.get("initialGit", {}).get("head") ==
                "4a83b6be08cf872626a68f1daa427d0b4f1bc8c4" and
                fresh_curator_metadata_0050.get("initialGit", {}).get("tree") ==
                "1df7376b56cc87bf0c082ac269c1245520533719",
                "episode 0050 fresh curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0050["events"], fresh_curator_seal_0050,
                          "episode 0050 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0050["events"],
                                  "episode 0050 fresh curator") == (51, 51, 51),
                "episode 0050 fresh curator tool proof is not 51/51/51")
        fresh_curator_events_text_0050 = resolved_fresh_curator_0050["events"].read_text(encoding="utf-8")
        for expected_decision_text_0050 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            expected_raw_hash_0050,
            expected_sft_hash_0050,
            expected_messages_hash_0050,
            expected_correction_hash_0050,
            expected_prior_review_hash_0050,
            expected_runtime_fingerprint_0050,
            expected_metadata_fingerprint_0050,
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "kms-key-policy-identity",
        ):
            require(expected_decision_text_0050 in fresh_curator_events_text_0050,
                    f"episode 0050 fresh curator trace lacks decision binding {expected_decision_text_0050}")

    promotion_0050 = load(promotion_0050_path)
    require(promotion_0050.get("approvalId") == "approval0050" and
            promotion_0050.get("status") == "CURATED_SFT" and
            promotion_0050.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0050.get("coPartitionWith") == [] and
            promotion_0050.get("promotionBlocked") is False and
            promotion_0050.get("independentCuratorReviewRequested") is False and
            promotion_0050.get("curatorRereviewRequired") is False and
            promotion_0050.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "episode 0050 promotion status, partition, correction, or review gate mismatch")
    require(promotion_0050.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0050 and
            promotion_0050.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0050 and
            promotion_0050.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0050.get("independentCuration", {}).get("reviewSha256") == expected_approval_hash_0050 and
            promotion_0050.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_fresh_curator_seal_0050 and
            promotion_0050.get("correctionBinding", {}).get("priorReviewSha256") ==
            expected_prior_review_hash_0050 and
            promotion_0050.get("correctionBinding", {}).get("correctionOverlaySha256") ==
            expected_correction_hash_0050,
            "episode 0050 promotion hash or correction-chain binding mismatch")
    promotion_registry_0050 = promotion_0050.get("toolRegistryProvenance", {})
    require(promotion_registry_0050.get("runtimeFingerprint") == expected_runtime_fingerprint_0050 and
            promotion_registry_0050.get("metadataFingerprint") == expected_metadata_fingerprint_0050 and
            promotion_registry_0050.get("valuesAgree") is False and
            promotion_registry_0050.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0050.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REREVIEW",
            "episode 0050 promotion normalized or dropped the fingerprint warning")
    require(promotion_0050.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0050.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0050 promotion emitted an unauthorized output")

    # Episode 0051 preserves immutable raw, superseded candidate, prior
    # nonapproval, corrected quarantine, and correction overlay evidence. Fresh
    # approval0051 authorizes only a byte-identical status promotion.
    episode_0051_id = "0051-policy-version-canonical-unsigned-decimal"
    expected_raw_hash_0051 = "f37b33e4205e6a0bfc23ac703f299055dd3c45e72e6876a56e9294196e392de8"
    expected_sft_hash_0051 = "9e2d179595a36f0fe43687e07f362d7d2e805b4367180d5158e7c132bf96031d"
    expected_messages_hash_0051 = "9c4212618137e10cc5da8de04eccdd0d76a58094b2ca474197cf20579882f40f"
    expected_superseded_hash_0051 = "3c275e150a2b247722d71784b02878720cfb2f042030dfc786973139897d092a"
    expected_prior_review_hash_0051 = "e097301a6876f24edb7f8f670ee15b32bd7aecc0dfa00d7c05496ebbfccb932b"
    expected_correction_hash_0051 = "f0fd7a337c2d0d55b503158485cb312cd6c8c396f135821467976051821aecd3"
    expected_approval_hash_0051 = "e9a86681f69b0abbff604863a4bcc042969025b19f31077d3504968a83720bec"
    expected_promotion_hash_0051 = "9ade01f55004aae6d8a36a29482133befe7eb0e2ab08b907fee446dbc8d99904"
    expected_runtime_fingerprint_0051 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0051 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_fresh_curator_trace_0051 = "6f5ee71d-cd32-4acc-95c2-e2b30798e74e"
    expected_fresh_curator_events_0051 = "35db9fb127ad9584e7f27f85f370bbb02997e939dc64645a9bbaa2792754bd61"
    expected_fresh_curator_metadata_0051 = "b5dbe02998f88df1b85933ede1c4818733f5b5708045cf749595b46764f758d5"
    expected_fresh_curator_seal_0051 = "dd03fceb3d683f0d906c602183cbe66a8c95bd91a757fb7a4eb743319c6b735d"
    raw_0051_path = DATASET / f"raw/v2/{episode_0051_id}.json"
    quarantine_0051_path = DATASET / f"curated/quarantine/{episode_0051_id}.messages.json"
    promoted_0051_path = DATASET / f"curated/sft/{episode_0051_id}.messages.json"
    superseded_0051_path = DATASET / (
        f"artifacts/{episode_0051_id}/superseded/"
        "quarantined-sft-3c275e150a2b247722d71784b02878720cfb2f042030dfc786973139897d092a.messages.json")
    prior_review_0051_path = DATASET / "artifacts/final-curation/0051-independent-review.json"
    correction_0051_path = DATASET / f"artifacts/{episode_0051_id}/curator-correction-overlay.json"
    approval_0051_path = DATASET / "artifacts/final-curation/0051-independent-rereview-approval.json"
    promotion_0051_path = DATASET / f"artifacts/{episode_0051_id}/sft-promotion.json"

    for label_0051, path_0051, expected_hash_0051, expected_size_0051 in (
        ("raw", raw_0051_path, expected_raw_hash_0051, 156040),
        ("corrected quarantine", quarantine_0051_path, expected_sft_hash_0051, 126603),
        ("superseded candidate", superseded_0051_path, expected_superseded_hash_0051, 124437),
        ("prior nonapproval", prior_review_0051_path, expected_prior_review_hash_0051, 7796),
        ("correction overlay", correction_0051_path, expected_correction_hash_0051, 15301),
        ("fresh rereview approval", approval_0051_path, expected_approval_hash_0051, 13420),
        ("promotion overlay", promotion_0051_path, expected_promotion_hash_0051, 7895),
    ):
        require(path_0051.is_file() and digest(path_0051) == expected_hash_0051 and
                path_0051.stat().st_size == expected_size_0051,
                f"episode 0051 {label_0051} hash or size mismatch")
    require(promoted_0051_path.is_file() and digest(promoted_0051_path) == expected_sft_hash_0051 and
            promoted_0051_path.stat().st_size == 126603 and
            promoted_0051_path.read_bytes() == quarantine_0051_path.read_bytes(),
            "episode 0051 export is not byte-identical to corrected quarantine")

    view_0051 = load(quarantine_0051_path)
    canonical_messages_0051 = hashlib.sha256(
        json.dumps(view_0051.get("messages", []), sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    require(canonical_messages_0051 == expected_messages_hash_0051 and
            len(view_0051.get("messages", [])) == 76 and
            view_0051.get("curationStatus") == "QUARANTINED" and
            view_0051.get("quarantine", {}).get("promotionBlocked") is True,
            "episode 0051 corrected quarantine bytes, shape, or immutable status changed")

    prior_review_0051 = load(prior_review_0051_path)
    require(prior_review_0051.get("decision") == "NEEDS_HUMAN_REVIEW" and
            prior_review_0051.get("curatorProvenance", {}).get("decision") == "CORRECTION" and
            prior_review_0051.get("curatorProvenance", {}).get("decisionTraceId") ==
            "2f1033ee-1a47-427d-8c68-36a7d79c5a79" and
            prior_review_0051.get("promotionBlocked") is True and
            len(prior_review_0051.get("blockingFindings", [])) == 2 and
            prior_review_0051.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0051 prior nonapproval was rewritten or lost")

    correction_0051 = load(correction_0051_path)
    require(correction_0051.get("status") == "CORRECTED_PENDING_REREVIEW" and
            correction_0051.get("supersededDerivedView", {}).get("sha256") ==
            expected_superseded_hash_0051 and
            correction_0051.get("replacementDerivedView", {}).get("sha256") ==
            expected_sft_hash_0051 and
            correction_0051.get("replacementDerivedView", {}).get("messageCount") == 76 and
            correction_0051.get("replacementDerivedView", {}).get("structuredToolPairs") == 37 and
            correction_0051.get("effectiveStatus", {}).get("promotionBlocked") is True,
            "episode 0051 correction overlay or superseded/corrected binding changed")
    correction_registry_0051 = correction_0051.get("toolRegistryProvenance", {})
    require(correction_registry_0051.get("runtimeFingerprint") == expected_runtime_fingerprint_0051 and
            correction_registry_0051.get("metadataFingerprint") == expected_metadata_fingerprint_0051 and
            correction_registry_0051.get("handoffFingerprint") == expected_metadata_fingerprint_0051 and
            correction_registry_0051.get("valuesAgree") is False and
            correction_registry_0051.get("valuesPreservedWithoutNormalization") is True,
            "episode 0051 correction overlay normalized or dropped the provenance warning")

    entry_0051 = by_id.get(episode_0051_id, {})
    require(entry_0051.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0051.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0051.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0051.get("derivedSftView", {}).get("independentApprovalRequired") is False and
            entry_0051.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0051.get("promotionBlocked") is False and
            entry_0051.get("independentCuratorReviewRequested") is False and
            entry_0051.get("curatorRereviewRequired") is False and
            entry_0051.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0051.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0051.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0051 manifest approval or status-only output classification mismatch")
    require(entry_0051.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0051.get("coPartitionWith") == ["0050-policy-id-canonical-base64url"],
            "episode 0051 partition family or 0050 co-partition changed")
    derived_0051 = entry_0051.get("derivedSftView", {})
    local_ref(derived_0051, "episode 0051 promoted SFT")
    require(derived_0051.get("sha256") == expected_sft_hash_0051 and
            derived_0051.get("reviewedArtifactSha256") == expected_sft_hash_0051 and
            derived_0051.get("messagesCanonicalSha256") == expected_messages_hash_0051 and
            derived_0051.get("structuredToolPairs") == 37,
            "episode 0051 manifest promoted SFT binding mismatch")
    registry_0051 = entry_0051.get("toolRegistryProvenance", {})
    require(registry_0051.get("runtimeFingerprint") == expected_runtime_fingerprint_0051 and
            registry_0051.get("metadataFingerprint") == expected_metadata_fingerprint_0051 and
            registry_0051.get("handoffFingerprint") == expected_metadata_fingerprint_0051 and
            registry_0051.get("valuesAgree") is False and
            registry_0051.get("valuesPreservedWithoutNormalization") is True and
            registry_0051.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REREVIEW",
            "episode 0051 manifest normalized or dropped the provenance warning")

    curator_decision_0051 = entry_0051.get("curatorDecision", {})
    require(curator_decision_0051.get("approvalId") == "approval0051" and
            curator_decision_0051.get("status") == "APPROVED" and
            curator_decision_0051.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0051.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0051.get("traceId") == expected_fresh_curator_trace_0051 and
            curator_decision_0051.get("reviewedRepositoryHead") ==
            "f154073b2ccd9ac2f1f7b34cd101eb98c39e9b5a" and
            curator_decision_0051.get("reviewedRepositoryTree") ==
            "00203723ddcf799589208d0020174602cf723b13" and
            curator_decision_0051.get("reviewedRawSha256") == expected_raw_hash_0051 and
            curator_decision_0051.get("reviewedSftSha256") == expected_sft_hash_0051 and
            curator_decision_0051.get("reviewedMessagesSha256") == expected_messages_hash_0051 and
            curator_decision_0051.get("curatorEventsSha256") == expected_fresh_curator_events_0051 and
            curator_decision_0051.get("curatorMetadataSha256") == expected_fresh_curator_metadata_0051 and
            curator_decision_0051.get("curatorSealSha256") == expected_fresh_curator_seal_0051,
            "episode 0051 manifest fresh curator decision is not exactly bound")
    independent_0051 = entry_0051.get("independentCuration", {})
    local_ref({"path": independent_0051.get("reviewPath"),
               "sha256": independent_0051.get("reviewSha256"),
               "byteSize": independent_0051.get("reviewByteSize")},
              "episode 0051 fresh approval")
    require(independent_0051.get("decisionTraceId") == expected_fresh_curator_trace_0051 and
            independent_0051.get("reviewSha256") == expected_approval_hash_0051 and
            independent_0051.get("priorNonapprovalReviewSha256") == expected_prior_review_hash_0051 and
            independent_0051.get("correctionOverlaySha256") == expected_correction_hash_0051 and
            independent_0051.get("supersededArtifactSha256") == expected_superseded_hash_0051 and
            independent_0051.get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0051 manifest correction and approval chain is incomplete")
    correction_refs_0051 = entry_0051.get("evidenceCorrections", [])
    require(len(correction_refs_0051) == 1, "episode 0051 correction reference missing")
    for correction_ref_0051 in correction_refs_0051:
        local_ref(correction_ref_0051, "episode 0051 correction overlay")
    promotion_ref_0051 = entry_0051.get("promotionEvidence", {})
    local_ref(promotion_ref_0051, "episode 0051 promotion evidence")
    require(promotion_ref_0051.get("sha256") == expected_promotion_hash_0051,
            "episode 0051 manifest promotion hash mismatch")

    approval_0051 = load(approval_0051_path)
    require(approval_0051.get("approvalId") == "approval0051" and
            approval_0051.get("decision") == "CURATED_SFT" and
            approval_0051.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            approval_0051.get("effectiveCurationStatus") == "CURATED_SFT" and
            approval_0051.get("derivedSftStatus") == "CURATED_SFT" and
            approval_0051.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            approval_0051.get("sftEligibility") == "APPROVED" and
            approval_0051.get("promotionBlocked") is False and
            approval_0051.get("independentApprovalRequired") is False and
            approval_0051.get("curatorRereviewRequired") is False and
            approval_0051.get("partitionFamily") == "kms-key-policy-identity" and
            approval_0051.get("coPartitionWith") == ["0050-policy-id-canonical-base64url"] and
            approval_0051.get("blockingFindings") == [],
            "episode 0051 fresh approval statuses or partition are not exact")
    require(approval_0051.get("approvedExport", {}).get("sha256") == expected_sft_hash_0051 and
            approval_0051.get("approvedExport", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0051 and
            approval_0051.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            approval_0051.get("priorDecisionAndCorrectionChain", {}).get("priorNonapproval", {}).get(
                "reviewSha256") == expected_prior_review_hash_0051 and
            approval_0051.get("priorDecisionAndCorrectionChain", {}).get("correction", {}).get(
                "overlaySha256") == expected_correction_hash_0051,
            "episode 0051 approval export or correction-chain binding mismatch")
    require(approval_0051.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            approval_0051.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0051 approval emitted an unauthorized output")
    approval_registry_0051 = approval_0051.get("toolRegistryProvenance", {})
    require(approval_registry_0051.get("runtimeFingerprint") == expected_runtime_fingerprint_0051 and
            approval_registry_0051.get("metadataFingerprint") == expected_metadata_fingerprint_0051 and
            approval_registry_0051.get("handoffFingerprint") == expected_metadata_fingerprint_0051 and
            approval_registry_0051.get("valuesAgree") is False and
            approval_registry_0051.get("valuesPreservedWithoutNormalization") is True and
            approval_registry_0051.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REREVIEW",
            "episode 0051 fresh approval normalized or dropped the provenance warning")
    for reviewed_ref_0051 in approval_0051.get("reviewedArtifacts", []):
        local_ref(reviewed_ref_0051, "episode 0051 rereviewed artifact")

    fresh_curator_trace_0051 = approval_0051.get("curatorProvenance", {}).get("sealedTrace", {})
    require(approval_0051.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_fresh_curator_trace_0051 and
            approval_0051.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "f154073b2ccd9ac2f1f7b34cd101eb98c39e9b5a" and
            approval_0051.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "00203723ddcf799589208d0020174602cf723b13" and
            fresh_curator_trace_0051.get("events", {}).get("sha256") ==
            expected_fresh_curator_events_0051 and
            fresh_curator_trace_0051.get("metadata", {}).get("sha256") ==
            expected_fresh_curator_metadata_0051 and
            fresh_curator_trace_0051.get("seal", {}).get("sha256") ==
            expected_fresh_curator_seal_0051 and
            fresh_curator_trace_0051.get("eventCount") == 193 and
            fresh_curator_trace_0051.get("finalEventHash") ==
            "75860b7c1a107943a643da2e8c4da089974dc6bf0fe005111364bab155b5178e",
            "episode 0051 fresh curator trace or reviewed repository binding mismatch")
    resolved_fresh_curator_0051 = {
        name: trace_ref(fresh_curator_trace_0051.get(name, {}),
                        "episode 0051 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0051.values()):
        fresh_curator_seal_0051 = load(resolved_fresh_curator_0051["seal"])
        fresh_curator_metadata_0051 = load(resolved_fresh_curator_0051["metadata"])
        require(fresh_curator_seal_0051.get("complete") is True and
                fresh_curator_seal_0051.get("exitCode") == 0 and
                fresh_curator_seal_0051.get("changedFiles") == [] and
                fresh_curator_seal_0051.get("finalGit", {}).get("head") ==
                "f154073b2ccd9ac2f1f7b34cd101eb98c39e9b5a" and
                fresh_curator_seal_0051.get("finalGit", {}).get("tree") ==
                "00203723ddcf799589208d0020174602cf723b13",
                "episode 0051 fresh curator trace is incomplete, failed, mutating, or moved")
        require(fresh_curator_metadata_0051.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0051.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0051.get("captureMode") == "RAW_EVENT_STREAM" and
                fresh_curator_metadata_0051.get("initialGit", {}).get("head") ==
                "f154073b2ccd9ac2f1f7b34cd101eb98c39e9b5a" and
                fresh_curator_metadata_0051.get("initialGit", {}).get("tree") ==
                "00203723ddcf799589208d0020174602cf723b13",
                "episode 0051 fresh curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0051["events"], fresh_curator_seal_0051,
                          "episode 0051 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0051["events"],
                                  "episode 0051 fresh curator") == (50, 50, 50),
                "episode 0051 fresh curator tool proof is not 50/50/50")
        fresh_curator_events_text_0051 = resolved_fresh_curator_0051["events"].read_text(encoding="utf-8")
        for expected_decision_text_0051 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_raw_hash_0051,
            expected_sft_hash_0051,
            expected_messages_hash_0051,
            expected_superseded_hash_0051,
            expected_prior_review_hash_0051,
            expected_correction_hash_0051,
            expected_runtime_fingerprint_0051,
            expected_metadata_fingerprint_0051,
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "kms-key-policy-identity",
            "0050-policy-id-canonical-base64url",
        ):
            require(expected_decision_text_0051 in fresh_curator_events_text_0051,
                    f"episode 0051 fresh curator trace lacks decision binding {expected_decision_text_0051}")

    promotion_0051 = load(promotion_0051_path)
    require(promotion_0051.get("approvalId") == "approval0051" and
            promotion_0051.get("status") == "CURATED_SFT" and
            promotion_0051.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0051.get("coPartitionWith") == ["0050-policy-id-canonical-base64url"] and
            promotion_0051.get("promotionBlocked") is False and
            promotion_0051.get("independentApprovalRequired") is False and
            promotion_0051.get("independentCuratorReviewRequested") is False and
            promotion_0051.get("curatorRereviewRequired") is False and
            promotion_0051.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
            "episode 0051 promotion status, partition, correction, or review gate mismatch")
    require(promotion_0051.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0051 and
            promotion_0051.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0051 and
            promotion_0051.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0051.get("independentCuration", {}).get("reviewSha256") ==
            expected_approval_hash_0051 and
            promotion_0051.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_fresh_curator_seal_0051 and
            promotion_0051.get("correctionBinding", {}).get("priorReviewSha256") ==
            expected_prior_review_hash_0051 and
            promotion_0051.get("correctionBinding", {}).get("correctionOverlaySha256") ==
            expected_correction_hash_0051 and
            promotion_0051.get("correctionBinding", {}).get("supersededArtifactSha256") ==
            expected_superseded_hash_0051,
            "episode 0051 promotion hash or correction-chain binding mismatch")
    promotion_registry_0051 = promotion_0051.get("toolRegistryProvenance", {})
    require(promotion_registry_0051.get("runtimeFingerprint") == expected_runtime_fingerprint_0051 and
            promotion_registry_0051.get("metadataFingerprint") == expected_metadata_fingerprint_0051 and
            promotion_registry_0051.get("valuesAgree") is False and
            promotion_registry_0051.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0051.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REREVIEW",
            "episode 0051 promotion normalized or dropped the fingerprint warning")
    require(promotion_0051.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0051.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0051_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0051_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0051_id}.json").exists(),
            "episode 0051 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0052 preserves immutable raw and quarantine evidence. Independent
    # approval0052 authorizes only a byte-identical status promotion.
    episode_0052_id = "0052-policy-rule-id-canonical-base64url"
    expected_raw_hash_0052 = "cb26d2863021d2346071969134fd90a757d2cdb19b80be25ac836dc83197fa28"
    expected_sft_hash_0052 = "bd7a9937f970401c6af8bd732db8adff663a2dcbc45ca2e695a8fc0048c8be10"
    expected_messages_hash_0052 = "7d5eaffdebda9349d19856a01c5663b2b9888d3d2195ed4aad46fdec12357283"
    expected_review_hash_0052 = "0e030e9449024451dabb8f406980480a10918fb7ac5c620b41c08a4dcf06cad3"
    expected_promotion_hash_0052 = "80fd6afe112bb82d3d3094fa71015d7ee7ca9401ae612e299428e5d25ae1e72d"
    expected_runtime_fingerprint_0052 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0052 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_curator_trace_0052 = "0943f4b2-cf7c-4178-9a4f-653de5b7fa90"
    expected_curator_events_0052 = "ceb1bbe98f3d62c12503ffabd92c1c4e19d02934fe358e53e3e23f928ffbe8e5"
    expected_curator_metadata_0052 = "44dabdd69f932e728b1120668508e92cd8f3c67790de25775705c14ef43d9eab"
    expected_curator_seal_0052 = "9674779c2d796d700b126affd9a9a33e29ad54ac601328ea5402909b0e30478d"
    raw_0052_path = DATASET / f"raw/v2/{episode_0052_id}.json"
    quarantine_0052_path = DATASET / f"curated/quarantine/{episode_0052_id}.messages.json"
    promoted_0052_path = DATASET / f"curated/sft/{episode_0052_id}.messages.json"
    review_0052_path = DATASET / "artifacts/final-curation/0052-independent-review.json"
    promotion_0052_path = DATASET / f"artifacts/{episode_0052_id}/sft-promotion.json"

    for label_0052, path_0052, expected_hash_0052, expected_size_0052 in (
        ("raw", raw_0052_path, expected_raw_hash_0052, 153159),
        ("quarantine", quarantine_0052_path, expected_sft_hash_0052, 122723),
        ("independent review", review_0052_path, expected_review_hash_0052, 12578),
        ("promotion overlay", promotion_0052_path, expected_promotion_hash_0052, 6603),
    ):
        require(path_0052.is_file() and digest(path_0052) == expected_hash_0052 and
                path_0052.stat().st_size == expected_size_0052,
                f"episode 0052 {label_0052} hash or size mismatch")
    require(promoted_0052_path.is_file() and digest(promoted_0052_path) == expected_sft_hash_0052 and
            promoted_0052_path.stat().st_size == 122723 and
            promoted_0052_path.read_bytes() == quarantine_0052_path.read_bytes(),
            "episode 0052 export is not byte-identical to quarantine")

    view_0052 = load(quarantine_0052_path)
    canonical_messages_0052 = hashlib.sha256(
        json.dumps(view_0052.get("messages", []), sort_keys=True, separators=(",", ":"),
                   ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    require(canonical_messages_0052 == expected_messages_hash_0052 and
            len(view_0052.get("messages", [])) == 76 and
            view_0052.get("curationStatus") == "QUARANTINED" and
            view_0052.get("quarantine", {}).get("promotionBlocked") is True,
            "episode 0052 quarantine bytes, shape, or immutable status changed")

    entry_0052 = by_id.get(episode_0052_id, {})
    require(entry_0052.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0052.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0052.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0052.get("derivedSftView", {}).get("independentApprovalRequired") is False and
            entry_0052.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0052.get("promotionBlocked") is False and
            entry_0052.get("independentCuratorReviewRequested") is False and
            entry_0052.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0052.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0052 manifest approval or status-only output classification mismatch")
    require(entry_0052.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0052.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
            ], "episode 0052 partition family or co-partition changed")
    derived_0052 = entry_0052.get("derivedSftView", {})
    local_ref(derived_0052, "episode 0052 promoted SFT")
    require(derived_0052.get("sha256") == expected_sft_hash_0052 and
            derived_0052.get("reviewedArtifactSha256") == expected_sft_hash_0052 and
            derived_0052.get("messagesCanonicalSha256") == expected_messages_hash_0052 and
            derived_0052.get("structuredToolPairs") == 37,
            "episode 0052 manifest promoted SFT binding mismatch")
    registry_0052 = entry_0052.get("toolRegistryProvenance", {})
    require(registry_0052.get("runtimeFingerprint") == expected_runtime_fingerprint_0052 and
            registry_0052.get("metadataFingerprint") == expected_metadata_fingerprint_0052 and
            registry_0052.get("handoffFingerprint") == expected_metadata_fingerprint_0052 and
            registry_0052.get("valuesAgree") is False and
            registry_0052.get("valuesPreservedWithoutNormalization") is True and
            registry_0052.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0052 manifest normalized or dropped the provenance warning")

    curator_decision_0052 = entry_0052.get("curatorDecision", {})
    require(curator_decision_0052.get("approvalId") == "approval0052" and
            curator_decision_0052.get("status") == "APPROVED" and
            curator_decision_0052.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0052.get("promotionEligibility") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0052.get("traceId") == expected_curator_trace_0052 and
            curator_decision_0052.get("reviewedRepositoryHead") ==
            "7bd6b15bb0c9ac6b0035c2ca10b8ed92475001ba" and
            curator_decision_0052.get("reviewedRepositoryTree") ==
            "cac9bcccd066a8ee7c1094985f123d2ae6d3fa67" and
            curator_decision_0052.get("reviewedRawSha256") == expected_raw_hash_0052 and
            curator_decision_0052.get("reviewedSftSha256") == expected_sft_hash_0052 and
            curator_decision_0052.get("reviewedMessagesSha256") == expected_messages_hash_0052 and
            curator_decision_0052.get("curatorEventsSha256") == expected_curator_events_0052 and
            curator_decision_0052.get("curatorMetadataSha256") == expected_curator_metadata_0052 and
            curator_decision_0052.get("curatorSealSha256") == expected_curator_seal_0052,
            "episode 0052 manifest curator decision is not exactly bound")
    independent_0052 = entry_0052.get("independentCuration", {})
    local_ref({"path": independent_0052.get("reviewPath"),
               "sha256": independent_0052.get("reviewSha256"),
               "byteSize": independent_0052.get("reviewByteSize")},
              "episode 0052 independent approval")
    require(independent_0052.get("decisionTraceId") == expected_curator_trace_0052 and
            independent_0052.get("reviewSha256") == expected_review_hash_0052 and
            independent_0052.get("reviewedArtifactSha256") == expected_sft_hash_0052 and
            independent_0052.get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0052 manifest independent approval binding is incomplete")
    promotion_ref_0052 = entry_0052.get("promotionEvidence", {})
    local_ref(promotion_ref_0052, "episode 0052 promotion evidence")
    require(promotion_ref_0052.get("sha256") == expected_promotion_hash_0052,
            "episode 0052 manifest promotion hash mismatch")

    review_0052 = load(review_0052_path)
    require(review_0052.get("approvalId") == "approval0052" and
            review_0052.get("decision") == "CURATED_SFT" and
            review_0052.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0052.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0052.get("derivedSftStatus") == "CURATED_SFT" and
            review_0052.get("sftEligibility") == "APPROVED" and
            review_0052.get("promotionBlocked") is False and
            review_0052.get("independentApprovalRequired") is False and
            review_0052.get("partitionFamily") == "kms-key-policy-identity" and
            review_0052.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
            ] and review_0052.get("blockingFindings") == [],
            "episode 0052 independent approval status, partition, or blockers mismatch")
    require(review_0052.get("approvedExport", {}).get("sha256") == expected_sft_hash_0052 and
            review_0052.get("approvedExport", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0052 and
            review_0052.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0052.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0052.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0052 approval export or unauthorized-output classification mismatch")
    review_registry_0052 = review_0052.get("toolRegistryProvenance", {})
    require(review_registry_0052.get("runtimeFingerprint") == expected_runtime_fingerprint_0052 and
            review_registry_0052.get("metadataFingerprint") == expected_metadata_fingerprint_0052 and
            review_registry_0052.get("handoffFingerprint") == expected_metadata_fingerprint_0052 and
            review_registry_0052.get("valuesAgree") is False and
            review_registry_0052.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0052.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0052 approval normalized or dropped the provenance warning")
    for reviewed_ref_0052 in review_0052.get("reviewedArtifacts", []):
        if reviewed_ref_0052.get("unchanged") is True:
            local_ref(reviewed_ref_0052, "episode 0052 reviewed artifact")

    curator_trace_0052 = review_0052.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0052.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0052 and
            review_0052.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "7bd6b15bb0c9ac6b0035c2ca10b8ed92475001ba" and
            review_0052.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "cac9bcccd066a8ee7c1094985f123d2ae6d3fa67" and
            curator_trace_0052.get("events", {}).get("sha256") == expected_curator_events_0052 and
            curator_trace_0052.get("metadata", {}).get("sha256") == expected_curator_metadata_0052 and
            curator_trace_0052.get("seal", {}).get("sha256") == expected_curator_seal_0052 and
            curator_trace_0052.get("eventCount") == 193 and
            curator_trace_0052.get("finalEventHash") ==
            "cf4f6da3d4dc01e583f46e3ac81cec658bc4afb8fd635a9b939ebcd610f827c7",
            "episode 0052 curator trace or reviewed repository binding mismatch")
    resolved_curator_0052 = {
        name: trace_ref(curator_trace_0052.get(name, {}), "episode 0052 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0052.values()):
        curator_seal_0052 = load(resolved_curator_0052["seal"])
        curator_metadata_0052 = load(resolved_curator_0052["metadata"])
        require(curator_seal_0052.get("complete") is True and
                curator_seal_0052.get("exitCode") == 0 and
                curator_seal_0052.get("changedFiles") == [] and
                curator_seal_0052.get("finalGit", {}).get("head") ==
                "7bd6b15bb0c9ac6b0035c2ca10b8ed92475001ba" and
                curator_seal_0052.get("finalGit", {}).get("tree") ==
                "cac9bcccd066a8ee7c1094985f123d2ae6d3fa67",
                "episode 0052 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0052.get("agent") == "dataset-curator" and
                curator_metadata_0052.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0052.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0052.get("initialGit", {}).get("head") ==
                "7bd6b15bb0c9ac6b0035c2ca10b8ed92475001ba" and
                curator_metadata_0052.get("initialGit", {}).get("tree") ==
                "cac9bcccd066a8ee7c1094985f123d2ae6d3fa67",
                "episode 0052 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0052["events"], curator_seal_0052,
                          "episode 0052 curator")
        require(audit_event_pairs(resolved_curator_0052["events"],
                                  "episode 0052 curator") == (45, 45, 45),
                "episode 0052 curator tool proof is not 45/45/45")
        curator_events_text_0052 = resolved_curator_0052["events"].read_text(encoding="utf-8")
        for expected_decision_text_0052 in (
            "curatorStatus: APPROVED",
            "decision: CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0052,
            expected_sft_hash_0052,
            expected_messages_hash_0052,
            expected_runtime_fingerprint_0052,
            expected_metadata_fingerprint_0052,
            "kms-key-policy-identity",
            "0050-policy-id-canonical-base64url",
            "0051-policy-version-canonical-unsigned-decimal",
        ):
            require(expected_decision_text_0052 in curator_events_text_0052,
                    f"episode 0052 curator trace lacks decision binding {expected_decision_text_0052}")

    promotion_0052 = load(promotion_0052_path)
    require(promotion_0052.get("approvalId") == "approval0052" and
            promotion_0052.get("status") == "CURATED_SFT" and
            promotion_0052.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0052.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
            ] and promotion_0052.get("promotionBlocked") is False and
            promotion_0052.get("independentApprovalRequired") is False and
            promotion_0052.get("independentCuratorReviewRequested") is False,
            "episode 0052 promotion status, partition, or review gate mismatch")
    require(promotion_0052.get("promotedArtifact", {}).get("sha256") == expected_sft_hash_0052 and
            promotion_0052.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0052 and
            promotion_0052.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0052.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0052 and
            promotion_0052.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0052,
            "episode 0052 promotion hash or curator binding mismatch")
    promotion_registry_0052 = promotion_0052.get("toolRegistryProvenance", {})
    require(promotion_registry_0052.get("runtimeFingerprint") == expected_runtime_fingerprint_0052 and
            promotion_registry_0052.get("metadataFingerprint") == expected_metadata_fingerprint_0052 and
            promotion_registry_0052.get("valuesAgree") is False and
            promotion_registry_0052.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0052.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REVIEW",
            "episode 0052 promotion normalized or dropped the fingerprint warning")
    require(promotion_0052.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0052.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0052_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0052_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0052_id}.json").exists(),
            "episode 0052 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0053 preserves immutable raw and quarantine evidence. Independent
    # approval0053 authorizes only a byte-identical status promotion.
    episode_0053_id = "0053-policy-evaluation-id-canonical-base64url"
    raw_0053_path = DATASET / f"raw/v2/{episode_0053_id}.json"
    candidate_0053_path = DATASET / f"curated/quarantine/{episode_0053_id}.messages.json"
    promoted_0053_path = DATASET / f"curated/sft/{episode_0053_id}.messages.json"
    review_0053_path = DATASET / "artifacts/final-curation/0053-independent-review.json"
    promotion_0053_path = DATASET / f"artifacts/{episode_0053_id}/sft-promotion.json"
    expected_raw_hash_0053 = "8a01f2115d2f744545536acd87ab4b0bd2b0d5f448455c81ec260807d2d5e0a9"
    expected_candidate_hash_0053 = "3e01650fe34a1004d9a05ad402f714d6eacacc74566a5ed80d0ac34789610907"
    expected_messages_hash_0053 = "ea5e68f55db0e0e9e8de486349faebc931fcf6e42b949a6f0a7dfadd6f25475a"
    expected_review_hash_0053 = "cd5cf13a543fc4a962d54646a0b0e0bfcbee9dc186904d4a989acecfc78897ed"
    expected_promotion_hash_0053 = "bcf6d0d7770d8de92e1cd0486a77386f44d48b8102fa0c13235dcefcea49d12e"
    expected_runtime_fingerprint_0053 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0053 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_curator_trace_0053 = "a7fa0d13-4f29-4e6e-8008-788c7e1ab81e"
    expected_curator_events_0053 = "7c1f078f56715a72f212b976d889f9b66eab1757972cb2af6d1f0eb432e31faf"
    expected_curator_metadata_0053 = "2229ec4328f3604e2bc098198a64e0a50d73591de57b89efb4012761663c93be"
    expected_curator_seal_0053 = "4225e46f9dc6e606cf57edde54d9cacd37af6bfb5acefa84ef10f259a2e28cb8"
    entry_0053 = by_id.get(episode_0053_id, {})
    raw_0053 = load(raw_0053_path)
    candidate_0053 = load(candidate_0053_path)
    for label_0053, path_0053, expected_hash_0053, expected_size_0053 in (
        ("raw", raw_0053_path, expected_raw_hash_0053, 161134),
        ("quarantine", candidate_0053_path, expected_candidate_hash_0053, 133304),
        ("independent review", review_0053_path, expected_review_hash_0053, 12843),
        ("promotion overlay", promotion_0053_path, expected_promotion_hash_0053, 6722),
    ):
        require(path_0053.is_file() and digest(path_0053) == expected_hash_0053 and
                path_0053.stat().st_size == expected_size_0053,
                f"episode 0053 {label_0053} hash or size mismatch")
    require(promoted_0053_path.is_file() and
            digest(promoted_0053_path) == expected_candidate_hash_0053 and
            promoted_0053_path.stat().st_size == 133304 and
            promoted_0053_path.read_bytes() == candidate_0053_path.read_bytes(),
            "episode 0053 export is not byte-identical to quarantine")
    require(candidate_0053.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0053 and
            candidate_0053.get("derivation", {}).get("structuredToolPairs") == 32 and
            candidate_0053.get("derivation", {}).get("messageCount") == 66 and
            has_sft_tool_structure(candidate_0053),
            "episode 0053 candidate structure or message hash mismatch")
    candidate_text_0053 = candidate_0053_path.read_text(encoding="utf-8")
    require("/home/paperboy" not in candidate_text_0053 and
            "[Showing lines" not in candidate_text_0053 and
            "Full output:" not in candidate_text_0053,
            "episode 0053 candidate retains a private path or harness trailer")
    require(entry_0053.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0053.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0053.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0053.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0053.get("derivedSftView", {}).get("independentApprovalRequired") is False and
            entry_0053.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0053.get("promotionBlocked") is False and
            entry_0053.get("independentCuratorReviewRequested") is False and
            entry_0053.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0053.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0053.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
            ], "episode 0053 manifest approval gate or partition mismatch")
    derived_0053 = entry_0053.get("derivedSftView", {})
    local_ref(derived_0053, "episode 0053 promoted SFT")
    require(derived_0053.get("sha256") == expected_candidate_hash_0053 and
            derived_0053.get("reviewedArtifactSha256") == expected_candidate_hash_0053 and
            derived_0053.get("messagesCanonicalSha256") == expected_messages_hash_0053 and
            derived_0053.get("structuredToolPairs") == 32,
            "episode 0053 manifest promoted SFT binding mismatch")
    registry_0053 = entry_0053.get("toolRegistryProvenance", {})
    require(registry_0053.get("runtimeFingerprint") == expected_runtime_fingerprint_0053 and
            registry_0053.get("metadataFingerprint") == expected_metadata_fingerprint_0053 and
            registry_0053.get("handoffFingerprint") == expected_metadata_fingerprint_0053 and
            registry_0053.get("valuesAgree") is False and
            registry_0053.get("valuesPreservedWithoutNormalization") is True and
            registry_0053.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0053 registry warning was normalized or dropped")
    generation_events_0053 = [
        event for event in raw_0053.get("rawObservableEvents", [])
        if event.get("summary") == "generatedProductionRed"
    ]
    require(len(generation_events_0053) == 2 and
            generation_events_0053[0].get("arguments", {}).get("command", "").find("run --generate") >= 0 and
            "Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyEvaluationId.java"
            in str(generation_events_0053[1].get("result")) and
            generation_events_0053[1].get("exitCode") == 1,
            "episode 0053 generation boundary or generated RED mismatch")
    require(entry_0053.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0053_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0053_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0053_id}.json").exists(),
            "episode 0053 emitted an unauthorized RL, preference, or evaluation artifact")
    source_trace_0053 = entry_0053.get("sealedTraceArtifacts", {})
    resolved_source_0053 = {
        name: trace_ref(source_trace_0053.get(name, {}), "episode 0053 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0053.values()):
        source_seal_0053 = load(resolved_source_0053["seal"])
        source_metadata_0053 = load(resolved_source_0053["metadata"])
        require(source_seal_0053.get("complete") is True and
                source_seal_0053.get("exitCode") == 0 and
                source_seal_0053.get("eventCount") == 269 and
                source_seal_0053.get("finalGit", {}).get("head") ==
                "5e94417b1ce43ac57b1c8de0f0ee8416b55400d2" and
                source_seal_0053.get("initialGit", {}).get("head") ==
                "bdafb60cf2eefeab405cc01437fd5032389b989d",
                "episode 0053 source seal is incomplete, failed, or moved")
        require(source_metadata_0053.get("agent") == "spec-driven" and
                source_metadata_0053.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0053.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0053.get("toolRegistryFingerprint") ==
                expected_metadata_fingerprint_0053,
                "episode 0053 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0053["events"], source_seal_0053,
                          "episode 0053 source")
        require(audit_event_pairs(resolved_source_0053["events"],
                                  "episode 0053 source") == (45, 45, 45),
                "episode 0053 source tool proof is not 45/45/45")

    curator_decision_0053 = entry_0053.get("curatorDecision", {})
    require(curator_decision_0053.get("approvalId") == "approval0053" and
            curator_decision_0053.get("status") == "APPROVED" and
            curator_decision_0053.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0053.get("promotionEligibility") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0053.get("traceId") == expected_curator_trace_0053 and
            curator_decision_0053.get("reviewedRepositoryHead") ==
            "d29c424c32939fe3c794712135a60f7a8168f4e3" and
            curator_decision_0053.get("reviewedRepositoryTree") ==
            "527280ce12a942c7815b11f3af32acc44e555edb" and
            curator_decision_0053.get("reviewedRawSha256") == expected_raw_hash_0053 and
            curator_decision_0053.get("reviewedSftSha256") == expected_candidate_hash_0053 and
            curator_decision_0053.get("reviewedMessagesSha256") == expected_messages_hash_0053 and
            curator_decision_0053.get("curatorEventsSha256") == expected_curator_events_0053 and
            curator_decision_0053.get("curatorMetadataSha256") == expected_curator_metadata_0053 and
            curator_decision_0053.get("curatorSealSha256") == expected_curator_seal_0053,
            "episode 0053 manifest curator decision is not exactly bound")
    independent_0053 = entry_0053.get("independentCuration", {})
    local_ref({"path": independent_0053.get("reviewPath"),
               "sha256": independent_0053.get("reviewSha256"),
               "byteSize": independent_0053.get("reviewByteSize")},
              "episode 0053 independent approval")
    require(independent_0053.get("decisionTraceId") == expected_curator_trace_0053 and
            independent_0053.get("reviewSha256") == expected_review_hash_0053 and
            independent_0053.get("reviewedArtifactSha256") == expected_candidate_hash_0053 and
            independent_0053.get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0053 manifest independent approval binding is incomplete")
    promotion_ref_0053 = entry_0053.get("promotionEvidence", {})
    local_ref(promotion_ref_0053, "episode 0053 promotion evidence")
    require(promotion_ref_0053.get("sha256") == expected_promotion_hash_0053,
            "episode 0053 manifest promotion hash mismatch")

    review_0053 = load(review_0053_path)
    require(review_0053.get("approvalId") == "approval0053" and
            review_0053.get("decision") == "CURATED_SFT" and
            review_0053.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0053.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0053.get("derivedSftStatus") == "CURATED_SFT" and
            review_0053.get("sftEligibility") == "APPROVED" and
            review_0053.get("promotionBlocked") is False and
            review_0053.get("independentApprovalRequired") is False and
            review_0053.get("partitionFamily") == "kms-key-policy-identity" and
            review_0053.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
            ] and review_0053.get("blockingFindings") == [],
            "episode 0053 independent approval status, partition, or blockers mismatch")
    require(review_0053.get("approvedExport", {}).get("sha256") ==
            expected_candidate_hash_0053 and
            review_0053.get("approvedExport", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0053 and
            review_0053.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0053.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0053.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0053 approval export or unauthorized-output classification mismatch")
    review_registry_0053 = review_0053.get("toolRegistryProvenance", {})
    require(review_registry_0053.get("runtimeFingerprint") == expected_runtime_fingerprint_0053 and
            review_registry_0053.get("metadataFingerprint") == expected_metadata_fingerprint_0053 and
            review_registry_0053.get("handoffFingerprint") == expected_metadata_fingerprint_0053 and
            review_registry_0053.get("valuesAgree") is False and
            review_registry_0053.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0053.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0053 approval normalized or dropped the provenance warning")
    for reviewed_ref_0053 in review_0053.get("reviewedArtifacts", []):
        if reviewed_ref_0053.get("unchanged") is True:
            local_ref(reviewed_ref_0053, "episode 0053 reviewed artifact")

    curator_trace_0053 = review_0053.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0053.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0053 and
            review_0053.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "d29c424c32939fe3c794712135a60f7a8168f4e3" and
            review_0053.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "527280ce12a942c7815b11f3af32acc44e555edb" and
            curator_trace_0053.get("events", {}).get("sha256") == expected_curator_events_0053 and
            curator_trace_0053.get("metadata", {}).get("sha256") == expected_curator_metadata_0053 and
            curator_trace_0053.get("seal", {}).get("sha256") == expected_curator_seal_0053 and
            curator_trace_0053.get("eventCount") == 169 and
            curator_trace_0053.get("finalEventHash") ==
            "881dc11f78d0727a179cc1f5a92910554db45f383b05697a8698224bc9b0de03",
            "episode 0053 curator trace or reviewed repository binding mismatch")
    resolved_curator_0053 = {
        name: trace_ref(curator_trace_0053.get(name, {}), "episode 0053 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0053.values()):
        curator_seal_0053 = load(resolved_curator_0053["seal"])
        curator_metadata_0053 = load(resolved_curator_0053["metadata"])
        require(curator_seal_0053.get("complete") is True and
                curator_seal_0053.get("exitCode") == 0 and
                curator_seal_0053.get("changedFiles") == [] and
                curator_seal_0053.get("finalGit", {}).get("head") ==
                "d29c424c32939fe3c794712135a60f7a8168f4e3" and
                curator_seal_0053.get("finalGit", {}).get("tree") ==
                "527280ce12a942c7815b11f3af32acc44e555edb",
                "episode 0053 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0053.get("agent") == "dataset-curator" and
                curator_metadata_0053.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0053.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0053.get("initialGit", {}).get("head") ==
                "d29c424c32939fe3c794712135a60f7a8168f4e3" and
                curator_metadata_0053.get("initialGit", {}).get("tree") ==
                "527280ce12a942c7815b11f3af32acc44e555edb",
                "episode 0053 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0053["events"], curator_seal_0053,
                          "episode 0053 curator")
        require(audit_event_pairs(resolved_curator_0053["events"],
                                  "episode 0053 curator") == (45, 45, 45),
                "episode 0053 curator tool proof is not 45/45/45")
        curator_events_text_0053 = resolved_curator_0053["events"].read_text(encoding="utf-8")
        for expected_decision_text_0053 in (
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0053,
            expected_candidate_hash_0053,
            expected_messages_hash_0053,
            expected_runtime_fingerprint_0053,
            expected_metadata_fingerprint_0053,
            "kms-key-policy-identity",
            "0050-policy-id-canonical-base64url",
            "0051-policy-version-canonical-unsigned-decimal",
            "0052-policy-rule-id-canonical-base64url",
        ):
            require(expected_decision_text_0053 in curator_events_text_0053,
                    f"episode 0053 curator trace lacks decision binding {expected_decision_text_0053}")

    promotion_0053 = load(promotion_0053_path)
    require(promotion_0053.get("approvalId") == "approval0053" and
            promotion_0053.get("status") == "CURATED_SFT" and
            promotion_0053.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0053.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
            ] and promotion_0053.get("promotionBlocked") is False and
            promotion_0053.get("independentApprovalRequired") is False and
            promotion_0053.get("independentCuratorReviewRequested") is False,
            "episode 0053 promotion status, partition, or review gate mismatch")
    require(promotion_0053.get("promotedArtifact", {}).get("sha256") ==
            expected_candidate_hash_0053 and
            promotion_0053.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0053 and
            promotion_0053.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0053.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0053 and
            promotion_0053.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0053,
            "episode 0053 promotion hash or curator binding mismatch")
    promotion_registry_0053 = promotion_0053.get("toolRegistryProvenance", {})
    require(promotion_registry_0053.get("runtimeFingerprint") ==
            expected_runtime_fingerprint_0053 and
            promotion_registry_0053.get("metadataFingerprint") ==
            expected_metadata_fingerprint_0053 and
            promotion_registry_0053.get("valuesAgree") is False and
            promotion_registry_0053.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0053.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REVIEW",
            "episode 0053 promotion normalized or dropped the fingerprint warning")
    require(promotion_0053.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0053.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0053_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0053_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0053_id}.json").exists(),
            "episode 0053 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0054 preserves immutable raw and quarantine evidence. Independent
    # approval0054 authorizes only a byte-identical status promotion.
    episode_0054_id = "0054-policy-operation-effect-closed-vocabulary"
    raw_0054_path = DATASET / f"raw/v2/{episode_0054_id}.json"
    candidate_0054_path = DATASET / f"curated/quarantine/{episode_0054_id}.messages.json"
    promoted_0054_path = DATASET / f"curated/sft/{episode_0054_id}.messages.json"
    review_0054_path = DATASET / "artifacts/final-curation/0054-independent-review.json"
    promotion_0054_path = DATASET / f"artifacts/{episode_0054_id}/sft-promotion.json"
    expected_raw_hash_0054 = "314236478e8d8094de82f5b38bfff12d08a9dfb6dc08903ac54fe55ddcba4667"
    expected_candidate_hash_0054 = "349df6bcd772346497fd5b3eae7ea14e6c1c428285901390469b4d84a3ef6ef4"
    expected_messages_hash_0054 = "eb26a63be48467512f4faa05292dd0de44b7d327a0d2af9e3972f4b40e526c4b"
    expected_review_hash_0054 = "58727f25ca5f5a9ac7e08225d5fb40705e914c17a599a885ed0554d31645c502"
    expected_promotion_hash_0054 = "7839e055c21ca99aba8c88af8ea8622b81d2f939ba3feff687a42fef4031efa0"
    expected_runtime_fingerprint_0054 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0054 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_curator_trace_0054 = "b0425960-a80c-4036-880b-b61902a3606c"
    expected_curator_events_0054 = "2a5e4f318bc7ba5492af6efc44566553c0c746b4c9aa468701dc009f99ffeb08"
    expected_curator_metadata_0054 = "91c22cfdb3de1f707cdba7fde3cb5cc11a4c4942064c2338c17a027816f0d45b"
    expected_curator_seal_0054 = "e495a6054189ad905bc837fbe962453957c2824c8336672b217317d928b56ddf"
    entry_0054 = by_id.get(episode_0054_id, {})
    raw_0054 = load(raw_0054_path)
    candidate_0054 = load(candidate_0054_path)
    for label_0054, path_0054, expected_hash_0054, expected_size_0054 in (
        ("raw", raw_0054_path, expected_raw_hash_0054, 199596),
        ("quarantine", candidate_0054_path, expected_candidate_hash_0054, 162124),
        ("independent review", review_0054_path, expected_review_hash_0054, 13674),
        ("promotion overlay", promotion_0054_path, expected_promotion_hash_0054, 7403),
    ):
        require(path_0054.is_file() and digest(path_0054) == expected_hash_0054 and
                path_0054.stat().st_size == expected_size_0054,
                f"episode 0054 {label_0054} hash or size mismatch")
    require(promoted_0054_path.is_file() and
            digest(promoted_0054_path) == expected_candidate_hash_0054 and
            promoted_0054_path.stat().st_size == 162124 and
            promoted_0054_path.read_bytes() == candidate_0054_path.read_bytes(),
            "episode 0054 export is not byte-identical to quarantine")
    require(candidate_0054.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0054 and
            candidate_0054.get("derivation", {}).get("structuredToolPairs") == 48 and
            candidate_0054.get("derivation", {}).get("messageCount") == 98 and
            has_sft_tool_structure(candidate_0054),
            "episode 0054 candidate structure or message hash mismatch")
    candidate_text_0054 = candidate_0054_path.read_text(encoding="utf-8")
    require("/home/paperboy" not in candidate_text_0054 and
            "[Showing lines" not in candidate_text_0054 and
            "Full output:" not in candidate_text_0054,
            "episode 0054 candidate retains a private path or harness trailer")

    require(entry_0054.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0054.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0054.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0054.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0054.get("derivedSftView", {}).get("independentApprovalRequired") is False and
            entry_0054.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0054.get("promotionBlocked") is False and
            entry_0054.get("independentCuratorReviewRequested") is False and
            entry_0054.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0054.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0054.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
                "0053-policy-evaluation-id-canonical-base64url",
            ], "episode 0054 manifest approval gate or partition mismatch")
    derived_0054 = entry_0054.get("derivedSftView", {})
    local_ref(derived_0054, "episode 0054 promoted SFT")
    require(derived_0054.get("sha256") == expected_candidate_hash_0054 and
            derived_0054.get("reviewedArtifactSha256") == expected_candidate_hash_0054 and
            derived_0054.get("messagesCanonicalSha256") == expected_messages_hash_0054 and
            derived_0054.get("structuredToolPairs") == 48,
            "episode 0054 manifest promoted SFT binding mismatch")
    registry_0054 = entry_0054.get("toolRegistryProvenance", {})
    require(registry_0054.get("runtimeFingerprint") == expected_runtime_fingerprint_0054 and
            registry_0054.get("metadataFingerprint") == expected_metadata_fingerprint_0054 and
            registry_0054.get("handoffFingerprint") == expected_metadata_fingerprint_0054 and
            registry_0054.get("valuesAgree") is False and
            registry_0054.get("valuesPreservedWithoutNormalization") is True and
            registry_0054.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0054 registry warning was normalized or dropped")
    require(entry_0054.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0054_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0054_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0054_id}.json").exists(),
            "episode 0054 emitted an unauthorized RL, preference, or evaluation artifact")

    generation_events_0054 = [
        event for event in raw_0054.get("rawObservableEvents", [])
        if event.get("summary") == "generatedSkeletonCompilationRed"
    ]
    require(len(generation_events_0054) == 2 and
            "run --generate" in generation_events_0054[0].get("arguments", {}).get("command", "") and
            "Generated enum skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyEffect.java"
            in str(generation_events_0054[1].get("result")) and
            "Generated enum skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyOperation.java"
            in str(generation_events_0054[1].get("result")) and
            generation_events_0054[1].get("exitCode") == 1,
            "episode 0054 dual generation boundary or generated RED mismatch")

    source_trace_0054 = entry_0054.get("sealedTraceArtifacts", {})
    resolved_source_0054 = {
        name: trace_ref(source_trace_0054.get(name, {}), "episode 0054 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0054.values()):
        source_seal_0054 = load(resolved_source_0054["seal"])
        source_metadata_0054 = load(resolved_source_0054["metadata"])
        require(source_seal_0054.get("complete") is True and
                source_seal_0054.get("exitCode") == 0 and
                source_seal_0054.get("eventCount") == 454 and
                source_seal_0054.get("initialGit", {}).get("head") ==
                "d737c806162ee65cfc4e6fd4de7e88b0c67bb300" and
                source_seal_0054.get("finalGit", {}).get("head") ==
                "18e3e2269fabd8e07d57f52c105d9c5501de0806",
                "episode 0054 source trace is incomplete, failed, or moved")
        require(source_metadata_0054.get("agent") == "spec-driven" and
                source_metadata_0054.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0054.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0054.get("toolRegistryFingerprint") ==
                expected_metadata_fingerprint_0054,
                "episode 0054 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0054["events"], source_seal_0054,
                          "episode 0054 source")
        require(audit_event_pairs(resolved_source_0054["events"],
                                  "episode 0054 source") == (74, 74, 74),
                "episode 0054 source tool proof is not 74/74/74")
        require(runtime_tool_registry_fingerprint(resolved_source_0054["events"],
                                                  "episode 0054 source") ==
                expected_runtime_fingerprint_0054,
                "episode 0054 source runtime tool-registry fingerprint mismatch")

    curator_decision_0054 = entry_0054.get("curatorDecision", {})
    require(curator_decision_0054.get("approvalId") == "approval0054" and
            curator_decision_0054.get("status") == "APPROVED" and
            curator_decision_0054.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0054.get("promotionEligibility") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0054.get("traceId") == expected_curator_trace_0054 and
            curator_decision_0054.get("reviewedRepositoryHead") ==
            "57179ce2fd0bd435e64248bafbd951beb3968433" and
            curator_decision_0054.get("reviewedRepositoryTree") ==
            "49edc8f63d0f68b1482600657753ca07492cbf2b" and
            curator_decision_0054.get("reviewedRawSha256") == expected_raw_hash_0054 and
            curator_decision_0054.get("reviewedSftSha256") == expected_candidate_hash_0054 and
            curator_decision_0054.get("reviewedMessagesSha256") == expected_messages_hash_0054 and
            curator_decision_0054.get("curatorEventsSha256") == expected_curator_events_0054 and
            curator_decision_0054.get("curatorMetadataSha256") == expected_curator_metadata_0054 and
            curator_decision_0054.get("curatorSealSha256") == expected_curator_seal_0054,
            "episode 0054 manifest curator decision is not exactly bound")
    independent_0054 = entry_0054.get("independentCuration", {})
    local_ref({"path": independent_0054.get("reviewPath"),
               "sha256": independent_0054.get("reviewSha256"),
               "byteSize": independent_0054.get("reviewByteSize")},
              "episode 0054 independent approval")
    require(independent_0054.get("decisionTraceId") == expected_curator_trace_0054 and
            independent_0054.get("reviewSha256") == expected_review_hash_0054 and
            independent_0054.get("reviewedArtifactSha256") == expected_candidate_hash_0054 and
            independent_0054.get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0054 manifest independent approval binding is incomplete")
    promotion_ref_0054 = entry_0054.get("promotionEvidence", {})
    local_ref(promotion_ref_0054, "episode 0054 promotion evidence")
    require(promotion_ref_0054.get("sha256") == expected_promotion_hash_0054,
            "episode 0054 manifest promotion hash mismatch")

    review_0054 = load(review_0054_path)
    require(review_0054.get("approvalId") == "approval0054" and
            review_0054.get("decision") == "CURATED_SFT" and
            review_0054.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0054.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0054.get("derivedSftStatus") == "CURATED_SFT" and
            review_0054.get("sftEligibility") == "APPROVED" and
            review_0054.get("promotionBlocked") is False and
            review_0054.get("independentApprovalRequired") is False and
            review_0054.get("partitionFamily") == "kms-key-policy-identity" and
            review_0054.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
                "0053-policy-evaluation-id-canonical-base64url",
            ] and review_0054.get("blockingFindings") == [],
            "episode 0054 independent approval status, partition, or blockers mismatch")
    require(review_0054.get("approvedExport", {}).get("sha256") ==
            expected_candidate_hash_0054 and
            review_0054.get("approvedExport", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0054 and
            review_0054.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0054.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0054.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0054 approval export or unauthorized-output classification mismatch")
    review_registry_0054 = review_0054.get("toolRegistryProvenance", {})
    require(review_registry_0054.get("runtimeFingerprint") == expected_runtime_fingerprint_0054 and
            review_registry_0054.get("metadataFingerprint") == expected_metadata_fingerprint_0054 and
            review_registry_0054.get("handoffFingerprint") == expected_metadata_fingerprint_0054 and
            review_registry_0054.get("valuesAgree") is False and
            review_registry_0054.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0054.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0054 approval normalized or dropped the provenance warning")
    for reviewed_ref_0054 in review_0054.get("reviewedArtifacts", []):
        if reviewed_ref_0054.get("unchanged") is True:
            local_ref(reviewed_ref_0054, "episode 0054 reviewed artifact")

    curator_trace_0054 = review_0054.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0054.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0054 and
            review_0054.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "57179ce2fd0bd435e64248bafbd951beb3968433" and
            review_0054.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "49edc8f63d0f68b1482600657753ca07492cbf2b" and
            curator_trace_0054.get("events", {}).get("sha256") == expected_curator_events_0054 and
            curator_trace_0054.get("metadata", {}).get("sha256") == expected_curator_metadata_0054 and
            curator_trace_0054.get("seal", {}).get("sha256") == expected_curator_seal_0054 and
            curator_trace_0054.get("eventCount") == 184 and
            curator_trace_0054.get("finalEventHash") ==
            "6200c4af8cfff632d2fa11d209d3d06e090d283b0a6ea217eb90343de1c7e2c7",
            "episode 0054 curator trace or reviewed repository binding mismatch")
    resolved_curator_0054 = {
        name: trace_ref(curator_trace_0054.get(name, {}), "episode 0054 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0054.values()):
        curator_seal_0054 = load(resolved_curator_0054["seal"])
        curator_metadata_0054 = load(resolved_curator_0054["metadata"])
        require(curator_seal_0054.get("complete") is True and
                curator_seal_0054.get("exitCode") == 0 and
                curator_seal_0054.get("changedFiles") == [] and
                curator_seal_0054.get("finalGit", {}).get("head") ==
                "57179ce2fd0bd435e64248bafbd951beb3968433" and
                curator_seal_0054.get("finalGit", {}).get("tree") ==
                "49edc8f63d0f68b1482600657753ca07492cbf2b",
                "episode 0054 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0054.get("agent") == "dataset-curator" and
                curator_metadata_0054.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0054.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0054.get("initialGit", {}).get("head") ==
                "57179ce2fd0bd435e64248bafbd951beb3968433" and
                curator_metadata_0054.get("initialGit", {}).get("tree") ==
                "49edc8f63d0f68b1482600657753ca07492cbf2b",
                "episode 0054 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0054["events"], curator_seal_0054,
                          "episode 0054 curator")
        require(audit_event_pairs(resolved_curator_0054["events"],
                                  "episode 0054 curator") == (43, 43, 43),
                "episode 0054 curator tool proof is not 43/43/43")
        curator_events_text_0054 = resolved_curator_0054["events"].read_text(encoding="utf-8")
        for expected_decision_text_0054 in (
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0054,
            expected_candidate_hash_0054,
            expected_messages_hash_0054,
            expected_runtime_fingerprint_0054,
            expected_metadata_fingerprint_0054,
            "kms-key-policy-identity",
            "0050-policy-id-canonical-base64url",
            "0051-policy-version-canonical-unsigned-decimal",
            "0052-policy-rule-id-canonical-base64url",
            "0053-policy-evaluation-id-canonical-base64url",
        ):
            require(expected_decision_text_0054 in curator_events_text_0054,
                    f"episode 0054 curator trace lacks decision binding {expected_decision_text_0054}")

    promotion_0054 = load(promotion_0054_path)
    require(promotion_0054.get("approvalId") == "approval0054" and
            promotion_0054.get("status") == "CURATED_SFT" and
            promotion_0054.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0054.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
                "0053-policy-evaluation-id-canonical-base64url",
            ] and promotion_0054.get("promotionBlocked") is False and
            promotion_0054.get("independentApprovalRequired") is False and
            promotion_0054.get("independentCuratorReviewRequested") is False,
            "episode 0054 promotion status, partition, or review gate mismatch")
    require(promotion_0054.get("promotedArtifact", {}).get("sha256") ==
            expected_candidate_hash_0054 and
            promotion_0054.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0054 and
            promotion_0054.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0054.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0054 and
            promotion_0054.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0054,
            "episode 0054 promotion hash or curator binding mismatch")
    promotion_registry_0054 = promotion_0054.get("toolRegistryProvenance", {})
    require(promotion_registry_0054.get("runtimeFingerprint") ==
            expected_runtime_fingerprint_0054 and
            promotion_registry_0054.get("metadataFingerprint") ==
            expected_metadata_fingerprint_0054 and
            promotion_registry_0054.get("valuesAgree") is False and
            promotion_registry_0054.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0054.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REVIEW",
            "episode 0054 promotion normalized or dropped the fingerprint warning")
    require(promotion_0054.get("persistenceSynchronization", {}).get("status") ==
            "RESOLVED_DURING_PROMOTION" and
            promotion_0054.get("persistenceSynchronization", {}).get("reviewedBytesAltered") is False and
            promotion_0054.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0054.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0054 persistence synchronization or output classification mismatch")

    # Episode 0055 preserves immutable raw and quarantine evidence. Independent
    # approval0055 authorizes only a byte-identical status promotion.
    episode_0055_id = "0055-policy-rule-typed-immutable"
    raw_0055_path = DATASET / f"raw/v2/{episode_0055_id}.json"
    candidate_0055_path = DATASET / f"curated/quarantine/{episode_0055_id}.messages.json"
    promoted_0055_path = DATASET / f"curated/sft/{episode_0055_id}.messages.json"
    review_0055_path = DATASET / "artifacts/final-curation/0055-independent-review.json"
    promotion_0055_path = DATASET / f"artifacts/{episode_0055_id}/sft-promotion.json"
    expected_raw_hash_0055 = "fa08d742eeb9b8fbfc3608844bf216da32d504f233a826ff0efd92f544af2b5a"
    expected_candidate_hash_0055 = "c4b69fb6a8b1698ddcc73c93c33b1e0ce9916846a0cd98c4e6f228ab23f86a4b"
    expected_messages_hash_0055 = "2ffc30da8205c9e005a6583884b91941a04a13bee3848bd555d1b7ed0adf5033"
    expected_review_hash_0055 = "8fffaf8fc807fbdc058e12b13f72674a5352fd036c9822b97a622a5ae264fd8b"
    expected_promotion_hash_0055 = "bdd7ae6d2951c59015e9601205ccd11e6a72b368b58d525a25a5388ecd274b15"
    expected_runtime_fingerprint_0055 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0055 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_curator_trace_0055 = "44bd15ab-1d9d-4dc8-8f0f-80b32f57bf89"
    expected_curator_events_0055 = "488161ec90a0b0637f9872c8582756bf0721d9b01cf33167f89b2a2945793917"
    expected_curator_metadata_0055 = "bbebc08fb4b7ad625b67ccfbbae9e0ab43fc26f29af7fc783b81dfe74a7b1f3a"
    expected_curator_seal_0055 = "12a7de851e4dac32ffd03e7739d3f045cf9661d41f27f8ab4d9cad1a7d037aaf"
    expected_partition_0055 = [
        "0050-policy-id-canonical-base64url",
        "0051-policy-version-canonical-unsigned-decimal",
        "0052-policy-rule-id-canonical-base64url",
        "0053-policy-evaluation-id-canonical-base64url",
        "0054-policy-operation-effect-closed-vocabulary",
    ]
    entry_0055 = by_id.get(episode_0055_id, {})
    raw_0055 = load(raw_0055_path)
    candidate_0055 = load(candidate_0055_path)
    for label_0055, path_0055, expected_hash_0055, expected_size_0055 in (
        ("raw", raw_0055_path, expected_raw_hash_0055, 196319),
        ("quarantine", candidate_0055_path, expected_candidate_hash_0055, 157669),
        ("independent review", review_0055_path, expected_review_hash_0055, 12928),
        ("promotion overlay", promotion_0055_path, expected_promotion_hash_0055, 7026),
    ):
        require(path_0055.is_file() and digest(path_0055) == expected_hash_0055 and
                path_0055.stat().st_size == expected_size_0055,
                f"episode 0055 {label_0055} hash or size mismatch")
    require(promoted_0055_path.is_file() and
            digest(promoted_0055_path) == expected_candidate_hash_0055 and
            promoted_0055_path.stat().st_size == 157669 and
            promoted_0055_path.read_bytes() == candidate_0055_path.read_bytes(),
            "episode 0055 export is not byte-identical to quarantine")
    require(candidate_0055.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0055 and
            candidate_0055.get("derivation", {}).get("structuredToolPairs") == 47 and
            candidate_0055.get("derivation", {}).get("messageCount") == 96 and
            has_sft_tool_structure(candidate_0055),
            "episode 0055 candidate structure or message hash mismatch")
    candidate_text_0055 = candidate_0055_path.read_text(encoding="utf-8")
    require("/home/paperboy" not in candidate_text_0055 and
            "[Showing lines" not in candidate_text_0055 and
            "Full output:" not in candidate_text_0055,
            "episode 0055 candidate retains a private path or harness trailer")

    require(entry_0055.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0055.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0055.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0055.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0055.get("derivedSftView", {}).get("independentApprovalRequired") is False and
            entry_0055.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0055.get("promotionBlocked") is False and
            entry_0055.get("independentCuratorReviewRequested") is False and
            entry_0055.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0055.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0055.get("coPartitionWith") == expected_partition_0055,
            "episode 0055 manifest approval gate or partition mismatch")
    derived_0055 = entry_0055.get("derivedSftView", {})
    local_ref(derived_0055, "episode 0055 promoted SFT")
    require(derived_0055.get("sha256") == expected_candidate_hash_0055 and
            derived_0055.get("reviewedArtifactSha256") == expected_candidate_hash_0055 and
            derived_0055.get("messagesCanonicalSha256") == expected_messages_hash_0055 and
            derived_0055.get("structuredToolPairs") == 47,
            "episode 0055 manifest promoted SFT binding mismatch")
    registry_0055 = entry_0055.get("toolRegistryProvenance", {})
    require(registry_0055.get("runtimeFingerprint") == expected_runtime_fingerprint_0055 and
            registry_0055.get("metadataFingerprint") == expected_metadata_fingerprint_0055 and
            registry_0055.get("handoffFingerprint") == expected_metadata_fingerprint_0055 and
            registry_0055.get("valuesAgree") is False and
            registry_0055.get("valuesPreservedWithoutNormalization") is True and
            registry_0055.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0055 registry warning was normalized or dropped")
    require(entry_0055.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0055_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0055_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0055_id}.json").exists(),
            "episode 0055 emitted an unauthorized RL, preference, or evaluation artifact")

    generated_red_0055 = [
        event for event in raw_0055.get("rawObservableEvents", [])
        if event.get("summary") == "generatedRecordExpectationRed"
    ]
    require(len(generated_red_0055) == 2 and
            "run --generate" in generated_red_0055[0].get("arguments", {}).get("command", "") and
            "Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyRule.java"
            in str(generated_red_0055[1].get("result")) and
            "Expected an incomplete policy rule to be rejected"
            in str(generated_red_0055[1].get("result")) and
            generated_red_0055[1].get("exitCode") == 1,
            "episode 0055 generation boundary or generated expectation RED mismatch")

    source_trace_0055 = entry_0055.get("sealedTraceArtifacts", {})
    resolved_source_0055 = {
        name: trace_ref(source_trace_0055.get(name, {}), "episode 0055 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0055.values()):
        source_seal_0055 = load(resolved_source_0055["seal"])
        source_metadata_0055 = load(resolved_source_0055["metadata"])
        require(source_seal_0055.get("complete") is True and
                source_seal_0055.get("exitCode") == 0 and
                source_seal_0055.get("eventCount") == 448 and
                source_seal_0055.get("initialGit", {}).get("head") ==
                "cf6cac0f251793488990e98cf2795d8706988cc3" and
                source_seal_0055.get("finalGit", {}).get("head") ==
                "f8a34393b3cf42b16fc0e8baa611385dcfbd4b70",
                "episode 0055 source trace is incomplete, failed, or moved")
        require(source_metadata_0055.get("agent") == "spec-driven" and
                source_metadata_0055.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0055.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0055.get("toolRegistryFingerprint") ==
                expected_metadata_fingerprint_0055,
                "episode 0055 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0055["events"], source_seal_0055,
                          "episode 0055 source")
        require(audit_event_pairs(resolved_source_0055["events"],
                                  "episode 0055 source") == (72, 72, 72),
                "episode 0055 source tool proof is not 72/72/72")
        require(runtime_tool_registry_fingerprint(resolved_source_0055["events"],
                                                  "episode 0055 source") ==
                expected_runtime_fingerprint_0055,
                "episode 0055 source runtime tool-registry fingerprint mismatch")

    curator_decision_0055 = entry_0055.get("curatorDecision", {})
    require(curator_decision_0055.get("approvalId") == "approval0055" and
            curator_decision_0055.get("status") == "APPROVED" and
            curator_decision_0055.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0055.get("promotionEligibility") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0055.get("traceId") == expected_curator_trace_0055 and
            curator_decision_0055.get("reviewedRepositoryHead") ==
            "26824424ae6ddfd2aea89d5500eed36f9dee8008" and
            curator_decision_0055.get("reviewedRepositoryTree") ==
            "db55f832717617ed992cdf906a8052e58e013728" and
            curator_decision_0055.get("reviewedRawSha256") == expected_raw_hash_0055 and
            curator_decision_0055.get("reviewedSftSha256") == expected_candidate_hash_0055 and
            curator_decision_0055.get("reviewedMessagesSha256") == expected_messages_hash_0055 and
            curator_decision_0055.get("curatorEventsSha256") == expected_curator_events_0055 and
            curator_decision_0055.get("curatorMetadataSha256") == expected_curator_metadata_0055 and
            curator_decision_0055.get("curatorSealSha256") == expected_curator_seal_0055,
            "episode 0055 manifest curator decision is not exactly bound")
    independent_0055 = entry_0055.get("independentCuration", {})
    local_ref({"path": independent_0055.get("reviewPath"),
               "sha256": independent_0055.get("reviewSha256"),
               "byteSize": independent_0055.get("reviewByteSize")},
              "episode 0055 independent approval")
    require(independent_0055.get("decisionTraceId") == expected_curator_trace_0055 and
            independent_0055.get("reviewSha256") == expected_review_hash_0055 and
            independent_0055.get("reviewedArtifactSha256") == expected_candidate_hash_0055 and
            independent_0055.get("coPartitionWith") == expected_partition_0055 and
            independent_0055.get("rlPreferenceEvaluationOutputs") == "ABSENT",
            "episode 0055 manifest independent approval binding is incomplete")
    promotion_ref_0055 = entry_0055.get("promotionEvidence", {})
    local_ref(promotion_ref_0055, "episode 0055 promotion evidence")
    require(promotion_ref_0055.get("sha256") == expected_promotion_hash_0055,
            "episode 0055 manifest promotion hash mismatch")

    review_0055 = load(review_0055_path)
    require(review_0055.get("approvalId") == "approval0055" and
            review_0055.get("decision") == "CURATED_SFT" and
            review_0055.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0055.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0055.get("derivedSftStatus") == "CURATED_SFT" and
            review_0055.get("sftEligibility") == "APPROVED" and
            review_0055.get("promotionBlocked") is False and
            review_0055.get("independentApprovalRequired") is False and
            review_0055.get("partitionFamily") == "kms-key-policy-identity" and
            review_0055.get("coPartitionWith") == expected_partition_0055 and
            review_0055.get("blockingFindings") == [],
            "episode 0055 independent approval status, partition, or blockers mismatch")
    require(review_0055.get("approvedExport", {}).get("sha256") ==
            expected_candidate_hash_0055 and
            review_0055.get("approvedExport", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0055 and
            review_0055.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0055.get("replayValidation", {}).get("status") == "PASS_TEMPORARY_ARCHIVE" and
            review_0055.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            review_0055.get("evaluationEligibility") == "NOT_ELIGIBLE",
            "episode 0055 approval export, replay, or output classification mismatch")
    review_registry_0055 = review_0055.get("toolRegistryProvenance", {})
    require(review_registry_0055.get("runtimeFingerprint") == expected_runtime_fingerprint_0055 and
            review_registry_0055.get("metadataFingerprint") == expected_metadata_fingerprint_0055 and
            review_registry_0055.get("handoffFingerprint") == expected_metadata_fingerprint_0055 and
            review_registry_0055.get("valuesAgree") is False and
            review_registry_0055.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0055.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW",
            "episode 0055 approval normalized or dropped the provenance warning")
    for reviewed_ref_0055 in review_0055.get("reviewedArtifacts", []):
        if reviewed_ref_0055.get("unchanged") is True:
            local_ref(reviewed_ref_0055, "episode 0055 reviewed artifact")

    curator_trace_0055 = review_0055.get("curatorProvenance", {}).get("sealedTrace", {})
    require(review_0055.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0055 and
            review_0055.get("curatorProvenance", {}).get("reviewedRepositoryHead") ==
            "26824424ae6ddfd2aea89d5500eed36f9dee8008" and
            review_0055.get("curatorProvenance", {}).get("reviewedRepositoryTree") ==
            "db55f832717617ed992cdf906a8052e58e013728" and
            curator_trace_0055.get("events", {}).get("sha256") == expected_curator_events_0055 and
            curator_trace_0055.get("metadata", {}).get("sha256") == expected_curator_metadata_0055 and
            curator_trace_0055.get("seal", {}).get("sha256") == expected_curator_seal_0055 and
            curator_trace_0055.get("eventCount") == 262 and
            curator_trace_0055.get("finalEventHash") ==
            "3f2b8e3fb755e92ed100559705cbada04436326796ae90f278b28633ad9dccd5",
            "episode 0055 curator trace or reviewed repository binding mismatch")
    resolved_curator_0055 = {
        name: trace_ref(curator_trace_0055.get(name, {}), "episode 0055 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0055.values()):
        curator_seal_0055 = load(resolved_curator_0055["seal"])
        curator_metadata_0055 = load(resolved_curator_0055["metadata"])
        require(curator_seal_0055.get("complete") is True and
                curator_seal_0055.get("exitCode") == 0 and
                curator_seal_0055.get("changedFiles") == [] and
                curator_seal_0055.get("finalGit", {}).get("head") ==
                "26824424ae6ddfd2aea89d5500eed36f9dee8008" and
                curator_seal_0055.get("finalGit", {}).get("tree") ==
                "db55f832717617ed992cdf906a8052e58e013728",
                "episode 0055 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0055.get("agent") == "dataset-curator" and
                curator_metadata_0055.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0055.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0055.get("initialGit", {}).get("head") ==
                "26824424ae6ddfd2aea89d5500eed36f9dee8008" and
                curator_metadata_0055.get("initialGit", {}).get("tree") ==
                "db55f832717617ed992cdf906a8052e58e013728",
                "episode 0055 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0055["events"], curator_seal_0055,
                          "episode 0055 curator")
        require(audit_event_pairs(resolved_curator_0055["events"],
                                  "episode 0055 curator") == (57, 57, 57),
                "episode 0055 curator tool proof is not 57/57/57")
        curator_events_text_0055 = resolved_curator_0055["events"].read_text(encoding="utf-8")
        for expected_decision_text_0055 in (
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0055,
            expected_candidate_hash_0055,
            expected_messages_hash_0055,
            expected_runtime_fingerprint_0055,
            expected_metadata_fingerprint_0055,
            "kms-key-policy-identity",
            "0050-policy-id-canonical-base64url",
            "0051-policy-version-canonical-unsigned-decimal",
            "0052-policy-rule-id-canonical-base64url",
            "0053-policy-evaluation-id-canonical-base64url",
            "0054-policy-operation-effect-closed-vocabulary",
        ):
            require(expected_decision_text_0055 in curator_events_text_0055,
                    f"episode 0055 curator trace lacks decision binding {expected_decision_text_0055}")

    promotion_0055 = load(promotion_0055_path)
    require(promotion_0055.get("approvalId") == "approval0055" and
            promotion_0055.get("status") == "CURATED_SFT" and
            promotion_0055.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0055.get("coPartitionWith") == expected_partition_0055 and
            promotion_0055.get("promotionBlocked") is False and
            promotion_0055.get("independentApprovalRequired") is False and
            promotion_0055.get("independentCuratorReviewRequested") is False,
            "episode 0055 promotion status, partition, or review gate mismatch")
    require(promotion_0055.get("promotedArtifact", {}).get("sha256") ==
            expected_candidate_hash_0055 and
            promotion_0055.get("promotedArtifact", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0055 and
            promotion_0055.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0055.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0055 and
            promotion_0055.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0055,
            "episode 0055 promotion hash or curator binding mismatch")
    promotion_registry_0055 = promotion_0055.get("toolRegistryProvenance", {})
    require(promotion_registry_0055.get("runtimeFingerprint") ==
            expected_runtime_fingerprint_0055 and
            promotion_registry_0055.get("metadataFingerprint") ==
            expected_metadata_fingerprint_0055 and
            promotion_registry_0055.get("valuesAgree") is False and
            promotion_registry_0055.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0055.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REVIEW",
            "episode 0055 promotion normalized or dropped the fingerprint warning")
    require(promotion_0055.get("persistenceSynchronization", {}).get("status") ==
            "RESOLVED_DURING_PROMOTION" and
            promotion_0055.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") ==
            {"raw": 55, "promoted": 36, "quarantine": 55} and
            promotion_0055.get("persistenceSynchronization", {}).get("reviewedBytesAltered") is False and
            promotion_0055.get("replayValidation", {}).get("status") == "PASS_TEMPORARY_ARCHIVE" and
            promotion_0055.get("evaluationEligibility") == "NOT_ELIGIBLE" and
            promotion_0055.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0055 persistence synchronization, replay, or output classification mismatch")

    # Episode 0056 preserves immutable raw/candidate/nonapproval/correction evidence.
    # Fresh independent rereview approved only a byte-identical SFT status promotion
    # after accepting the hash-bound sealed exit-code correction.
    episode_0056_id = "0056-policy-snapshot-bounded-immutable"
    raw_0056_path = DATASET / f"raw/v2/{episode_0056_id}.json"
    candidate_0056_path = DATASET / f"curated/quarantine/{episode_0056_id}.messages.json"
    export_0056_path = DATASET / f"curated/sft/{episode_0056_id}.messages.json"
    review_0056_path = DATASET / "artifacts/final-curation/0056-independent-review.json"
    approval_0056_path = DATASET / "artifacts/final-curation/0056-independent-rereview-approval.json"
    overlay_0056_path = DATASET / f"artifacts/{episode_0056_id}/curator-correction-overlay.json"
    promotion_0056_path = DATASET / f"artifacts/{episode_0056_id}/sft-promotion.json"
    expected_raw_hash_0056 = "9ce9c0310a3a87aae2e3d48a0282b5b42bbe46ab1e2d1680b6b6ad6666ae927d"
    expected_candidate_hash_0056 = "7ff0bb46b132a23d29834e8a4e2419255310c94b4470f49bf94f8c7c3742760e"
    expected_messages_hash_0056 = "5a622a2207ca24cb52575899d077685aa37c46c7f6a6ee77b19d83cc458a2c5c"
    expected_review_hash_0056 = "046905c50a3f47463a689fb459ae5a8b15d3726649c39fbf377c7f55473e6011"
    expected_overlay_hash_0056 = "c5298632f1f0a6cf30dde6acc81f49473d156f92260a969ca4d6e7f4b875b803"
    expected_approval_hash_0056 = "c5942b1fca05c91691d361055be54df789b841e6ec6dbd461e7f6d329839b4e4"
    expected_promotion_hash_0056 = "8ed33fa0f328b8519c89efaa33e6c0ca1a5d6e4f798f1f59b18928f85e17e9df"
    expected_runtime_fingerprint_0056 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    expected_metadata_fingerprint_0056 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    expected_partition_0056 = [
        "0050-policy-id-canonical-base64url",
        "0051-policy-version-canonical-unsigned-decimal",
        "0052-policy-rule-id-canonical-base64url",
        "0053-policy-evaluation-id-canonical-base64url",
        "0054-policy-operation-effect-closed-vocabulary",
        "0055-policy-rule-typed-immutable",
    ]
    entry_0056 = by_id.get(episode_0056_id, {})
    raw_0056 = load(raw_0056_path)
    candidate_0056 = load(candidate_0056_path)
    review_0056 = load(review_0056_path)
    approval_0056 = load(approval_0056_path)
    overlay_0056 = load(overlay_0056_path)
    promotion_0056 = load(promotion_0056_path)
    require(raw_0056_path.is_file() and digest(raw_0056_path) == expected_raw_hash_0056 and
            raw_0056_path.stat().st_size == 176214,
            "episode 0056 raw hash or size mismatch")
    require(candidate_0056_path.is_file() and
            digest(candidate_0056_path) == expected_candidate_hash_0056 and
            candidate_0056_path.stat().st_size == 143076,
            "episode 0056 quarantine hash or size mismatch")
    require(export_0056_path.is_file() and
            digest(export_0056_path) == expected_candidate_hash_0056 and
            export_0056_path.read_bytes() == candidate_0056_path.read_bytes(),
            "episode 0056 promoted export is not byte-identical to quarantine")
    require(review_0056_path.is_file() and digest(review_0056_path) == expected_review_hash_0056 and
            review_0056_path.stat().st_size == 8171,
            "episode 0056 independent nonapproval review hash or size mismatch")
    require(overlay_0056_path.is_file() and digest(overlay_0056_path) == expected_overlay_hash_0056 and
            overlay_0056_path.stat().st_size == 11709,
            "episode 0056 correction overlay hash or size mismatch")
    require(approval_0056_path.is_file() and digest(approval_0056_path) == expected_approval_hash_0056 and
            approval_0056_path.stat().st_size == 14845,
            "episode 0056 fresh rereview approval hash or size mismatch")
    require(promotion_0056_path.is_file() and digest(promotion_0056_path) == expected_promotion_hash_0056 and
            promotion_0056_path.stat().st_size == 8623,
            "episode 0056 promotion overlay hash or size mismatch")
    require(candidate_0056.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0056 and
            candidate_0056.get("derivation", {}).get("structuredToolPairs") == 49 and
            candidate_0056.get("derivation", {}).get("messageCount") == 100 and
            has_sft_tool_structure(candidate_0056),
            "episode 0056 candidate structure or message hash mismatch")
    candidate_text_0056 = candidate_0056_path.read_text(encoding="utf-8")
    require("/home/paperboy" not in candidate_text_0056 and
            "[Showing lines" not in candidate_text_0056 and
            "Full output:" not in candidate_text_0056,
            "episode 0056 candidate retains a private path or harness trailer")
    require(entry_0056.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0056.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0056.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0056.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0056.get("curatorRereviewRequired") is False and
            entry_0056.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0056.get("derivedSftView", {}).get("independentApprovalRequired") is False and
            entry_0056.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0056.get("promotionBlocked") is False and
            entry_0056.get("independentCuratorReviewRequested") is False and
            entry_0056.get("evaluationEligibility", {}).get("status") == "NOT_ELIGIBLE" and
            entry_0056.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0056.get("coPartitionWith") == expected_partition_0056,
            "episode 0056 manifest promotion gate or partition mismatch")
    derived_0056 = entry_0056.get("derivedSftView", {})
    local_ref(derived_0056, "episode 0056 promoted SFT")
    correction_ref_0056 = entry_0056.get("evidenceCorrections", [{}])[0]
    review_ref_0056 = entry_0056.get("priorIndependentCurationReview", {})
    approval_ref_0056 = entry_0056.get("independentCuration", {})
    promotion_ref_0056 = entry_0056.get("promotionEvidence", {})
    local_ref(correction_ref_0056, "episode 0056 correction overlay")
    local_ref(review_ref_0056, "episode 0056 nonapproval review")
    local_ref({"path": approval_ref_0056.get("reviewPath"),
               "sha256": approval_ref_0056.get("reviewSha256"),
               "byteSize": approval_ref_0056.get("reviewByteSize")},
              "episode 0056 fresh rereview approval")
    local_ref(promotion_ref_0056, "episode 0056 promotion overlay")
    require(correction_ref_0056.get("sha256") == expected_overlay_hash_0056 and
            correction_ref_0056.get("status") == "CORRECTED_PENDING_REREVIEW" and
            review_ref_0056.get("sha256") == expected_review_hash_0056 and
            review_ref_0056.get("status") == "QUALITY_REJECTED" and
            review_ref_0056.get("curatorTraceId") == "7ba09f40-ecd7-48eb-a50a-d0f58b42576b" and
            approval_ref_0056.get("reviewSha256") == expected_approval_hash_0056 and
            approval_ref_0056.get("decisionTraceId") == "de1f99b2-8cce-494d-930e-6599192f62a8" and
            promotion_ref_0056.get("sha256") == expected_promotion_hash_0056,
            "episode 0056 manifest correction, review, approval, or promotion binding mismatch")
    require(derived_0056.get("sha256") == expected_candidate_hash_0056 and
            derived_0056.get("messagesCanonicalSha256") == expected_messages_hash_0056 and
            derived_0056.get("structuredToolPairs") == 49 and
            derived_0056.get("reviewedArtifactSha256") == expected_candidate_hash_0056,
            "episode 0056 manifest candidate binding mismatch")
    registry_0056 = entry_0056.get("toolRegistryProvenance", {})
    require(registry_0056.get("runtimeFingerprint") == expected_runtime_fingerprint_0056 and
            registry_0056.get("metadataFingerprint") == expected_metadata_fingerprint_0056 and
            registry_0056.get("handoffFingerprint") == expected_metadata_fingerprint_0056 and
            registry_0056.get("valuesAgree") is False and
            registry_0056.get("valuesPreservedWithoutNormalization") is True and
            registry_0056.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REREVIEW",
            "episode 0056 registry warning was normalized or dropped")
    require(entry_0056.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_0056_id}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_0056_id}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_0056_id}.json").exists(),
            "episode 0056 emitted an unauthorized RL, preference, or evaluation artifact")
    expected_exit_contradiction_0056 = {
        "jsonPointer": "/rawObservableEvents/28/exitCode",
        "sourceSequence": 146,
        "recordedExitCode": 1,
        "sealedExitCode": 64,
        "exactTerminalLine": "Command exited with code 64",
        "resultSha256": "f61e3efdb8e5931dffce12ccaa688c70e60e0d88d67a49c8f73bcdfda5b067b5",
        "resultByteSize": 3712,
    }
    all_exit_code_contradictions = {
        episode_id: raw_exit_code_contradictions(episode)
        for episode_id, episode in raw.items()
        if raw_exit_code_contradictions(episode)
    }
    require(all_exit_code_contradictions == {
                episode_0056_id: [expected_exit_contradiction_0056]
            },
            "raw structured exit-code contradictions changed or lack explicit correction handling")
    correction_0056 = overlay_0056.get("evidenceCorrections", [{}])[0]
    supersedes_0056 = correction_0056.get("supersedes", {})
    sealed_observation_0056 = correction_0056.get("sealedObservation", {})
    require(overlay_0056.get("status") == "CORRECTED_PENDING_REREVIEW" and
            overlay_0056.get("curatorDecision", {}).get("curatorStatus") == "QUALITY_REJECTED" and
            overlay_0056.get("curatorDecision", {}).get("decision") == "SFT_EVIDENCE_CORRECTION_REQUIRED" and
            overlay_0056.get("curatorDecision", {}).get("promotionAuthorized") is False and
            overlay_0056.get("effectiveStatus", {}).get("derivedSftViewStatus") == "QUARANTINED" and
            overlay_0056.get("effectiveStatus", {}).get("promotionBlocked") is True and
            overlay_0056.get("effectiveStatus", {}).get("curatorRereviewRequired") is True and
            overlay_0056.get("effectiveStatus", {}).get("correctionStatus") == "CORRECTED_PENDING_REREVIEW",
            "episode 0056 overlay status does not preserve nonapproval and rereview gate")
    require(supersedes_0056.get("artifactSha256") == expected_raw_hash_0056 and
            supersedes_0056.get("jsonPointer") == expected_exit_contradiction_0056["jsonPointer"] and
            supersedes_0056.get("sourceSequence") == 146 and
            supersedes_0056.get("recordedExitCode") == 1 and
            correction_0056.get("correctedExitCode") == 64 and
            sealed_observation_0056.get("toolExecutionEndSequence") == 146 and
            sealed_observation_0056.get("eventHash") ==
            "d3305b7d9a34c8d1c248b1be25d50627b02bdb875a30821882d29874cd6a5deb" and
            sealed_observation_0056.get("resultSha256") ==
            expected_exit_contradiction_0056["resultSha256"] and
            sealed_observation_0056.get("resultByteSize") == 3712 and
            sealed_observation_0056.get("exactTerminalLine") == "Command exited with code 64",
            "episode 0056 overlay does not bind the exact raw field to sealed exit 64 evidence")
    require(review_0056.get("decision") == "QUALITY_REJECTED" and
            review_0056.get("curatorProvenance", {}).get("decision") ==
            "SFT_EVIDENCE_CORRECTION_REQUIRED" and
            review_0056.get("curatorProvenance", {}).get("decisionTraceId") ==
            "7ba09f40-ecd7-48eb-a50a-d0f58b42576b" and
            review_0056.get("promotionBlocked") is True and
            review_0056.get("curatorRereviewRequired") is True and
            review_0056.get("blockingFindings", [{}])[0].get("sealedExitCode") == 64,
            "episode 0056 independent nonapproval review mismatch")
    overlay_registry_0056 = overlay_0056.get("toolRegistryProvenance", {})
    require(overlay_registry_0056.get("runtimeFingerprint") == expected_runtime_fingerprint_0056 and
            overlay_registry_0056.get("metadataFingerprint") == expected_metadata_fingerprint_0056 and
            overlay_registry_0056.get("handoffFingerprint") == expected_metadata_fingerprint_0056 and
            overlay_registry_0056.get("valuesAgree") is False and
            overlay_registry_0056.get("valuesPreservedWithoutNormalization") is True,
            "episode 0056 correction overlay normalized or dropped the fingerprint warning")
    for ref in overlay_0056.get("curatorDecision", {}).get("reviewedArtifacts", []):
        local_ref(ref, "episode 0056 overlay reviewed artifact")
    local_ref(overlay_0056.get("curatorDecision", {}).get("persistedReview", {}),
              "episode 0056 overlay persisted review")

    approval_provenance_0056 = approval_0056.get("curatorProvenance", {})
    approved_export_0056 = approval_0056.get("approvedExport", {})
    require(approval_0056.get("decision") == "CURATED_SFT" and
            approval_0056.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            approval_0056.get("effectiveCurationStatus") == "CURATED_SFT" and
            approval_0056.get("derivedSftStatus") == "CURATED_SFT" and
            approval_0056.get("sftEligibility") == "APPROVED" and
            approval_0056.get("promotionBlocked") is False and
            approval_0056.get("curatorRereviewRequired") is False and
            approval_0056.get("coPartitionWith") == expected_partition_0056 and
            approval_provenance_0056.get("curatorStatus") == "APPROVED" and
            approval_provenance_0056.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            approval_provenance_0056.get("decisionTraceId") ==
            "de1f99b2-8cce-494d-930e-6599192f62a8" and
            approved_export_0056.get("sha256") == expected_candidate_hash_0056 and
            approved_export_0056.get("byteIdenticalToReviewedArtifact") is True,
            "episode 0056 fresh rereview approval status or binding mismatch")
    for ref in approval_0056.get("reviewedArtifacts", []):
        local_ref(ref, "episode 0056 rereviewed artifact")
    approval_correction_0056 = approval_0056.get("exitCodeCorrectionBinding", {})
    approval_registry_0056 = approval_0056.get("toolRegistryProvenance", {})
    require(approval_correction_0056.get("jsonPointer") ==
            expected_exit_contradiction_0056["jsonPointer"] and
            approval_correction_0056.get("sourceSequence") == 146 and
            approval_correction_0056.get("recordedExitCode") == 1 and
            approval_correction_0056.get("correctedExitCode") == 64 and
            approval_correction_0056.get("sealedEventHash") ==
            "d3305b7d9a34c8d1c248b1be25d50627b02bdb875a30821882d29874cd6a5deb" and
            approval_correction_0056.get("sealedResultSha256") ==
            expected_exit_contradiction_0056["resultSha256"] and
            approval_correction_0056.get("exactTerminalLine") == "Command exited with code 64" and
            approval_registry_0056.get("runtimeFingerprint") == expected_runtime_fingerprint_0056 and
            approval_registry_0056.get("metadataFingerprint") == expected_metadata_fingerprint_0056 and
            approval_registry_0056.get("handoffFingerprint") == expected_metadata_fingerprint_0056 and
            approval_registry_0056.get("valuesAgree") is False and
            approval_registry_0056.get("valuesPreservedWithoutNormalization") is True,
            "episode 0056 approval dropped correction or fingerprint provenance")

    require(promotion_0056.get("status") == "CURATED_SFT" and
            promotion_0056.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            promotion_0056.get("promotionBlocked") is False and
            promotion_0056.get("curatorRereviewRequired") is False and
            promotion_0056.get("coPartitionWith") == expected_partition_0056 and
            promotion_0056.get("reviewedArtifact", {}).get("sha256") ==
            expected_candidate_hash_0056 and
            promotion_0056.get("promotedArtifact", {}).get("sha256") ==
            expected_candidate_hash_0056 and
            promotion_0056.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0056.get("independentCuration", {}).get("reviewSha256") ==
            expected_approval_hash_0056 and
            promotion_0056.get("correctionBinding", {}).get("priorReviewSha256") ==
            expected_review_hash_0056 and
            promotion_0056.get("correctionBinding", {}).get("correctionOverlaySha256") ==
            expected_overlay_hash_0056 and
            promotion_0056.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") ==
            {"raw": 56, "promoted": 37, "quarantine": 56} and
            promotion_0056.get("persistenceSynchronization", {}).get("status") ==
            "RESOLVED_DURING_PROMOTION" and
            promotion_0056.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0056 promotion status, correction, count, or output mismatch")
    promotion_registry_0056 = promotion_0056.get("toolRegistryProvenance", {})
    require(promotion_registry_0056.get("runtimeFingerprint") == expected_runtime_fingerprint_0056 and
            promotion_registry_0056.get("metadataFingerprint") == expected_metadata_fingerprint_0056 and
            promotion_registry_0056.get("handoffFingerprint") == expected_metadata_fingerprint_0056 and
            promotion_registry_0056.get("valuesAgree") is False and
            promotion_registry_0056.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0056.get("disposition") ==
            "PRESERVED_NON_BLOCKING_AFTER_INDEPENDENT_REREVIEW",
            "episode 0056 promotion normalized or dropped the fingerprint warning")

    generated_red_0056 = [
        event for event in raw_0056.get("rawObservableEvents", [])
        if event.get("summary") == "generateSkeletonRed"
    ]
    require(len(generated_red_0056) == 2 and
            "run --generate" in generated_red_0056[0].get("arguments", {}).get("command", "") and
            "Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicySnapshot.java"
            in str(generated_red_0056[1].get("result")) and
            "Compilation failed" in str(generated_red_0056[1].get("result")) and
            generated_red_0056[1].get("exitCode") == 1,
            "episode 0056 generation boundary or generated compilation RED mismatch")
    source_trace_0056 = entry_0056.get("sealedTraceArtifacts", {})
    resolved_source_0056 = {
        name: trace_ref(source_trace_0056.get(name, {}), "episode 0056 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0056.values()):
        source_seal_0056 = load(resolved_source_0056["seal"])
        source_metadata_0056 = load(resolved_source_0056["metadata"])
        require(source_seal_0056.get("complete") is True and
                source_seal_0056.get("exitCode") == 0 and
                source_seal_0056.get("eventCount") == 485 and
                source_seal_0056.get("initialGit", {}).get("head") ==
                "fdf8ac2c9ab7fb182484e1f861ff1d207d421d0d" and
                source_seal_0056.get("finalGit", {}).get("head") ==
                "718ae4198ac1004e268378dbe5dcafef50e35e1b",
                "episode 0056 source trace is incomplete, failed, or moved")
        require(source_metadata_0056.get("agent") == "spec-driven" and
                source_metadata_0056.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0056.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0056.get("toolRegistryFingerprint") ==
                expected_metadata_fingerprint_0056,
                "episode 0056 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0056["events"], source_seal_0056,
                          "episode 0056 source")
        require(audit_event_pairs(resolved_source_0056["events"],
                                  "episode 0056 source") == (79, 79, 79),
                "episode 0056 source tool proof is not 79/79/79")
        require(runtime_tool_registry_fingerprint(resolved_source_0056["events"],
                                                  "episode 0056 source") ==
                expected_runtime_fingerprint_0056,
                "episode 0056 source runtime tool-registry fingerprint mismatch")
        source_lines_0056 = resolved_source_0056["events"].read_text(encoding="utf-8").splitlines()
        source_event_146 = json.loads(source_lines_0056[146])
        source_result_146 = "".join(
            item.get("text", "")
            for item in source_event_146.get("event", {}).get("result", {}).get("content", [])
            if item.get("type") == "text"
        )
        require(source_event_146.get("sequence") == 146 and
                source_event_146.get("hash") ==
                "d3305b7d9a34c8d1c248b1be25d50627b02bdb875a30821882d29874cd6a5deb" and
                hashlib.sha256(source_result_146.encode("utf-8")).hexdigest() ==
                expected_exit_contradiction_0056["resultSha256"] and
                len(source_result_146.encode("utf-8")) == 3712 and
                source_result_146.splitlines()[-1] == "Command exited with code 64",
                "episode 0056 sealed source sequence 146 correction evidence mismatch")

    curator_trace_0056 = overlay_0056.get("curatorDecision", {}).get("sealedTrace", {})
    resolved_curator_0056 = {
        name: trace_ref(curator_trace_0056.get(name, {}), "episode 0056 curator nonapproval", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0056.values()):
        curator_seal_0056 = load(resolved_curator_0056["seal"])
        curator_metadata_0056 = load(resolved_curator_0056["metadata"])
        require(curator_seal_0056.get("complete") is True and
                curator_seal_0056.get("exitCode") == 0 and
                curator_seal_0056.get("eventCount") == 253 and
                curator_seal_0056.get("finalEventHash") ==
                "788cb7b307e1870eba0ada724886324fe312c38bcbd0ad102f71b508db37c321",
                "episode 0056 curator nonapproval trace is incomplete or moved")
        require(curator_metadata_0056.get("agent") == "dataset-curator" and
                curator_metadata_0056.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0056.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0056 curator nonapproval agent provenance mismatch")
        audit_event_chain(resolved_curator_0056["events"], curator_seal_0056,
                          "episode 0056 curator nonapproval")
        require(audit_event_pairs(resolved_curator_0056["events"],
                                  "episode 0056 curator nonapproval") == (59, 59, 59),
                "episode 0056 curator nonapproval tool proof is not 59/59/59")
        curator_text_0056 = resolved_curator_0056["events"].read_text(encoding="utf-8")
        for expected_decision_text_0056 in (
            "QUALITY_REJECTED",
            "SFT_EVIDENCE_CORRECTION_REQUIRED",
            expected_raw_hash_0056,
            expected_candidate_hash_0056,
            "d3305b7d9a34c8d1c248b1be25d50627b02bdb875a30821882d29874cd6a5deb",
            "f61e3efdb8e5931dffce12ccaa688c70e60e0d88d67a49c8f73bcdfda5b067b5",
            "Command exited with code 64",
            "kms-key-policy-identity",
        ):
            require(expected_decision_text_0056 in curator_text_0056,
                    f"episode 0056 curator trace lacks correction binding {expected_decision_text_0056}")

    fresh_curator_trace_0056 = approval_provenance_0056.get("sealedTrace", {})
    resolved_fresh_curator_0056 = {
        name: trace_ref(fresh_curator_trace_0056.get(name, {}),
                        "episode 0056 fresh curator rereview", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0056.values()):
        fresh_curator_seal_0056 = load(resolved_fresh_curator_0056["seal"])
        fresh_curator_metadata_0056 = load(resolved_fresh_curator_0056["metadata"])
        require(fresh_curator_seal_0056.get("complete") is True and
                fresh_curator_seal_0056.get("exitCode") == 0 and
                fresh_curator_seal_0056.get("eventCount") == 161 and
                fresh_curator_seal_0056.get("finalEventHash") ==
                "ea0e50b344ff9b56c7e5de854a1334e78b3000c12d13b609ef6097db3e9ad038" and
                fresh_curator_seal_0056.get("initialGit", {}).get("head") ==
                "25da86e6c629a3170ba1e2ffce2e6cba47390fd1" and
                fresh_curator_seal_0056.get("finalGit", {}).get("head") ==
                "25da86e6c629a3170ba1e2ffce2e6cba47390fd1",
                "episode 0056 fresh curator rereview trace is incomplete, failed, or moved")
        require(fresh_curator_metadata_0056.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0056.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0056.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0056 fresh curator rereview provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0056["events"], fresh_curator_seal_0056,
                          "episode 0056 fresh curator rereview")
        require(audit_event_pairs(resolved_fresh_curator_0056["events"],
                                  "episode 0056 fresh curator rereview") == (38, 38, 38),
                "episode 0056 fresh curator rereview tool proof is not 38/38/38")
        fresh_curator_text_0056 = resolved_fresh_curator_0056["events"].read_text(encoding="utf-8")
        for expected_approval_text_0056 in (
            "APPROVED",
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0056,
            expected_candidate_hash_0056,
            expected_review_hash_0056,
            expected_overlay_hash_0056,
            "d3305b7d9a34c8d1c248b1be25d50627b02bdb875a30821882d29874cd6a5deb",
            "f61e3efdb8e5931dffce12ccaa688c70e60e0d88d67a49c8f73bcdfda5b067b5",
            "Command exited with code 64",
            "kms-key-policy-identity",
        ):
            require(expected_approval_text_0056 in fresh_curator_text_0056,
                    f"episode 0056 fresh curator trace lacks approval binding {expected_approval_text_0056}")

    # Episode 0057 records one immutable PolicyDecision plus its necessary distinct
    # closed effect. Preserve the runtime/metadata combined mismatch without inventing
    # a combined handoff fingerprint from its two component registry hashes.
    episode_id_0057 = "0057-policy-decision-immutable-distinct-effect"
    raw_path_0057 = DATASET / f"raw/v2/{episode_id_0057}.json"
    candidate_path_0057 = DATASET / f"curated/quarantine/{episode_id_0057}.messages.json"
    export_path_0057 = DATASET / f"curated/sft/{episode_id_0057}.messages.json"
    review_path_0057 = DATASET / "artifacts/final-curation/0057-independent-review.json"
    promotion_path_0057 = DATASET / f"artifacts/{episode_id_0057}/sft-promotion.json"
    entry_0057 = by_id.get(episode_id_0057, {})
    raw_0057 = raw.get(episode_id_0057, {})
    candidate_0057 = load(candidate_path_0057)
    review_0057 = load(review_path_0057)
    promotion_0057 = load(promotion_path_0057)
    expected_raw_hash_0057 = "4fdb995c7a07e53a7a09a8c34abb33c24a3fa6a31256cfecc6a14387890855bb"
    expected_candidate_hash_0057 = "2b4ff4e484a1a75fc8c2154880ce5494d57782584a5ff4e8aa2d0aa107a0a7e7"
    expected_messages_hash_0057 = "4dfd8ecbfab6006dafabadbf3a8b223111b3cf1bbbd53a7c1686275c8dda2b75"
    expected_review_hash_0057 = "1ca922381f8425fc7199685860d43e377e22f4d75ba716bf0e5b54636c5c66f7"
    expected_promotion_hash_0057 = "ceb2eab7a3076ca77c1618f038efb91843b0093644d322414f25f6ddbb0eadc5"
    expected_curator_trace_0057 = "0d967a4b-730b-426d-a4ad-0a5c9c9a113f"
    expected_curator_events_0057 = "bbe25a2a784d52d92edd4b7f50fdbbbb00491f50476d4b96e19e0992d0468529"
    expected_curator_metadata_0057 = "6d0b66f88a720897a768b6bb90b0bcd167a8bcd78eedfa0fefa0cb60f9c506dd"
    expected_curator_seal_0057 = "e8879c59cddfb9f12952f7c437e06b59b83b5f86b81cd45cf3553d4faf49c840"
    runtime_fingerprint_0057 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0057 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    base_registry_0057 = "03ae89e6fd869fa077bfc49ee018e827be2392d77437bcc0cf6270da3393176d"
    bdd_registry_0057 = "5f1b2adaa9e66bed4db8102d8f466cf0ec3feb17198fa8397d90bb86223f125b"
    exact_registry_warning_0057 = (
        "The sealed process runtime reports combined tool-registry fingerprint "
        f"{runtime_fingerprint_0057}, while immutable trajectory metadata reports combined "
        f"fingerprint {metadata_fingerprint_0057}; valuesAgree=false. The implementation "
        "handoff does not supply a combined fingerprint: it supplies exact component hashes "
        f"baseRegistrySha256={base_registry_0057} and bddJavaRegistrySha256={bdd_registry_0057}. "
        "Component hashes are preserved without normalization and are not falsely compared "
        "with either combined fingerprint."
    )
    require(digest(raw_path_0057) == expected_raw_hash_0057 and
            entry_0057.get("sha256") == expected_raw_hash_0057 and
            entry_0057.get("byteSize") == raw_path_0057.stat().st_size,
            "episode 0057 raw hash/size mismatch")
    require(digest(candidate_path_0057) == expected_candidate_hash_0057 and
            export_path_0057.is_file() and
            digest(export_path_0057) == expected_candidate_hash_0057 and
            export_path_0057.read_bytes() == candidate_path_0057.read_bytes() and
            digest(review_path_0057) == expected_review_hash_0057 and
            review_path_0057.stat().st_size == 15071 and
            digest(promotion_path_0057) == expected_promotion_hash_0057 and
            promotion_path_0057.stat().st_size == 8542 and
            entry_0057.get("derivedSftView", {}).get("sha256") == expected_candidate_hash_0057 and
            entry_0057.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0057.get("promotionBlocked") is False and
            entry_0057.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0057.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0057.get("independentCuratorReviewRequested") is False,
            "episode 0057 export, approval, promotion, or classification mismatch")
    require(len(candidate_0057.get("messages", [])) == 120 and
            candidate_0057.get("derivation", {}).get("selectedToolCalls") == 59 and
            candidate_0057.get("derivation", {}).get("structuredToolPairs") == 59 and
            candidate_0057.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0057,
            "episode 0057 candidate message/pair/hash mismatch")
    canonical_messages_0057 = hashlib.sha256(json.dumps(
        candidate_0057.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    require(canonical_messages_0057 == expected_messages_hash_0057,
            "episode 0057 canonical message hash mismatch")
    candidate_text_0057 = candidate_path_0057.read_text(encoding="utf-8")
    require("/home/paperboy" not in candidate_text_0057 and
            "/tmp/" not in candidate_text_0057 and
            "[Showing lines " not in candidate_text_0057 and
            "Full output:" not in candidate_text_0057 and
            "WARNING: TestEngine with ID 'cucumber'" in candidate_text_0057,
            "episode 0057 candidate privacy/trailer/warning preservation mismatch")
    require(raw_exit_code_contradictions(raw_0057) == [],
            "episode 0057 raw exit-code classification contradicts sealed output")
    registry_0057 = entry_0057.get("toolRegistryProvenance", {})
    require(registry_0057.get("runtimeCombinedFingerprint") == runtime_fingerprint_0057 and
            registry_0057.get("metadataCombinedFingerprint") == metadata_fingerprint_0057 and
            registry_0057.get("runtimeAndMetadataValuesAgree") is False and
            registry_0057.get("handoffCombinedFingerprint") == "NOT_SUPPLIED" and
            registry_0057.get("handoffComponents", {}).get("baseRegistrySha256") ==
            base_registry_0057 and
            registry_0057.get("handoffComponents", {}).get("bddJavaRegistrySha256") ==
            bdd_registry_0057 and
            registry_0057.get("handoffComponentsComparedAsCombinedFingerprint") is False and
            registry_0057.get("valuesPreservedWithoutNormalization") is True and
            registry_0057.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW" and
            entry_0057.get("knownIssues", [None])[0] == exact_registry_warning_0057,
            "episode 0057 tool-registry provenance shape or exact warning was normalized or miscompared")
    generation_0057 = [
        event for event in raw_0057.get("rawObservableEvents", [])
        if event.get("summary") in {
            "generateDecisionEffectCompilationRed", "generateDecisionCompilationRed"}
    ]
    require(len(generation_0057) == 4 and
            "run --generate" in generation_0057[0].get("arguments", {}).get("command", "") and
            "Generated enum skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyDecisionEffect.java"
            in str(generation_0057[1].get("result")) and
            generation_0057[1].get("exitCode") == 1 and
            "run --generate" in generation_0057[2].get("arguments", {}).get("command", "") and
            "Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyDecision.java"
            in str(generation_0057[3].get("result")) and
            "Pending stubs: 1" in str(generation_0057[3].get("result")) and
            generation_0057[3].get("exitCode") == 1,
            "episode 0057 dual generation boundary or compilation RED mismatch")
    require(raw_0057.get("parentEpisodeId") == "0056-policy-snapshot-bounded-immutable" and
            raw_0057.get("continuationId") == "kms-key-policy-identity" and
            entry_0057.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
                "0053-policy-evaluation-id-canonical-base64url",
                "0054-policy-operation-effect-closed-vocabulary",
                "0055-policy-rule-typed-immutable",
                "0056-policy-snapshot-bounded-immutable",
            ], "episode 0057 partition family mismatch")
    verification_0057 = load(DATASET / f"artifacts/{episode_id_0057}/verification-evidence.json")
    require(verification_0057.get("scope", {}).get("base") ==
            "902f421e4315f5f2306ef1b2e76929cfe5e4fc22" and
            verification_0057.get("scope", {}).get("final") ==
            "f30b04e4b1e6d2d8911561fa715fe3c481d845bb" and
            verification_0057.get("scope", {}).get("directChild") is True and
            len(verification_0057.get("scope", {}).get("changedPaths", [])) == 5,
            "episode 0057 exact five-file direct-child scope mismatch")
    source_trace_0057 = entry_0057.get("sealedTraceArtifacts", {})
    resolved_source_0057 = {
        name: trace_ref(source_trace_0057.get(name, {}), "episode 0057 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0057.values()):
        source_seal_0057 = load(resolved_source_0057["seal"])
        source_metadata_0057 = load(resolved_source_0057["metadata"])
        require(source_seal_0057.get("complete") is True and
                source_seal_0057.get("exitCode") == 0 and
                source_seal_0057.get("eventCount") == 490 and
                source_seal_0057.get("initialGit", {}).get("head") ==
                "902f421e4315f5f2306ef1b2e76929cfe5e4fc22" and
                source_seal_0057.get("finalGit", {}).get("head") ==
                "f30b04e4b1e6d2d8911561fa715fe3c481d845bb",
                "episode 0057 source trace is incomplete, failed, or moved")
        require(source_metadata_0057.get("agent") == "spec-driven" and
                source_metadata_0057.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0057.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0057.get("toolRegistryFingerprint") == metadata_fingerprint_0057,
                "episode 0057 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0057["events"], source_seal_0057,
                          "episode 0057 source")
        require(audit_event_pairs(resolved_source_0057["events"],
                                  "episode 0057 source") == (80, 80, 80),
                "episode 0057 source tool proof is not 80/80/80")
        require(runtime_tool_registry_fingerprint(resolved_source_0057["events"],
                                                  "episode 0057 source") ==
                runtime_fingerprint_0057,
                "episode 0057 source runtime tool-registry fingerprint mismatch")

    curator_decision_0057 = entry_0057.get("curatorDecision", {})
    independent_0057 = entry_0057.get("independentCuration", {})
    promotion_ref_0057 = entry_0057.get("promotionEvidence", {})
    local_ref({"path": independent_0057.get("reviewPath"),
               "sha256": independent_0057.get("reviewSha256"),
               "byteSize": independent_0057.get("reviewByteSize")},
              "episode 0057 independent approval")
    local_ref(promotion_ref_0057, "episode 0057 promotion evidence")
    require(curator_decision_0057.get("approvalId") == "approval0057" and
            curator_decision_0057.get("status") == "APPROVED" and
            curator_decision_0057.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0057.get("traceId") == expected_curator_trace_0057 and
            curator_decision_0057.get("reviewedRepositoryHead") ==
            "300fe5f107827beb5c1566a94f1b82180dd9b50e" and
            curator_decision_0057.get("reviewedRepositoryTree") ==
            "7053837a2bd3d7061c902798167d52e29e6a365c" and
            curator_decision_0057.get("reviewedRawSha256") == expected_raw_hash_0057 and
            curator_decision_0057.get("reviewedSftSha256") == expected_candidate_hash_0057 and
            curator_decision_0057.get("reviewedMessagesSha256") == expected_messages_hash_0057 and
            curator_decision_0057.get("curatorEventsSha256") == expected_curator_events_0057 and
            curator_decision_0057.get("curatorMetadataSha256") == expected_curator_metadata_0057 and
            curator_decision_0057.get("curatorSealSha256") == expected_curator_seal_0057 and
            independent_0057.get("reviewSha256") == expected_review_hash_0057 and
            independent_0057.get("reviewedArtifactSha256") == expected_candidate_hash_0057 and
            promotion_ref_0057.get("sha256") == expected_promotion_hash_0057,
            "episode 0057 manifest curator decision or overlay binding is incomplete")

    require(review_0057.get("approvalId") == "approval0057" and
            review_0057.get("decision") == "CURATED_SFT" and
            review_0057.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0057.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0057.get("derivedSftStatus") == "CURATED_SFT" and
            review_0057.get("sftEligibility") == "APPROVED" and
            review_0057.get("promotionBlocked") is False and
            review_0057.get("coPartitionWith") == entry_0057.get("coPartitionWith") and
            review_0057.get("blockingFindings") == [] and
            review_0057.get("approvedExport", {}).get("sha256") == expected_candidate_hash_0057 and
            review_0057.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0057.get("replayValidation", {}).get("status") == "NOT_PERFORMED" and
            review_0057.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0057 independent review status, export, partition, or output mismatch")
    review_registry_0057 = review_0057.get("toolRegistryProvenance", {})
    require(review_registry_0057.get("runtimeCombinedFingerprint") == runtime_fingerprint_0057 and
            review_registry_0057.get("metadataCombinedFingerprint") == metadata_fingerprint_0057 and
            review_registry_0057.get("handoffCombinedFingerprint") == "NOT_SUPPLIED" and
            review_registry_0057.get("handoffComponents", {}).get("baseRegistrySha256") ==
            base_registry_0057 and
            review_registry_0057.get("handoffComponents", {}).get("bddJavaRegistrySha256") ==
            bdd_registry_0057 and
            review_registry_0057.get("runtimeAndMetadataValuesAgree") is False and
            review_registry_0057.get("handoffComponentsComparedAsCombinedFingerprint") is False and
            review_registry_0057.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0057.get("exactFinding") == exact_registry_warning_0057,
            "episode 0057 review normalized or dropped the exact registry warning")
    for reviewed_ref_0057 in review_0057.get("reviewedArtifacts", []):
        if reviewed_ref_0057.get("unchanged") is True:
            local_ref(reviewed_ref_0057, "episode 0057 reviewed artifact")

    curator_trace_0057 = review_0057.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0057 = {
        name: trace_ref(curator_trace_0057.get(name, {}), "episode 0057 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    require(review_0057.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0057 and
            curator_trace_0057.get("events", {}).get("sha256") == expected_curator_events_0057 and
            curator_trace_0057.get("metadata", {}).get("sha256") == expected_curator_metadata_0057 and
            curator_trace_0057.get("seal", {}).get("sha256") == expected_curator_seal_0057 and
            curator_trace_0057.get("eventCount") == 241 and
            curator_trace_0057.get("finalEventHash") ==
            "11f646308d5e258422c9f2cfb427cfe7ea78717880a0d0a53fa075ad3a7b2882",
            "episode 0057 curator trace binding mismatch")
    if args.sealed_traces and all(resolved_curator_0057.values()):
        curator_seal_0057 = load(resolved_curator_0057["seal"])
        curator_metadata_0057 = load(resolved_curator_0057["metadata"])
        require(curator_seal_0057.get("complete") is True and
                curator_seal_0057.get("exitCode") == 0 and
                curator_seal_0057.get("changedFiles") == [] and
                curator_seal_0057.get("eventCount") == 241 and
                curator_seal_0057.get("finalEventHash") ==
                "11f646308d5e258422c9f2cfb427cfe7ea78717880a0d0a53fa075ad3a7b2882" and
                curator_seal_0057.get("initialGit", {}).get("head") ==
                "300fe5f107827beb5c1566a94f1b82180dd9b50e" and
                curator_seal_0057.get("finalGit", {}).get("head") ==
                "300fe5f107827beb5c1566a94f1b82180dd9b50e",
                "episode 0057 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0057.get("agent") == "dataset-curator" and
                curator_metadata_0057.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0057.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0057.get("initialGit", {}).get("head") ==
                "300fe5f107827beb5c1566a94f1b82180dd9b50e",
                "episode 0057 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0057["events"], curator_seal_0057,
                          "episode 0057 curator")
        require(audit_event_pairs(resolved_curator_0057["events"],
                                  "episode 0057 curator") == (55, 55, 55),
                "episode 0057 curator tool proof is not 55/55/55")
        curator_events_text_0057 = resolved_curator_0057["events"].read_text(encoding="utf-8")
        for expected_decision_text_0057 in (
            "APPROVED",
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0057,
            expected_candidate_hash_0057,
            expected_messages_hash_0057,
            runtime_fingerprint_0057,
            metadata_fingerprint_0057,
            base_registry_0057,
            bdd_registry_0057,
            "kms-key-policy-identity",
            "0056-policy-snapshot-bounded-immutable",
        ):
            require(expected_decision_text_0057 in curator_events_text_0057,
                    f"episode 0057 curator trace lacks decision binding {expected_decision_text_0057}")

    require(promotion_0057.get("approvalId") == "approval0057" and
            promotion_0057.get("status") == "CURATED_SFT" and
            promotion_0057.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0057.get("coPartitionWith") == entry_0057.get("coPartitionWith") and
            promotion_0057.get("promotionBlocked") is False and
            promotion_0057.get("promotedArtifact", {}).get("sha256") == expected_candidate_hash_0057 and
            promotion_0057.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0057.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0057 and
            promotion_0057.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0057 and
            promotion_0057.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") ==
            {"raw": 57, "promoted": 38, "quarantine": 57} and
            promotion_0057.get("persistenceSynchronization", {}).get("status") ==
            "RESOLVED_DURING_PROMOTION" and
            promotion_0057.get("replayValidation", {}).get("status") == "NOT_PERFORMED" and
            promotion_0057.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0057 promotion status, hashes, counts, replay, or outputs mismatch")
    promotion_registry_0057 = promotion_0057.get("toolRegistryProvenance", {})
    require(promotion_registry_0057.get("runtimeCombinedFingerprint") == runtime_fingerprint_0057 and
            promotion_registry_0057.get("metadataCombinedFingerprint") == metadata_fingerprint_0057 and
            promotion_registry_0057.get("handoffCombinedFingerprint") == "NOT_SUPPLIED" and
            promotion_registry_0057.get("handoffComponents", {}).get("baseRegistrySha256") ==
            base_registry_0057 and
            promotion_registry_0057.get("handoffComponents", {}).get("bddJavaRegistrySha256") ==
            bdd_registry_0057 and
            promotion_registry_0057.get("runtimeAndMetadataValuesAgree") is False and
            promotion_registry_0057.get("handoffComponentsComparedAsCombinedFingerprint") is False and
            promotion_registry_0057.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0057.get("exactFinding") == exact_registry_warning_0057,
            "episode 0057 promotion normalized or dropped the exact registry warning")
    require(entry_0057.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_id_0057}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0057}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0057}.json").exists(),
            "episode 0057 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0058 records one pure stateless deterministic evaluator behavior.
    # Preserve immutable candidate bytes and the exact registry mismatch while final
    # status is supplied only by the independent-review and promotion overlays.
    episode_id_0058 = "0058-policy-evaluator-deterministic-composition"
    raw_path_0058 = DATASET / f"raw/v2/{episode_id_0058}.json"
    candidate_path_0058 = DATASET / f"curated/quarantine/{episode_id_0058}.messages.json"
    export_path_0058 = DATASET / f"curated/sft/{episode_id_0058}.messages.json"
    review_path_0058 = DATASET / "artifacts/final-curation/0058-independent-review.json"
    promotion_path_0058 = DATASET / f"artifacts/{episode_id_0058}/sft-promotion.json"
    entry_0058 = by_id.get(episode_id_0058, {})
    raw_0058 = raw.get(episode_id_0058, {})
    candidate_0058 = load(candidate_path_0058)
    review_0058 = load(review_path_0058)
    promotion_0058 = load(promotion_path_0058)
    verification_0058 = load(DATASET / f"artifacts/{episode_id_0058}/verification-evidence.json")
    expected_raw_hash_0058 = "287d543dd68572d3636a01f31235c15939ecf8b7b6fa915c98c55c2414f69286"
    expected_candidate_hash_0058 = "11c9df4606bf974f142c3ed69d34ac7c8677a82802f4954e6c526e1a6f36c6d0"
    expected_messages_hash_0058 = "e35796cc962278e17ec0817769fc11b4266bf6335f8c29ebfdef451f0c378e01"
    expected_review_hash_0058 = "2f1864c4b2e21bdcda2fc9710e49ce8e64a08a7e7c524583adc0abfb2a3b584f"
    expected_promotion_hash_0058 = "b04ad6f8ac55d19c875b475fcefbf4fa69675fb691972f829f6ecaad093ffb88"
    expected_curator_trace_0058 = "ea06d80b-8e55-45d3-8a84-0d5d36b0a1fc"
    expected_curator_events_0058 = "32b208bfc808f07888d786a38cdbfd48bfa322b034dad1650dbe949f67f9c288"
    expected_curator_metadata_0058 = "903dde46d114f0764869fbd400353b311260ea458ea4d4fbaf6536ce5a262fd5"
    expected_curator_seal_0058 = "8702e995387492b389ce656c8afa4b733ee3e80728dbb1915f004adc4a66c183"
    runtime_fingerprint_0058 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0058 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    exact_registry_warning_0058 = (
        "The sealed process runtime reports combined tool-registry fingerprint "
        f"{runtime_fingerprint_0058}, while immutable trajectory metadata and the "
        f"implementation handoff report combined fingerprint {metadata_fingerprint_0058}; "
        "valuesAgree=false. All exact values are preserved without normalization; this is "
        "a non-blocking provenance warning pending independent curator review."
    )
    require(digest(raw_path_0058) == expected_raw_hash_0058 and
            entry_0058.get("sha256") == expected_raw_hash_0058 and
            entry_0058.get("byteSize") == raw_path_0058.stat().st_size,
            "episode 0058 raw hash/size mismatch")
    require(digest(candidate_path_0058) == expected_candidate_hash_0058 and
            export_path_0058.is_file() and
            digest(export_path_0058) == expected_candidate_hash_0058 and
            export_path_0058.read_bytes() == candidate_path_0058.read_bytes() and
            digest(review_path_0058) == expected_review_hash_0058 and
            review_path_0058.stat().st_size == 14248 and
            digest(promotion_path_0058) == expected_promotion_hash_0058 and
            promotion_path_0058.stat().st_size == 7894 and
            entry_0058.get("derivedSftView", {}).get("sha256") == expected_candidate_hash_0058 and
            entry_0058.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0058.get("promotionBlocked") is False and
            entry_0058.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0058.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0058.get("independentCuratorReviewRequested") is False,
            "episode 0058 export, approval, promotion, or classification mismatch")
    require(len(candidate_0058.get("messages", [])) == 97 and
            candidate_0058.get("derivation", {}).get("selectedToolCalls") == 53 and
            candidate_0058.get("derivation", {}).get("structuredToolPairs") == 53 and
            candidate_0058.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0058,
            "episode 0058 candidate message/pair/hash mismatch")
    canonical_messages_0058 = hashlib.sha256(json.dumps(
        candidate_0058.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    candidate_text_0058 = candidate_path_0058.read_text(encoding="utf-8")
    require(canonical_messages_0058 == expected_messages_hash_0058 and
            "/home/paperboy" not in candidate_text_0058 and
            "/tmp/" not in candidate_text_0058 and
            "[Showing lines " not in candidate_text_0058 and
            "Full output:" not in candidate_text_0058,
            "episode 0058 canonical messages or privacy boundary mismatch")
    require(raw_exit_code_contradictions(raw_0058) == [],
            "episode 0058 raw exit-code classification contradicts sealed output")
    registry_0058 = entry_0058.get("toolRegistryProvenance", {})
    require(registry_0058.get("runtimeCombinedFingerprint") == runtime_fingerprint_0058 and
            registry_0058.get("metadataCombinedFingerprint") == metadata_fingerprint_0058 and
            registry_0058.get("handoffCombinedFingerprint") == metadata_fingerprint_0058 and
            registry_0058.get("runtimeMetadataAndHandoffValuesAgree") is False and
            registry_0058.get("valuesPreservedWithoutNormalization") is True and
            registry_0058.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW" and
            entry_0058.get("knownIssues", [None])[0] == exact_registry_warning_0058,
            "episode 0058 registry warning was normalized, dropped, or misclassified")
    generation_0058 = [
        event for event in raw_0058.get("rawObservableEvents", [])
        if event.get("summary") == "generatedCompilationRed"
    ]
    require(len(generation_0058) == 2 and
            "run --generate" in generation_0058[0].get("arguments", {}).get("command", "") and
            "Generated class skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyEvaluator.java"
            in str(generation_0058[1].get("result")) and
            "cannot find symbol" in str(generation_0058[1].get("result")) and
            generation_0058[1].get("exitCode") == 1,
            "episode 0058 generation boundary or compilation RED mismatch")
    require(raw_0058.get("parentEpisodeId") ==
            "0057-policy-decision-immutable-distinct-effect" and
            raw_0058.get("continuationId") == "kms-key-policy-identity" and
            entry_0058.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
                "0053-policy-evaluation-id-canonical-base64url",
                "0054-policy-operation-effect-closed-vocabulary",
                "0055-policy-rule-typed-immutable",
                "0056-policy-snapshot-bounded-immutable",
                "0057-policy-decision-immutable-distinct-effect",
            ], "episode 0058 partition family mismatch")
    require(verification_0058.get("scope", {}).get("base") ==
            "7c7d84134eeb6a5f603b984451c7fbb228771c71" and
            verification_0058.get("scope", {}).get("final") ==
            "e2e543bfbf9d8e57268d6dbe3a45dde9a47aa3f4" and
            verification_0058.get("scope", {}).get("directChild") is True and
            len(verification_0058.get("scope", {}).get("changedPaths", [])) == 3,
            "episode 0058 exact three-file direct-child scope mismatch")
    source_trace_0058 = entry_0058.get("sealedTraceArtifacts", {})
    resolved_source_0058 = {
        name: trace_ref(source_trace_0058.get(name, {}), "episode 0058 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0058.values()):
        source_seal_0058 = load(resolved_source_0058["seal"])
        source_metadata_0058 = load(resolved_source_0058["metadata"])
        require(source_seal_0058.get("complete") is True and
                source_seal_0058.get("exitCode") == 0 and
                source_seal_0058.get("eventCount") == 391 and
                source_seal_0058.get("initialGit", {}).get("head") ==
                "7c7d84134eeb6a5f603b984451c7fbb228771c71" and
                source_seal_0058.get("finalGit", {}).get("head") ==
                "e2e543bfbf9d8e57268d6dbe3a45dde9a47aa3f4",
                "episode 0058 source trace is incomplete, failed, or moved")
        require(source_metadata_0058.get("agent") == "spec-driven" and
                source_metadata_0058.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0058.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0058.get("toolRegistryFingerprint") == metadata_fingerprint_0058,
                "episode 0058 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0058["events"], source_seal_0058,
                          "episode 0058 source")
        require(audit_event_pairs(resolved_source_0058["events"],
                                  "episode 0058 source") == (72, 72, 72),
                "episode 0058 source tool proof is not 72/72/72")
        require(runtime_tool_registry_fingerprint(resolved_source_0058["events"],
                                                  "episode 0058 source") ==
                runtime_fingerprint_0058,
                "episode 0058 source runtime registry fingerprint mismatch")

    curator_decision_0058 = entry_0058.get("curatorDecision", {})
    independent_0058 = entry_0058.get("independentCuration", {})
    promotion_ref_0058 = entry_0058.get("promotionEvidence", {})
    local_ref({"path": independent_0058.get("reviewPath"),
               "sha256": independent_0058.get("reviewSha256"),
               "byteSize": independent_0058.get("reviewByteSize")},
              "episode 0058 independent approval")
    local_ref(promotion_ref_0058, "episode 0058 promotion evidence")
    require(curator_decision_0058.get("approvalId") == "approval0058" and
            curator_decision_0058.get("status") == "APPROVED" and
            curator_decision_0058.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0058.get("traceId") == expected_curator_trace_0058 and
            curator_decision_0058.get("reviewedRepositoryHead") ==
            "241ff693b9f2d737d14ddcdf9fe649c9b71a7e69" and
            curator_decision_0058.get("reviewedRepositoryTree") ==
            "06265487c42349559a563d268508a0ce09e105d5" and
            curator_decision_0058.get("reviewedRawSha256") == expected_raw_hash_0058 and
            curator_decision_0058.get("reviewedSftSha256") == expected_candidate_hash_0058 and
            curator_decision_0058.get("reviewedMessagesSha256") == expected_messages_hash_0058 and
            curator_decision_0058.get("curatorEventsSha256") == expected_curator_events_0058 and
            curator_decision_0058.get("curatorMetadataSha256") == expected_curator_metadata_0058 and
            curator_decision_0058.get("curatorSealSha256") == expected_curator_seal_0058 and
            independent_0058.get("reviewSha256") == expected_review_hash_0058 and
            independent_0058.get("reviewedArtifactSha256") == expected_candidate_hash_0058 and
            promotion_ref_0058.get("sha256") == expected_promotion_hash_0058,
            "episode 0058 manifest curator decision or overlay binding is incomplete")

    require(review_0058.get("approvalId") == "approval0058" and
            review_0058.get("decision") == "CURATED_SFT" and
            review_0058.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0058.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0058.get("derivedSftStatus") == "CURATED_SFT" and
            review_0058.get("sftEligibility") == "APPROVED" and
            review_0058.get("promotionBlocked") is False and
            review_0058.get("coPartitionWith") == entry_0058.get("coPartitionWith") and
            review_0058.get("blockingFindings") == [] and
            review_0058.get("approvedExport", {}).get("sha256") == expected_candidate_hash_0058 and
            review_0058.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0058.get("replayValidation", {}).get("status") == "PASS" and
            review_0058.get("replayValidation", {}).get("fullResult") == "PASS_44_OF_44" and
            review_0058.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0058 independent review status, export, replay, partition, or outputs mismatch")
    review_registry_0058 = review_0058.get("toolRegistryProvenance", {})
    require(review_registry_0058.get("runtimeCombinedFingerprint") == runtime_fingerprint_0058 and
            review_registry_0058.get("metadataCombinedFingerprint") == metadata_fingerprint_0058 and
            review_registry_0058.get("handoffCombinedFingerprint") == metadata_fingerprint_0058 and
            review_registry_0058.get("runtimeMetadataAndHandoffValuesAgree") is False and
            review_registry_0058.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0058.get("exactFinding") == exact_registry_warning_0058,
            "episode 0058 review normalized or dropped the exact registry warning")
    for reviewed_ref_0058 in review_0058.get("reviewedArtifacts", []):
        if reviewed_ref_0058.get("unchanged") is True:
            local_ref(reviewed_ref_0058, "episode 0058 reviewed artifact")

    curator_trace_0058 = review_0058.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0058 = {
        name: trace_ref(curator_trace_0058.get(name, {}), "episode 0058 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    require(review_0058.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0058 and
            curator_trace_0058.get("events", {}).get("sha256") == expected_curator_events_0058 and
            curator_trace_0058.get("metadata", {}).get("sha256") == expected_curator_metadata_0058 and
            curator_trace_0058.get("seal", {}).get("sha256") == expected_curator_seal_0058 and
            curator_trace_0058.get("eventCount") == 172 and
            curator_trace_0058.get("finalEventHash") ==
            "8a8565559d4c44714b1105d8f751649d5f74df18dd778690751882da5c16dd79",
            "episode 0058 curator trace binding mismatch")
    if args.sealed_traces and all(resolved_curator_0058.values()):
        curator_seal_0058 = load(resolved_curator_0058["seal"])
        curator_metadata_0058 = load(resolved_curator_0058["metadata"])
        require(curator_seal_0058.get("complete") is True and
                curator_seal_0058.get("exitCode") == 0 and
                curator_seal_0058.get("changedFiles") == [] and
                curator_seal_0058.get("eventCount") == 172 and
                curator_seal_0058.get("finalEventHash") ==
                "8a8565559d4c44714b1105d8f751649d5f74df18dd778690751882da5c16dd79" and
                curator_seal_0058.get("initialGit", {}).get("head") ==
                "241ff693b9f2d737d14ddcdf9fe649c9b71a7e69" and
                curator_seal_0058.get("finalGit", {}).get("head") ==
                "241ff693b9f2d737d14ddcdf9fe649c9b71a7e69",
                "episode 0058 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0058.get("agent") == "dataset-curator" and
                curator_metadata_0058.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0058.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0058.get("initialGit", {}).get("head") ==
                "241ff693b9f2d737d14ddcdf9fe649c9b71a7e69",
                "episode 0058 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0058["events"], curator_seal_0058,
                          "episode 0058 curator")
        require(audit_event_pairs(resolved_curator_0058["events"],
                                  "episode 0058 curator") == (44, 44, 44),
                "episode 0058 curator tool proof is not 44/44/44")
        curator_events_text_0058 = resolved_curator_0058["events"].read_text(encoding="utf-8")
        for expected_decision_text_0058 in (
            "APPROVED",
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0058,
            expected_candidate_hash_0058,
            expected_messages_hash_0058,
            runtime_fingerprint_0058,
            metadata_fingerprint_0058,
            "PASS_MAVEN_44_TESTS_JAVASPEC_44_OF_44_SELECTED_1_OF_1_FULL_44_OF_44",
            "kms-key-policy-identity",
            "0057-policy-decision-immutable-distinct-effect",
        ):
            require(expected_decision_text_0058 in curator_events_text_0058,
                    f"episode 0058 curator trace lacks decision binding {expected_decision_text_0058}")

    require(promotion_0058.get("approvalId") == "approval0058" and
            promotion_0058.get("status") == "CURATED_SFT" and
            promotion_0058.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0058.get("coPartitionWith") == entry_0058.get("coPartitionWith") and
            promotion_0058.get("promotionBlocked") is False and
            promotion_0058.get("promotedArtifact", {}).get("sha256") == expected_candidate_hash_0058 and
            promotion_0058.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0058.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0058 and
            promotion_0058.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0058 and
            promotion_0058.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") ==
            {"raw": 58, "promoted": 39, "quarantine": 58} and
            promotion_0058.get("persistenceSynchronization", {}).get("status") ==
            "RESOLVED_DURING_PROMOTION" and
            promotion_0058.get("replayValidation", {}).get("status") == "PASS" and
            promotion_0058.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0058 promotion status, hashes, counts, replay, or outputs mismatch")
    promotion_registry_0058 = promotion_0058.get("toolRegistryProvenance", {})
    require(promotion_registry_0058.get("runtimeCombinedFingerprint") == runtime_fingerprint_0058 and
            promotion_registry_0058.get("metadataCombinedFingerprint") == metadata_fingerprint_0058 and
            promotion_registry_0058.get("handoffCombinedFingerprint") == metadata_fingerprint_0058 and
            promotion_registry_0058.get("runtimeMetadataAndHandoffValuesAgree") is False and
            promotion_registry_0058.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0058.get("exactFinding") == exact_registry_warning_0058,
            "episode 0058 promotion normalized or dropped the exact registry warning")
    require(entry_0058.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_id_0058}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0058}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0058}.json").exists(),
            "episode 0058 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0059 records one existing-subject KeyHandle UTF-8 finite-bound behavior.
    # Its reviewed quarantine bytes remain immutable; final status is supplied only by
    # the independent-review and promotion overlays.
    episode_id_0059 = "0059-key-handle-utf8-byte-bound"
    raw_path_0059 = DATASET / f"raw/v2/{episode_id_0059}.json"
    candidate_path_0059 = DATASET / f"curated/quarantine/{episode_id_0059}.messages.json"
    export_path_0059 = DATASET / f"curated/sft/{episode_id_0059}.messages.json"
    review_path_0059 = DATASET / "artifacts/final-curation/0059-independent-review.json"
    promotion_path_0059 = DATASET / f"artifacts/{episode_id_0059}/sft-promotion.json"
    verification_path_0059 = DATASET / f"artifacts/{episode_id_0059}/verification-evidence.json"
    entry_0059 = by_id.get(episode_id_0059, {})
    raw_0059 = raw.get(episode_id_0059, {})
    candidate_0059 = load(candidate_path_0059)
    review_0059 = load(review_path_0059)
    promotion_0059 = load(promotion_path_0059)
    verification_0059 = load(verification_path_0059)
    expected_raw_hash_0059 = "f60a5d1a374d436444cb9341b8022918e73618f5da5961c8f9396d22a66f61da"
    expected_candidate_hash_0059 = "085329d2c2a81cc7dd112b16dcdda3e4e5591493b25cb6777f192c0f89cfd34b"
    expected_messages_hash_0059 = "b9bb023d85ec0245f7c13aaf1803524954a94570855551656534eb651648b377"
    expected_review_hash_0059 = "96fcad09311cad8c34d3196bad73e863655a57db8c2845ad2e3dfdea24555d79"
    expected_promotion_hash_0059 = "72a65070e0c47a0cb90f220bbb9b3c3884f361b6c427aace33046ed484bc8657"
    expected_curator_trace_0059 = "f13524e7-fb5d-45ed-8cc5-ab39087c26bd"
    expected_curator_events_0059 = "01da5296e802c0331e3de4e9936660faa4294052f6cc3debdc4e1abd80b20e77"
    expected_curator_metadata_0059 = "4f1417000a667fcb2e90b57ad962ff5d0a8c425418e69b9b5e02978a1b5962ad"
    expected_curator_seal_0059 = "70b9aa0eea7c0d40d4b4128ba9fc5e4a12643ae795c8d9179580f47a725fd941"
    runtime_fingerprint_0059 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0059 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    exact_registry_warning_0059 = (
        "The sealed process runtime reports combined tool-registry fingerprint "
        f"{runtime_fingerprint_0059}, while immutable trajectory metadata and the "
        f"implementation handoff report combined fingerprint {metadata_fingerprint_0059}; "
        "valuesAgree=false. All exact values are preserved without normalization; this is "
        "a non-blocking provenance warning pending independent curator review."
    )
    require(digest(raw_path_0059) == expected_raw_hash_0059 and
            entry_0059.get("sha256") == expected_raw_hash_0059 and
            entry_0059.get("byteSize") == raw_path_0059.stat().st_size,
            "episode 0059 raw hash/size mismatch")
    require(digest(candidate_path_0059) == expected_candidate_hash_0059 and
            export_path_0059.is_file() and
            digest(export_path_0059) == expected_candidate_hash_0059 and
            export_path_0059.read_bytes() == candidate_path_0059.read_bytes() and
            digest(review_path_0059) == expected_review_hash_0059 and
            review_path_0059.stat().st_size == 13781 and
            digest(promotion_path_0059) == expected_promotion_hash_0059 and
            promotion_path_0059.stat().st_size == 7796 and
            entry_0059.get("derivedSftView", {}).get("sha256") == expected_candidate_hash_0059 and
            entry_0059.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0059.get("promotionBlocked") is False and
            entry_0059.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0059.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0059.get("independentCuratorReviewRequested") is False,
            "episode 0059 export, approval, promotion, or classification mismatch")
    require(len(candidate_0059.get("messages", [])) == 86 and
            candidate_0059.get("derivation", {}).get("selectedToolCalls") == 42 and
            candidate_0059.get("derivation", {}).get("structuredToolPairs") == 42 and
            candidate_0059.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0059,
            "episode 0059 candidate message/pair/hash mismatch")
    canonical_messages_0059 = hashlib.sha256(json.dumps(
        candidate_0059.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    candidate_text_0059 = candidate_path_0059.read_text(encoding="utf-8")
    require(canonical_messages_0059 == expected_messages_hash_0059 and
            "/home/paperboy" not in candidate_text_0059 and
            "/tmp/" not in candidate_text_0059 and
            "[Showing lines " not in candidate_text_0059 and
            "Full output:" not in candidate_text_0059,
            "episode 0059 canonical messages or privacy boundary mismatch")
    require(raw_exit_code_contradictions(raw_0059) == [],
            "episode 0059 raw exit-code classification contradicts sealed output")
    require(raw_0059.get("parentEpisodeId") ==
            "0058-policy-evaluator-deterministic-composition" and
            raw_0059.get("continuationId") == "kms-key-policy-identity" and
            entry_0059.get("coPartitionWith") == [
                "0050-policy-id-canonical-base64url",
                "0051-policy-version-canonical-unsigned-decimal",
                "0052-policy-rule-id-canonical-base64url",
                "0053-policy-evaluation-id-canonical-base64url",
                "0054-policy-operation-effect-closed-vocabulary",
                "0055-policy-rule-typed-immutable",
                "0056-policy-snapshot-bounded-immutable",
                "0057-policy-decision-immutable-distinct-effect",
                "0058-policy-evaluator-deterministic-composition",
            ], "episode 0059 partition family mismatch")
    repository_0059 = verification_0059.get("repository", {})
    require(repository_0059.get("baseCommit") ==
            "61d9c3609abf93f2fb719bdef93902ab1f750804" and
            repository_0059.get("finalCommit") ==
            "68ee16848a66e990950b9e6993b37b9f6e98b6f3" and
            repository_0059.get("directChild") is True and
            repository_0059.get("exactThreePaths") is True and
            len(repository_0059.get("changedPaths", [])) == 3 and
            repository_0059.get("patchSha256") ==
            "cf31b2ee7516dac694254dc851d8bb869c6d3f85d0b8ff93fd34fd71fec74af4",
            "episode 0059 exact three-file direct-child scope mismatch")
    registry_0059 = entry_0059.get("toolRegistryProvenance", {})
    require(registry_0059.get("runtimeCombinedFingerprint") == runtime_fingerprint_0059 and
            registry_0059.get("metadataCombinedFingerprint") == metadata_fingerprint_0059 and
            registry_0059.get("handoffCombinedFingerprint") == metadata_fingerprint_0059 and
            registry_0059.get("runtimeMetadataAndHandoffValuesAgree") is False and
            registry_0059.get("valuesPreservedWithoutNormalization") is True and
            registry_0059.get("disposition") ==
            "NON_BLOCKING_PROVENANCE_WARNING_PRESERVED_AFTER_INDEPENDENT_REVIEW" and
            entry_0059.get("knownIssues", [None])[0] == exact_registry_warning_0059,
            "episode 0059 registry warning was normalized, dropped, or misclassified")

    source_trace_0059 = entry_0059.get("sealedTraceArtifacts", {})
    resolved_source_0059 = {
        name: trace_ref(source_trace_0059.get(name, {}), "episode 0059 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0059.values()):
        source_seal_0059 = load(resolved_source_0059["seal"])
        source_metadata_0059 = load(resolved_source_0059["metadata"])
        require(source_seal_0059.get("complete") is True and
                source_seal_0059.get("exitCode") == 0 and
                source_seal_0059.get("eventCount") == 400 and
                source_seal_0059.get("initialGit", {}).get("head") ==
                "61d9c3609abf93f2fb719bdef93902ab1f750804" and
                source_seal_0059.get("finalGit", {}).get("head") ==
                "68ee16848a66e990950b9e6993b37b9f6e98b6f3",
                "episode 0059 source trace is incomplete, failed, or moved")
        require(source_metadata_0059.get("agent") == "spec-driven" and
                source_metadata_0059.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0059.get("captureMode") == "RAW_EVENT_STREAM" and
                source_metadata_0059.get("toolRegistryFingerprint") == metadata_fingerprint_0059,
                "episode 0059 source metadata provenance mismatch")
        audit_event_chain(resolved_source_0059["events"], source_seal_0059,
                          "episode 0059 source")
        require(audit_event_pairs(resolved_source_0059["events"],
                                  "episode 0059 source") == (65, 65, 65),
                "episode 0059 source tool proof is not 65/65/65")
        require(runtime_tool_registry_fingerprint(resolved_source_0059["events"],
                                                  "episode 0059 source") ==
                runtime_fingerprint_0059,
                "episode 0059 source runtime registry fingerprint mismatch")

    curator_decision_0059 = entry_0059.get("curatorDecision", {})
    independent_0059 = entry_0059.get("independentCuration", {})
    promotion_ref_0059 = entry_0059.get("promotionEvidence", {})
    local_ref({"path": independent_0059.get("reviewPath"),
               "sha256": independent_0059.get("reviewSha256"),
               "byteSize": independent_0059.get("reviewByteSize")},
              "episode 0059 independent approval")
    local_ref(promotion_ref_0059, "episode 0059 promotion evidence")
    require(curator_decision_0059.get("approvalId") == "approval0059" and
            curator_decision_0059.get("status") == "APPROVED" and
            curator_decision_0059.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            curator_decision_0059.get("traceId") == expected_curator_trace_0059 and
            curator_decision_0059.get("reviewedRepositoryHead") ==
            "d4b45a6faa17aedb544dfdab166c64df09afac85" and
            curator_decision_0059.get("reviewedRepositoryTree") ==
            "c68eec8640528197b8197f01e6ba5b2e12204f14" and
            curator_decision_0059.get("reviewedRawSha256") == expected_raw_hash_0059 and
            curator_decision_0059.get("reviewedSftSha256") == expected_candidate_hash_0059 and
            curator_decision_0059.get("reviewedMessagesSha256") == expected_messages_hash_0059 and
            curator_decision_0059.get("curatorEventsSha256") == expected_curator_events_0059 and
            curator_decision_0059.get("curatorMetadataSha256") == expected_curator_metadata_0059 and
            curator_decision_0059.get("curatorSealSha256") == expected_curator_seal_0059 and
            independent_0059.get("reviewSha256") == expected_review_hash_0059 and
            independent_0059.get("reviewedArtifactSha256") == expected_candidate_hash_0059 and
            promotion_ref_0059.get("sha256") == expected_promotion_hash_0059,
            "episode 0059 manifest curator decision or overlay binding is incomplete")
    require(review_0059.get("approvalId") == "approval0059" and
            review_0059.get("decision") == "CURATED_SFT" and
            review_0059.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            review_0059.get("effectiveCurationStatus") == "CURATED_SFT" and
            review_0059.get("sftEligibility") == "APPROVED" and
            review_0059.get("promotionBlocked") is False and
            review_0059.get("coPartitionWith") == entry_0059.get("coPartitionWith") and
            review_0059.get("blockingFindings") == [] and
            review_0059.get("approvedExport", {}).get("sha256") == expected_candidate_hash_0059 and
            review_0059.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0059.get("replayValidation", {}).get("status") == "PASS" and
            review_0059.get("replayValidation", {}).get("selectedResult") == "PASS_1_OF_1" and
            review_0059.get("replayValidation", {}).get("subjectResult") == "PASS_2_OF_2" and
            review_0059.get("replayValidation", {}).get("fullResult") == "PASS_45_OF_45" and
            review_0059.get("exclusions") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0059 independent review status, export, replay, partition, or outputs mismatch")
    review_registry_0059 = review_0059.get("toolRegistryProvenance", {})
    require(review_registry_0059.get("runtimeCombinedFingerprint") == runtime_fingerprint_0059 and
            review_registry_0059.get("metadataCombinedFingerprint") == metadata_fingerprint_0059 and
            review_registry_0059.get("handoffCombinedFingerprint") == metadata_fingerprint_0059 and
            review_registry_0059.get("runtimeMetadataAndHandoffValuesAgree") is False and
            review_registry_0059.get("valuesPreservedWithoutNormalization") is True and
            review_registry_0059.get("exactFinding") == exact_registry_warning_0059,
            "episode 0059 review normalized or dropped the exact registry warning")
    for reviewed_ref_0059 in review_0059.get("reviewedArtifacts", []):
        if reviewed_ref_0059.get("unchanged") is True:
            local_ref(reviewed_ref_0059, "episode 0059 reviewed artifact")

    curator_trace_0059 = review_0059.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0059 = {
        name: trace_ref(curator_trace_0059.get(name, {}), "episode 0059 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    require(review_0059.get("curatorProvenance", {}).get("decisionTraceId") ==
            expected_curator_trace_0059 and
            curator_trace_0059.get("events", {}).get("sha256") == expected_curator_events_0059 and
            curator_trace_0059.get("metadata", {}).get("sha256") == expected_curator_metadata_0059 and
            curator_trace_0059.get("seal", {}).get("sha256") == expected_curator_seal_0059 and
            curator_trace_0059.get("eventCount") == 181 and
            curator_trace_0059.get("finalEventHash") ==
            "bcd56bf5aeb0aa20256b56961d8129d42fc81e7c2d2538c1cf7a5bd5dbda4b75",
            "episode 0059 curator trace binding mismatch")
    if args.sealed_traces and all(resolved_curator_0059.values()):
        curator_seal_0059 = load(resolved_curator_0059["seal"])
        curator_metadata_0059 = load(resolved_curator_0059["metadata"])
        require(curator_seal_0059.get("complete") is True and
                curator_seal_0059.get("exitCode") == 0 and
                curator_seal_0059.get("changedFiles") == [] and
                curator_seal_0059.get("eventCount") == 181 and
                curator_seal_0059.get("finalEventHash") ==
                "bcd56bf5aeb0aa20256b56961d8129d42fc81e7c2d2538c1cf7a5bd5dbda4b75" and
                curator_seal_0059.get("initialGit", {}).get("head") ==
                "d4b45a6faa17aedb544dfdab166c64df09afac85" and
                curator_seal_0059.get("finalGit", {}).get("head") ==
                "d4b45a6faa17aedb544dfdab166c64df09afac85",
                "episode 0059 curator trace is incomplete, failed, mutating, or moved")
        require(curator_metadata_0059.get("agent") == "dataset-curator" and
                curator_metadata_0059.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0059.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0059.get("initialGit", {}).get("head") ==
                "d4b45a6faa17aedb544dfdab166c64df09afac85",
                "episode 0059 curator agent, prompt, capture, or repository provenance mismatch")
        audit_event_chain(resolved_curator_0059["events"], curator_seal_0059,
                          "episode 0059 curator")
        require(audit_event_pairs(resolved_curator_0059["events"],
                                  "episode 0059 curator") == (44, 44, 44),
                "episode 0059 curator tool proof is not 44/44/44")
        curator_events_text_0059 = resolved_curator_0059["events"].read_text(encoding="utf-8")
        for expected_decision_text_0059 in (
            "APPROVED",
            "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_raw_hash_0059,
            expected_candidate_hash_0059,
            expected_messages_hash_0059,
            runtime_fingerprint_0059,
            metadata_fingerprint_0059,
            "temporary-archive replay: Maven module PASS; selected 1/1; subject 2/2; full 45/45",
            "kms-key-policy-identity",
            "0050-0058",
        ):
            require(expected_decision_text_0059 in curator_events_text_0059,
                    f"episode 0059 curator trace lacks decision binding {expected_decision_text_0059}")

    require(promotion_0059.get("approvalId") == "approval0059" and
            promotion_0059.get("status") == "CURATED_SFT" and
            promotion_0059.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0059.get("coPartitionWith") == entry_0059.get("coPartitionWith") and
            promotion_0059.get("promotionBlocked") is False and
            promotion_0059.get("promotedArtifact", {}).get("sha256") == expected_candidate_hash_0059 and
            promotion_0059.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0059.get("independentCuration", {}).get("reviewSha256") ==
            expected_review_hash_0059 and
            promotion_0059.get("independentCuration", {}).get("curatorSealSha256") ==
            expected_curator_seal_0059 and
            promotion_0059.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") ==
            {"raw": 59, "promoted": 40, "quarantine": 59} and
            promotion_0059.get("persistenceSynchronization", {}).get("status") ==
            "RESOLVED_DURING_PROMOTION" and
            promotion_0059.get("replayValidation", {}).get("status") == "PASS" and
            promotion_0059.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0059 promotion status, hashes, counts, replay, or outputs mismatch")
    promotion_registry_0059 = promotion_0059.get("toolRegistryProvenance", {})
    require(promotion_registry_0059.get("runtimeCombinedFingerprint") == runtime_fingerprint_0059 and
            promotion_registry_0059.get("metadataCombinedFingerprint") == metadata_fingerprint_0059 and
            promotion_registry_0059.get("handoffCombinedFingerprint") == metadata_fingerprint_0059 and
            promotion_registry_0059.get("runtimeMetadataAndHandoffValuesAgree") is False and
            promotion_registry_0059.get("valuesPreservedWithoutNormalization") is True and
            promotion_registry_0059.get("exactFinding") == exact_registry_warning_0059,
            "episode 0059 promotion normalized or dropped the exact registry warning")
    require(entry_0059.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            not (DATASET / f"evaluation/{episode_id_0059}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0059}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0059}.json").exists(),
            "episode 0059 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0060 records the canonical PolicyDenialEvent retry with the exact
    # package-level vocabulary design that avoids incident-0006.
    episode_id_0060 = "0060-policy-denial-event-canonical-secret-minimized"
    incident_id_0006 = "incident-0006-javaspec-nested-enum-return-type-support"
    entry_0060 = by_id.get(episode_id_0060, {})
    incident_entry_0006 = by_id.get(incident_id_0006, {})
    raw_0060_path = DATASET / f"raw/v2/{episode_id_0060}.json"
    candidate_0060_path = DATASET / f"curated/quarantine/{episode_id_0060}.messages.json"
    export_0060_path = DATASET / f"curated/sft/{episode_id_0060}.messages.json"
    incident_0006_path = DATASET / f"incidents/{incident_id_0006}.json"
    correction_overlay_0060_path = DATASET / f"artifacts/{episode_id_0060}/curator-correction-overlay.json"
    approval_0060_path = DATASET / "artifacts/final-curation/0060-independent-rereview-approval.json"
    promotion_0060_path = DATASET / f"artifacts/{episode_id_0060}/sft-promotion.json"
    trace_validation_0060_path = DATASET / f"artifacts/{episode_id_0060}/trace-validation.json"
    verification_0060_path = DATASET / f"artifacts/{episode_id_0060}/verification-evidence.json"
    expected_raw_hash_0060 = "3dad9d95f2624d03ed703f86ed873d30c9e67bb6ef4741b8d627f05c209a1b4b"
    expected_candidate_hash_0060 = "f18de8d3599070418473cb5096fee42e6f77a058f311522fa1f047b659fb9a05"
    expected_messages_hash_0060 = "ce6f1fd8cd1cf552037c938a0635741f999d7e6dbbdbccc320f9513e37bbfe49"
    expected_incident_hash_0006 = "f2497835292f07115b4ead40b84fc35c391badd8448239a4701bb19db2293a8c"
    expected_overlay_hash_0060 = "290e4baf17be9bb3fa7c3404f8f851d122fc670f0d52734a614688b61e0bd59e"
    expected_approval_hash_0060 = "85e523cc4d3f65f94ec224505a454dadf03a875229dee3962da019ecbf4c26f4"
    expected_promotion_hash_0060 = "3986c47e553fdb4a3aa58515a938ab886ec066ba241724ab52f300ca72675223"
    runtime_fingerprint_0060 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0060 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    defect_retry_family_0060 = "policy-denial-event-nested-return-type-defect-retry"
    expected_partition_0060 = [
        incident_id_0006,
        "0050-policy-id-canonical-base64url",
        "0051-policy-version-canonical-unsigned-decimal",
        "0052-policy-rule-id-canonical-base64url",
        "0053-policy-evaluation-id-canonical-base64url",
        "0054-policy-operation-effect-closed-vocabulary",
        "0055-policy-rule-typed-immutable",
        "0056-policy-snapshot-bounded-immutable",
        "0057-policy-decision-immutable-distinct-effect",
        "0058-policy-evaluator-deterministic-composition",
        "0059-key-handle-utf8-byte-bound",
    ]
    expected_incident_partition_0006 = expected_partition_0060[1:] + [episode_id_0060]
    raw_0060 = load(raw_0060_path)
    candidate_0060 = load(candidate_0060_path)
    incident_0006 = load(incident_0006_path)
    correction_overlay_0060 = load(correction_overlay_0060_path)
    approval_0060 = load(approval_0060_path)
    promotion_0060 = load(promotion_0060_path)
    trace_validation_0060 = load(trace_validation_0060_path)
    verification_0060 = load(verification_0060_path)
    require(digest(raw_0060_path) == expected_raw_hash_0060 and
            entry_0060.get("sha256") == expected_raw_hash_0060 and
            digest(candidate_0060_path) == expected_candidate_hash_0060 and
            entry_0060.get("derivedSftView", {}).get("sha256") == expected_candidate_hash_0060 and
            export_0060_path.is_file() and digest(export_0060_path) == expected_candidate_hash_0060 and
            export_0060_path.read_bytes() == candidate_0060_path.read_bytes() and
            digest(incident_0006_path) == expected_incident_hash_0006 and
            incident_entry_0006.get("sha256") == expected_incident_hash_0006 and
            digest(correction_overlay_0060_path) == expected_overlay_hash_0060 and
            digest(approval_0060_path) == expected_approval_hash_0060 and
            approval_0060_path.stat().st_size == 15689 and
            digest(promotion_0060_path) == expected_promotion_hash_0060 and
            promotion_0060_path.stat().st_size == 8595,
            "episode 0060 raw, quarantine/export, incident, correction, approval, or promotion hash mismatch")
    require(raw_0060.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0060.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0060.get("provenance", {}).get("promptVersion") == "bdd-java-spec-driven-v9" and
            raw_0060.get("provenance", {}).get("initialCommit") ==
            "1feaf901240b203930415df777caf34972909938" and
            raw_0060.get("provenance", {}).get("finalCommit") ==
            "b84aa6f3ea28ba0dae491df69879f28e85e36e1c",
            "episode 0060 capture, agent, prompt, or repository provenance mismatch")
    require(candidate_0060.get("curationStatus") == "QUARANTINED" and
            candidate_0060.get("quarantine", {}).get("promotionBlocked") is True and
            candidate_0060.get("derivation", {}).get("selectedToolCalls") == 53 and
            candidate_0060.get("derivation", {}).get("structuredToolPairs") == 53 and
            candidate_0060.get("derivation", {}).get("messageCount") == 104 and
            candidate_0060.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_messages_hash_0060 and has_sft_tool_structure(candidate_0060),
            "episode 0060 quarantine structure, counts, chronology, or messages hash mismatch")
    candidate_messages_text_0060 = json.dumps(candidate_0060.get("messages", []), ensure_ascii=False)
    require(not re.search(r"/(?:home|tmp|Users)/", candidate_messages_text_0060) and
            "Full output:" not in candidate_messages_text_0060 and
            "[Showing lines" not in candidate_messages_text_0060 and
            "Output truncated" not in candidate_messages_text_0060,
            "episode 0060 candidate retained a private path or harness trailer")
    checks_0060 = trace_validation_0060.get("checks", {})
    require(checks_0060.get("eventCount") == 421 and
            checks_0060.get("assistantToolCalls") == 75 and
            checks_0060.get("toolExecutionStarts") == 75 and
            checks_0060.get("toolExecutionEnds") == 75 and
            checks_0060.get("hashChainValid") is True and
            checks_0060.get("productionCreationMode") == "JAVASPEC_RUN_GENERATE" and
            checks_0060.get("generationToolCallId") ==
            "call_fizRKcLwZAjFfg04mdvKSArp|fc_04fb19549a4584ec016a58edf5be788191ae37887408506473" and
            checks_0060.get("generationOutputLine") ==
            "Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyDenialEvent.java" and
            checks_0060.get("baselineGreen45Of45") is True and
            checks_0060.get("fullDomainGreen46Of46") is True and
            checks_0060.get("mavenModuleGreen46") is True and
            checks_0060.get("fullReactorGreen") is True and
            checks_0060.get("packageLevelVocabularyAvoidsIncident0006") is True and
            checks_0060.get("generatedSupportImportsPackageLevelTypes") is True and
            checks_0060.get("eventInvariantsVerified") is True and
            checks_0060.get("secrecyReflectionVerified") is True and
            checks_0060.get("exactFivePaths") is True and
            checks_0060.get("derivedMessagesCanonicalSha256") == expected_messages_hash_0060 and
            checks_0060.get("derivedCandidateSha256") == expected_candidate_hash_0060,
            "episode 0060 trace boundary, RED/GREEN, incident avoidance, invariants, scope, or derivation proof mismatch")
    require(verification_0060.get("newSubjectBoundary", {}).get("productionCreationMode") ==
            "JAVASPEC_RUN_GENERATE" and
            verification_0060.get("repository", {}).get("exactFivePaths") is True and
            verification_0060.get("repository", {}).get("patchSha256") ==
            "7014fceaac9b801627a21ef454c8ecacf0c429e3e5b22abfd97a03dc21f178ea" and
            verification_0060.get("toolRegistryProvenance", {}).get("runtimeFingerprint") ==
            runtime_fingerprint_0060 and
            verification_0060.get("toolRegistryProvenance", {}).get("metadataFingerprint") ==
            metadata_fingerprint_0060 and
            verification_0060.get("toolRegistryProvenance", {}).get("handoffFingerprint") ==
            metadata_fingerprint_0060 and
            verification_0060.get("toolRegistryProvenance", {}).get("valuesAgree") is False,
            "episode 0060 verification scope, patch, generation, or registry warning mismatch")
    require(entry_0060.get("parentEpisodeId") == "0059-key-handle-utf8-byte-bound" and
            entry_0060.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0060.get("coPartitionWith") == expected_partition_0060 and
            entry_0060.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0060.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0060.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0060.get("derivedSftView", {}).get("path") ==
            f"docs/dataset/curated/sft/{episode_id_0060}.messages.json" and
            entry_0060.get("derivedSftView", {}).get("reviewedArtifactSha256") ==
            expected_candidate_hash_0060 and
            entry_0060.get("promotionBlocked") is False and
            entry_0060.get("curatorRereviewRequired") is False and
            entry_0060.get("independentCuratorReviewRequested") is False and
            entry_0060.get("curatorDecision", {}).get("status") == "APPROVED" and
            entry_0060.get("curatorDecision", {}).get("decision") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            entry_0060.get("curatorDecision", {}).get("traceId") ==
            "785705ac-b954-4546-8d94-ad9f31fbd374" and
            entry_0060.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0060.get("defectRetryFamily") == {
                "familyId": defect_retry_family_0060,
                "role": "CORRECTED_BEHAVIOR_RETRY",
                "coMember": incident_id_0006,
                "splitAcrossPartitionsAllowed": False,
            } and
            entry_0060.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0060 parent, partition correction, promotion, curator approval, or outputs mismatch")
    trace_0060 = entry_0060.get("sealedTraceArtifacts", {})
    resolved_0060 = {
        name: trace_ref(trace_0060.get(name, {}), "episode 0060", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    require(trace_0060.get("events", {}).get("sha256") ==
            "e4352aa0102018a7eb157fdb06e0e9e2f6062fc2e1f99517c3f114f3b26d9ad5" and
            trace_0060.get("metadata", {}).get("sha256") ==
            "bf817c3c4ea721df1611221c731293407c83becb8fc98cdb1357dbcdcbb4710d" and
            trace_0060.get("seal", {}).get("sha256") ==
            "a9c9b4bdd3871634c1a1a46c06e5a6423d257446b8957528f13010693f2a441d",
            "episode 0060 sealed trace digest mismatch")
    if args.sealed_traces and all(resolved_0060.values()):
        seal_0060 = load(resolved_0060["seal"])
        metadata_0060 = load(resolved_0060["metadata"])
        require(seal_0060.get("complete") is True and seal_0060.get("exitCode") == 0 and
                seal_0060.get("eventCount") == 421 and
                seal_0060.get("initialGit", {}).get("head") ==
                "1feaf901240b203930415df777caf34972909938" and
                seal_0060.get("finalGit", {}).get("head") ==
                "b84aa6f3ea28ba0dae491df69879f28e85e36e1c" and
                metadata_0060.get("agent") == "spec-driven" and
                metadata_0060.get("promptVersion") == "bdd-java-spec-driven-v9",
                "episode 0060 sealed process, repository interval, agent, or prompt mismatch")
        audit_event_chain(resolved_0060["events"], seal_0060, "episode 0060")
        require(audit_event_pairs(resolved_0060["events"], "episode 0060") == (75, 75, 75),
                "episode 0060 tool proof is not 75/75/75")
        require(runtime_tool_registry_fingerprint(resolved_0060["events"], "episode 0060") ==
                runtime_fingerprint_0060 and
                metadata_0060.get("toolRegistryFingerprint") == metadata_fingerprint_0060,
                "episode 0060 runtime/metadata registry fingerprints were normalized or lost")
        events_text_0060 = resolved_0060["events"].read_text(encoding="utf-8")
        for expected_text_0060 in (
            "Generated specification: src/test/java/spec/com/magrathea/trustengine/kms/policy/PolicyDenialEventSpec.java",
            "No production class was generated.",
            "Dry-run found pending generation/update work; no files were written.",
            "Generated record skeleton: src/main/java/com/magrathea/trustengine/kms/policy/PolicyDenialEvent.java",
            "import com.magrathea.trustengine.kms.policy.PolicyAuditEventType;",
            "import com.magrathea.trustengine.kms.policy.PolicyDenialOutcome;",
            "Examples: 46 total, 46 passed, 0 failed, 0 broken, 0 skipped, 0 pending.",
            "FINAL_COMMIT=b84aa6f3ea28ba0dae491df69879f28e85e36e1c",
        ):
            require(expected_text_0060 in events_text_0060,
                    f"episode 0060 sealed trace lacks exact evidence {expected_text_0060}")

    local_ref(entry_0060.get("partitionCorrection", {}), "episode 0060 partition correction")
    local_ref(incident_entry_0006.get("partitionCorrection", {}), "incident-0006 partition correction")
    require(entry_0060.get("partitionCorrection", {}).get("sha256") == expected_overlay_hash_0060 and
            incident_entry_0006.get("partitionCorrection", {}).get("sha256") == expected_overlay_hash_0060 and
            incident_entry_0006.get("partitionFamily") == "kms-key-policy-identity" and
            incident_entry_0006.get("coPartitionWith") == expected_incident_partition_0006 and
            incident_entry_0006.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            incident_entry_0006.get("defectRetryFamily") == {
                "familyId": defect_retry_family_0060,
                "role": "FRAMEWORK_STOP_INITIAL_ATTEMPT",
                "coMember": episode_id_0060,
                "splitAcrossPartitionsAllowed": False,
            } and
            incident_entry_0006.get("independentCurationRelationship", {}).get("trainingEligibility") is False and
            incident_entry_0006.get("independentCurationRelationship", {}).get("incidentPromotionAuthorized") is False and
            incident_entry_0006.get("independentCurationRelationship", {}).get("episode0060PromotionAuthorized") is True and
            incident_entry_0006.get("independentCurationRelationship", {}).get("decisionTraceId") ==
            "785705ac-b954-4546-8d94-ad9f31fbd374" and
            incident_entry_0006.get("priorIndependentCurationRelationships", [{}])[0].get("decisionTraceId") ==
            "6bf2e8de-b278-478e-9757-978a403387c8",
            "incident-0006 partition assignment, preserved rejection, or defect/retry binding mismatch")
    require(incident_0006.get("admission", {}).get("trainingEligibility") is False and
            incident_0006.get("admission", {}).get("curationStatus") == "FRAMEWORK_FAILURE" and
            incident_0006.get("derivedOutputs") == {
                "numberedBehaviorEpisode": "NOT_EMITTED",
                "sft": "NOT_EMITTED",
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            }, "incident-0006 historical non-training disposition changed")
    require(correction_overlay_0060.get("status") == "CORRECTED_PENDING_REREVIEW" and
            correction_overlay_0060.get("curatorDecision", {}).get("curatorStatus") == "QUALITY_REJECTED" and
            correction_overlay_0060.get("curatorDecision", {}).get("decision") ==
            "SFT_PARTITION_CORRECTION_REQUIRED" and
            correction_overlay_0060.get("curatorDecision", {}).get("promotionAuthorized") is False and
            correction_overlay_0060.get("partitionCorrection", {}).get("partitionFamily") ==
            "kms-key-policy-identity" and
            correction_overlay_0060.get("partitionCorrection", {}).get("requiredCoPartitioning") ==
            [incident_id_0006] + expected_incident_partition_0006 and
            correction_overlay_0060.get("partitionCorrection", {}).get(
                "incidentEffectiveAssignment", {}).get("coPartitionWith") == expected_incident_partition_0006 and
            correction_overlay_0060.get("partitionCorrection", {}).get(
                "episodeEffectiveAssignment", {}).get("coPartitionWith") == expected_partition_0060 and
            correction_overlay_0060.get("defectRetryFamily", {}).get("familyId") == defect_retry_family_0060 and
            correction_overlay_0060.get("defectRetryFamily", {}).get("splitAcrossPartitionsAllowed") is False and
            correction_overlay_0060.get("effectiveStatus", {}).get("derivedSftViewStatus") == "QUARANTINED" and
            correction_overlay_0060.get("effectiveStatus", {}).get("promotionBlocked") is True and
            correction_overlay_0060.get("effectiveStatus", {}).get("curatorRereviewRequired") is True and
            correction_overlay_0060.get("freshRereviewHandoff", {}).get("status") ==
            "PENDING_FRESH_INDEPENDENT_REVIEW" and
            correction_overlay_0060.get("freshRereviewHandoff", {}).get("prohibitedOutputs") ==
            ["PROMOTION", "RL", "PREFERENCE", "EVALUATION"],
            "episode 0060 correction overlay status, partition, block, or rereview handoff mismatch")
    for ref_name_0060 in ("rawEpisode", "quarantinedSft", "incidentRecord", "implementationPatch"):
        local_ref(correction_overlay_0060.get("immutableSources", {}).get(ref_name_0060, {}),
                  f"episode 0060 correction {ref_name_0060}")
    overlay_registry_0060 = correction_overlay_0060.get("toolRegistryProvenance", {})
    manifest_registry_0060 = entry_0060.get("toolRegistryProvenance", {})
    require(overlay_registry_0060.get("runtimeCombinedFingerprint") == runtime_fingerprint_0060 and
            overlay_registry_0060.get("metadataCombinedFingerprint") == metadata_fingerprint_0060 and
            overlay_registry_0060.get("handoffCombinedFingerprint") == metadata_fingerprint_0060 and
            overlay_registry_0060.get("valuesAgree") is False and
            overlay_registry_0060.get("valuesPreservedWithoutNormalization") is True and
            manifest_registry_0060.get("runtimeCombinedFingerprint") == runtime_fingerprint_0060 and
            manifest_registry_0060.get("metadataCombinedFingerprint") == metadata_fingerprint_0060 and
            manifest_registry_0060.get("handoffCombinedFingerprint") == metadata_fingerprint_0060 and
            manifest_registry_0060.get("runtimeMetadataAndHandoffValuesAgree") is False and
            manifest_registry_0060.get("valuesPreservedWithoutNormalization") is True,
            "episode 0060 correction normalized or dropped the exact registry warning")
    curator_trace_0060 = correction_overlay_0060.get("curatorDecision", {}).get("sealedTrace", {})
    resolved_curator_0060 = {
        name: trace_ref(curator_trace_0060.get(name, {}), "episode 0060 partition curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0060.values()):
        curator_seal_0060 = load(resolved_curator_0060["seal"])
        curator_metadata_0060 = load(resolved_curator_0060["metadata"])
        require(curator_seal_0060.get("complete") is True and curator_seal_0060.get("exitCode") == 0 and
                curator_seal_0060.get("eventCount") == 253 and
                curator_metadata_0060.get("agent") == "dataset-curator" and
                curator_metadata_0060.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0060.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0060 partition curator trace provenance mismatch")
        audit_event_chain(resolved_curator_0060["events"], curator_seal_0060,
                          "episode 0060 partition curator")
        require(audit_event_pairs(resolved_curator_0060["events"],
                                  "episode 0060 partition curator") == (56, 56, 56),
                "episode 0060 partition curator tool proof is not 56/56/56")
    approval_provenance_0060 = approval_0060.get("curatorProvenance", {})
    require(approval_0060.get("decision") == "CURATED_SFT" and
            approval_0060.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            approval_0060.get("effectiveCurationStatus") == "CURATED_SFT" and
            approval_0060.get("promotionBlocked") is False and
            approval_0060.get("curatorRereviewRequired") is False and
            approval_0060.get("coPartitionWith") == expected_partition_0060 and
            approval_provenance_0060.get("curatorStatus") == "APPROVED" and
            approval_provenance_0060.get("decision") == "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            approval_provenance_0060.get("decisionTraceId") ==
            "785705ac-b954-4546-8d94-ad9f31fbd374" and
            approval_0060.get("approvedExport", {}).get("sha256") == expected_candidate_hash_0060 and
            approval_0060.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            approval_0060.get("partitionCorrectionBinding", {}).get("correctionOverlaySha256") ==
            expected_overlay_hash_0060 and
            approval_0060.get("partitionCorrectionBinding", {}).get("incidentSha256") ==
            expected_incident_hash_0006 and
            approval_0060.get("partitionCorrectionBinding", {}).get("defectRetryFamilyId") ==
            defect_retry_family_0060 and
            approval_0060.get("partitionCorrectionBinding", {}).get("splitAcrossPartitionsAllowed") is False,
            "episode 0060 fresh rereview approval status, candidate, correction, or partition binding mismatch")
    approval_registry_0060 = approval_0060.get("toolRegistryProvenance", {})
    require(approval_registry_0060.get("runtimeCombinedFingerprint") == runtime_fingerprint_0060 and
            approval_registry_0060.get("metadataCombinedFingerprint") == metadata_fingerprint_0060 and
            approval_registry_0060.get("handoffCombinedFingerprint") == metadata_fingerprint_0060 and
            approval_registry_0060.get("valuesAgree") is False and
            approval_registry_0060.get("valuesPreservedWithoutNormalization") is True,
            "episode 0060 approval normalized or dropped the registry warning")
    for ref_0060 in approval_0060.get("reviewedArtifacts", []):
        local_ref(ref_0060, "episode 0060 rereviewed artifact")
    require(promotion_0060.get("status") == "CURATED_SFT" and
            promotion_0060.get("correctionStatus") == "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            promotion_0060.get("promotionBlocked") is False and
            promotion_0060.get("curatorRereviewRequired") is False and
            promotion_0060.get("coPartitionWith") == expected_partition_0060 and
            promotion_0060.get("reviewedArtifact", {}).get("sha256") == expected_candidate_hash_0060 and
            promotion_0060.get("promotedArtifact", {}).get("sha256") == expected_candidate_hash_0060 and
            promotion_0060.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0060.get("independentCuration", {}).get("reviewSha256") ==
            expected_approval_hash_0060 and
            promotion_0060.get("correctionBinding", {}).get("correctionOverlaySha256") ==
            expected_overlay_hash_0060 and
            promotion_0060.get("correctionBinding", {}).get("incidentSha256") ==
            expected_incident_hash_0006 and
            promotion_0060.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") ==
            {"raw": 60, "promoted": 41, "quarantine": 60} and
            promotion_0060.get("outputs") ==
            {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0060 promotion status, hashes, partition correction, counts, or outputs mismatch")
    promotion_registry_0060 = promotion_0060.get("toolRegistryProvenance", {})
    require(promotion_registry_0060.get("runtimeCombinedFingerprint") == runtime_fingerprint_0060 and
            promotion_registry_0060.get("metadataCombinedFingerprint") == metadata_fingerprint_0060 and
            promotion_registry_0060.get("handoffCombinedFingerprint") == metadata_fingerprint_0060 and
            promotion_registry_0060.get("valuesAgree") is False and
            promotion_registry_0060.get("valuesPreservedWithoutNormalization") is True,
            "episode 0060 promotion normalized or dropped the registry warning")
    local_ref(entry_0060.get("promotionEvidence", {}), "episode 0060 promotion overlay")
    local_ref({"path": entry_0060.get("independentCuration", {}).get("reviewPath"),
               "sha256": entry_0060.get("independentCuration", {}).get("reviewSha256"),
               "byteSize": entry_0060.get("independentCuration", {}).get("reviewByteSize")},
              "episode 0060 fresh rereview approval")
    fresh_curator_trace_0060 = approval_provenance_0060.get("sealedTrace", {})
    resolved_fresh_curator_0060 = {
        name: trace_ref(fresh_curator_trace_0060.get(name, {}),
                        "episode 0060 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0060.values()):
        fresh_seal_0060 = load(resolved_fresh_curator_0060["seal"])
        fresh_metadata_0060 = load(resolved_fresh_curator_0060["metadata"])
        require(fresh_seal_0060.get("complete") is True and fresh_seal_0060.get("exitCode") == 0 and
                fresh_seal_0060.get("eventCount") == 193 and
                fresh_seal_0060.get("initialGit", {}).get("head") ==
                "680d92010857da96dcf77663052751e56659b43c" and
                fresh_seal_0060.get("finalGit", {}).get("head") ==
                "680d92010857da96dcf77663052751e56659b43c" and
                fresh_metadata_0060.get("agent") == "dataset-curator" and
                fresh_metadata_0060.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                fresh_metadata_0060.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0060 fresh curator trace provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0060["events"], fresh_seal_0060,
                          "episode 0060 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0060["events"],
                                  "episode 0060 fresh curator") == (39, 39, 39),
                "episode 0060 fresh curator tool proof is not 39/39/39")
    require(not (DATASET / f"evaluation/{episode_id_0060}.json").exists() and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0060}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0060}.json").exists(),
            "episode 0060 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0061 retains two immutable quarantine views with different roles:
    # the original curator-rejected candidate and one separately named reduced
    # correction candidate. Both nonapprovals and both corrections remain append-only;
    # a third fresh independent rereview authorizes only byte-identical SFT promotion.
    episode_id_0061 = "0061-policy-denial-event-strict-malformed-utf16-rejection"
    raw_path_0061 = DATASET / f"raw/v2/{episode_id_0061}.json"
    original_candidate_path_0061 = DATASET / f"curated/quarantine/{episode_id_0061}.messages.json"
    reduced_candidate_path_0061 = reduced_0061_quarantine
    prior_review_path_0061 = DATASET / "artifacts/final-curation/0061-independent-review.json"
    first_overlay_path_0061 = DATASET / f"artifacts/{episode_id_0061}/curator-correction-overlay.json"
    second_review_path_0061 = DATASET / "artifacts/final-curation/0061-independent-rereview-nonapproval.json"
    second_overlay_path_0061 = DATASET / f"artifacts/{episode_id_0061}/curator-second-correction-overlay.json"
    third_review_path_0061 = DATASET / "artifacts/final-curation/0061-independent-third-rereview-approval.json"
    promotion_path_0061 = DATASET / f"artifacts/{episode_id_0061}/sft-promotion.json"
    promoted_path_0061 = DATASET / f"curated/sft/{episode_id_0061}.messages.json"
    expected_hashes_0061 = {
        "raw": "8faf1d90a0ece2c67663d72329d18c66ab2164085b363a821372efcedc08cadb",
        "originalCandidate": "37a3ae0ee11384da535343bcb6fff6885de2a942f42c633ec65da6c227712791",
        "reducedCandidate": "5a0d43e66f78834ad848daddb0b20aed1f9ad126f954ee85a4c4a03864a06a84",
        "priorReview": "79aab714541b8cc801750b8282234f2b24fad99112f2a05d39d8f13791d50137",
        "firstOverlay": "955c266c639cabaaa830d79514e175032ae033a5b37f143e053c2ba1d07092ee",
        "secondReview": "d0475c0ab875cd0e10fef43cec1b09defddd7f76db4823e3feb829cb0bbdca9b",
        "secondOverlay": "2cdbfbd283a9993cf9727fbff111c96f618a758dc5cad180a830b7f5c343f6bf",
        "implementationPatch": "a1415deb3fd58630f563f9f431cde3b038da71f3abac088cece89bb0eaccdb3a",
        "thirdReview": "e4c501cdb5a633f803f6be5177f3e88efbec4d5a28ed222ef1597c54912c3ebf",
        "promotion": "48e9c0e7a8aab4183f129c7ecaeef475c533a3eed4a393df047b98936b283b19",
        "messagesCanonical": "3982200fba76f25915b1f42eec0df3bcbb9a44f719b27de04ea6ba48d4e94702",
    }
    for label_0061, path_0061 in (
        ("raw", raw_path_0061),
        ("originalCandidate", original_candidate_path_0061),
        ("reducedCandidate", reduced_candidate_path_0061),
        ("priorReview", prior_review_path_0061),
        ("firstOverlay", first_overlay_path_0061),
        ("secondReview", second_review_path_0061),
        ("secondOverlay", second_overlay_path_0061),
        ("thirdReview", third_review_path_0061),
        ("promotion", promotion_path_0061),
    ):
        require(path_0061.is_file(), f"episode 0061 missing {label_0061} artifact")
        if path_0061.is_file():
            require(digest(path_0061) == expected_hashes_0061[label_0061],
                    f"episode 0061 {label_0061} immutable hash mismatch")

    original_candidate_0061 = load(original_candidate_path_0061)
    reduced_candidate_0061 = load(reduced_candidate_path_0061)
    prior_review_0061 = load(prior_review_path_0061)
    first_overlay_0061 = load(first_overlay_path_0061)
    second_review_0061 = load(second_review_path_0061)
    second_overlay_0061 = load(second_overlay_path_0061)
    third_review_0061 = load(third_review_path_0061)
    promotion_0061 = load(promotion_path_0061)
    promoted_0061 = load(promoted_path_0061)
    entry_0061 = by_id.get(episode_id_0061, {})
    expected_omissions_0061 = [
        {
            "purpose": "broadMostlyUnrelatedFeatureRead",
            "toolCallId": "call_tttGPbT5MKXVAM7sbKjUJZK0|fc_07a7c526f229c195016a590eb9c7a48191abc8e713b85063fa",
            "reviewedObservationBytes": 16097,
        },
        {
            "purpose": "redundantSuccessfulFullSuiteListing",
            "toolCallId": "call_QR3UxMppaSNkLLVOflgG1Rqv|fc_07a7c526f229c195016a590f3928188191a41a97802de59092",
            "reviewedObservationBytes": 7916,
        },
        {
            "purpose": "repetitiveGeneratedCucumberUndefinedStepSnippets",
            "toolCallId": "call_E8G6Y8xniz6yF7jNyk732mpj|fc_07a7c526f229c195016a590f576ac08191ab12bea385bc69bd",
            "reviewedObservationBytes": 48264,
        },
    ]
    omitted_ids_0061 = {item["toolCallId"] for item in expected_omissions_0061}

    def candidate_calls_0061(candidate: dict) -> list[dict]:
        return [call for message in candidate.get("messages", [])
                if message.get("role") == "assistant"
                for call in message.get("tool_calls", [])]

    def candidate_tools_0061(candidate: dict) -> list[dict]:
        return [message for message in candidate.get("messages", [])
                if message.get("role") == "tool"]

    original_calls_0061 = candidate_calls_0061(original_candidate_0061)
    reduced_calls_0061 = candidate_calls_0061(reduced_candidate_0061)
    original_tools_0061 = candidate_tools_0061(original_candidate_0061)
    reduced_tools_0061 = candidate_tools_0061(reduced_candidate_0061)
    require(len(original_candidate_0061.get("messages", [])) == 58 and
            len(original_calls_0061) == len(original_tools_0061) == 29 and
            len(reduced_candidate_0061.get("messages", [])) == 53 and
            len(reduced_calls_0061) == len(reduced_tools_0061) == 26,
            "episode 0061 original/reduced message or structured-pair counts mismatch")
    require(reduced_candidate_0061.get("derivation", {}).get("messageCount") == 53 and
            reduced_candidate_0061.get("derivation", {}).get("structuredToolPairs") == 26 and
            reduced_candidate_0061.get("derivation", {}).get("selectedToolCalls") == 26 and
            reduced_candidate_0061.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0061["messagesCanonical"] and
            hashlib.sha256(json.dumps(reduced_candidate_0061.get("messages", []), sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0061["messagesCanonical"],
            "episode 0061 reduced candidate hash/count metadata mismatch")
    require(reduced_candidate_0061.get("derivation", {}).get("omittedSourcePairs") ==
            expected_omissions_0061,
            "episode 0061 reduced candidate exact omission registry mismatch")
    require([call for call in original_calls_0061 if call.get("id") not in omitted_ids_0061] ==
            reduced_calls_0061 and
            [message for message in original_tools_0061
             if message.get("tool_call_id") not in omitted_ids_0061] == reduced_tools_0061 and
            {call.get("id") for call in original_calls_0061} -
            {call.get("id") for call in reduced_calls_0061} == omitted_ids_0061 and
            {message.get("tool_call_id") for message in original_tools_0061} -
            {message.get("tool_call_id") for message in reduced_tools_0061} == omitted_ids_0061,
            "episode 0061 reduction changed retained tool bytes/order or omitted other pairs")

    clean_disclosure_0061 = (
        "Clean archive standalone pre-Maven JavaSpec depends on generated *SpecSupport; "
        "Maven generation must precede."
    )
    reactor_disclosure_0061 = (
        "Clean candidate and base reactors each include one unrelated lifecycle failure plus 28 undefined steps, "
        "so prior wording that candidate reactor failure was only undefined steps was too narrow."
    )
    candidate_clean_disclosure_0061 = clean_disclosure_0061.replace("Clean archive", "clean archive")
    reduced_known_issues_0061 = reduced_candidate_0061.get("knownIssues", [])
    require(any(candidate_clean_disclosure_0061 in issue and reactor_disclosure_0061 in issue
                for issue in reduced_known_issues_0061) and
            clean_disclosure_0061 in first_overlay_0061.get("correctedDerivedCandidate", {}).get("exactDisclosure", "") and
            reactor_disclosure_0061 in first_overlay_0061.get("correctedDerivedCandidate", {}).get("exactDisclosure", "") and
            second_overlay_0061.get("reducedCandidateAssertions", {}).get("cleanReplayDisclosure") ==
            clean_disclosure_0061 and
            second_overlay_0061.get("reducedCandidateAssertions", {}).get("reactorDisclosure") ==
            reactor_disclosure_0061,
            "episode 0061 clean generated-support or reactor-divergence disclosure mismatch")

    expected_partition_0061 = [
        "incident-0006-javaspec-nested-enum-return-type-support",
        "0050-policy-id-canonical-base64url",
        "0051-policy-version-canonical-unsigned-decimal",
        "0052-policy-rule-id-canonical-base64url",
        "0053-policy-evaluation-id-canonical-base64url",
        "0054-policy-operation-effect-closed-vocabulary",
        "0055-policy-rule-typed-immutable",
        "0056-policy-snapshot-bounded-immutable",
        "0057-policy-decision-immutable-distinct-effect",
        "0058-policy-evaluator-deterministic-composition",
        "0059-key-handle-utf8-byte-bound",
        "0060-policy-denial-event-canonical-secret-minimized",
    ]
    require(reduced_candidate_0061.get("partitionFamily") == "kms-key-policy-identity" and
            reduced_candidate_0061.get("coPartitionWith") == expected_partition_0061 and
            entry_0061.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0061.get("coPartitionWith") == expected_partition_0061 and
            second_overlay_0061.get("partitionAndRegistry", {}).get("partitionFamily") ==
            "kms-key-policy-identity" and
            second_overlay_0061.get("partitionAndRegistry", {}).get("requiredCoPartitioning") ==
            expected_partition_0061 + [episode_id_0061],
            "episode 0061 partition family or co-partition registry mismatch")

    runtime_fingerprint_0061 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0061 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    manifest_registry_0061 = entry_0061.get("toolRegistryProvenance", {})
    overlay_registry_0061 = second_overlay_0061.get("partitionAndRegistry", {})
    require(manifest_registry_0061.get("runtimeCombinedFingerprint") == runtime_fingerprint_0061 and
            manifest_registry_0061.get("metadataCombinedFingerprint") == metadata_fingerprint_0061 and
            manifest_registry_0061.get("handoffCombinedFingerprint") == metadata_fingerprint_0061 and
            manifest_registry_0061.get("runtimeMetadataAndHandoffValuesAgree") is False and
            manifest_registry_0061.get("valuesPreservedWithoutNormalization") is True and
            overlay_registry_0061.get("runtimeCombinedFingerprint") == runtime_fingerprint_0061 and
            overlay_registry_0061.get("metadataCombinedFingerprint") == metadata_fingerprint_0061 and
            overlay_registry_0061.get("handoffCombinedFingerprint") == metadata_fingerprint_0061 and
            overlay_registry_0061.get("valuesAgree") is False and
            overlay_registry_0061.get("valuesPreservedWithoutNormalization") is True and
            any(runtime_fingerprint_0061 in issue and metadata_fingerprint_0061 in issue and
                "valuesAgree=false" in issue for issue in reduced_known_issues_0061),
            "episode 0061 runtime/metadata/handoff registry warning was normalized or lost")

    require(prior_review_0061.get("decision") == "QUALITY_REJECTED" and
            prior_review_0061.get("curatorProvenance", {}).get("decisionTraceId") ==
            "a464a332-3fe5-430a-9427-ce3cc9a24531" and
            first_overlay_0061.get("status") == "CORRECTED_PENDING_REREVIEW" and
            second_review_0061.get("decision") == "QUALITY_REJECTED" and
            second_review_0061.get("curatorProvenance", {}).get("decisionTraceId") ==
            "643aa776-1102-44ef-8313-c0dd2842816f" and
            second_review_0061.get("requiredCorrection", {}).get("promotionAuthorized") is False and
            second_review_0061.get("requestedPersistedOverlayStatus") ==
            "QUALITY_REJECTED_PENDING_DATASET_VALIDATOR_CORRECTION" and
            second_overlay_0061.get("status") == "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            second_overlay_0061.get("secondCuratorDecision", {}).get("traceId") ==
            "643aa776-1102-44ef-8313-c0dd2842816f" and
            second_overlay_0061.get("secondCuratorDecision", {}).get("promotionAuthorized") is False and
            second_overlay_0061.get("validation", {}) == {
                "status": "PASS_CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW",
                "datasetValidator": "PASS",
                "sftCandidateValidator": "PASS",
                "auditValidatorSealedTraces": "PASS",
                "commands": [
                    "./scripts/validate-dataset",
                    "python3 ${MULTI_AGENT_SKILL_DIR:-$HOME/.pi/agent/skills/multi-agent}/enforcement/packs/pi-java-multiagent/validators/validate-sft-candidate.py docs/dataset/curated/quarantine/0061-policy-denial-event-strict-malformed-utf16-rejection.reduced-a464a332.messages.json",
                    "python3 docs/dataset/scripts/validate-audit-corrections.py --sealed-traces",
                ],
            } and
            second_overlay_0061.get("freshRereviewHandoff", {}).get("status") ==
            "PENDING_FRESH_INDEPENDENT_REVIEW" and
            second_overlay_0061.get("freshRereviewHandoff", {}).get("prohibitedOutputs") ==
            ["PROMOTION", "RL", "PREFERENCE", "EVALUATION"],
            "episode 0061 append-only nonapproval/correction status or blocked handoff mismatch")
    for ref_0061 in second_review_0061.get("reviewedArtifacts", []):
        local_ref(ref_0061, "episode 0061 second curator reviewed artifact")
    for ref_name_0061 in ("rawEpisode", "originalQualityRejectedCandidate",
                          "reducedCorrectionCandidate", "implementationPatch"):
        local_ref(second_overlay_0061.get("immutableEvidence", {}).get(ref_name_0061, {}),
                  f"episode 0061 second correction {ref_name_0061}")
    local_ref(second_overlay_0061.get("secondCuratorDecision", {}).get("persistedReview", {}),
              "episode 0061 second nonapproval review")
    local_ref(entry_0061.get("secondCorrectionOverlay", {}), "episode 0061 second correction overlay")
    for ref_0061 in third_review_0061.get("reviewedArtifacts", []):
        local_ref(ref_0061, "episode 0061 third curator reviewed artifact")
    local_ref(entry_0061.get("promotionEvidence", {}), "episode 0061 promotion overlay")
    require(entry_0061.get("correctionStatus") == "APPROVED_BY_THIRD_FRESH_INDEPENDENT_REREVIEW" and
            entry_0061.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0061.get("promotionBlocked") is False and
            entry_0061.get("independentCuratorReviewRequested") is False and
            entry_0061.get("curatorRereviewRequired") is False and
            entry_0061.get("curatorDecision", {}).get("status") == "APPROVED" and
            entry_0061.get("curatorDecision", {}).get("traceId") ==
            "f28b2277-8b10-4934-a747-ed7d7d40860c" and
            entry_0061.get("curatorDecision", {}).get("reviewSha256") ==
            expected_hashes_0061["thirdReview"] and
            entry_0061.get("secondCorrectionOverlay", {}).get("sha256") ==
            expected_hashes_0061["secondOverlay"] and
            entry_0061.get("derivedSftView", {}).get("sha256") ==
            expected_hashes_0061["reducedCandidate"] and
            entry_0061.get("derivedSftView", {}).get("path") ==
            f"docs/dataset/curated/sft/{episode_id_0061}.messages.json" and
            entry_0061.get("derivedSftView", {}).get("correctionStatus") ==
            "APPROVED_BY_THIRD_FRESH_INDEPENDENT_REREVIEW" and
            entry_0061.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0061.get("promotionEvidence", {}).get("sha256") ==
            expected_hashes_0061["promotion"] and
            entry_0061.get("outputs") == {
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            }, "episode 0061 manifest approval, promotion, candidate, or prohibited outputs mismatch")
    require(reduced_candidate_0061.get("outputs") == {
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            } and
            second_review_0061.get("exclusions") == {
                "promotion": "NOT_AUTHORIZED",
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            } and
            second_overlay_0061.get("effectiveStatus", {}).get("outputs") == {
                "promotion": "NOT_EMITTED",
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            } and
            third_review_0061.get("exclusions") == {
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            } and
            promotion_0061.get("outputs") == {
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            } and
            promoted_path_0061.is_file() and
            digest(promoted_path_0061) == expected_hashes_0061["reducedCandidate"] and
            promoted_0061 == reduced_candidate_0061 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0061}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0061}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0061}.json").exists(),
            "episode 0061 promotion bytes differ or an unauthorized RL, preference, or evaluation output exists")

    second_curator_trace_0061 = second_review_0061.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_second_curator_0061 = {
        name: trace_ref(second_curator_trace_0061.get(name, {}),
                        "episode 0061 second curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_second_curator_0061.values()):
        second_curator_seal_0061 = load(resolved_second_curator_0061["seal"])
        second_curator_metadata_0061 = load(resolved_second_curator_0061["metadata"])
        require(second_curator_seal_0061.get("complete") is True and
                second_curator_seal_0061.get("exitCode") == 0 and
                second_curator_seal_0061.get("eventCount") == 178 and
                second_curator_seal_0061.get("initialGit", {}).get("head") ==
                "f1dbcdc1f9439d97eaa164100f8d846d2994b88f" and
                second_curator_seal_0061.get("finalGit", {}).get("head") ==
                "f1dbcdc1f9439d97eaa164100f8d846d2994b88f" and
                second_curator_metadata_0061.get("agent") == "dataset-curator" and
                second_curator_metadata_0061.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                second_curator_metadata_0061.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0061 second curator trace provenance mismatch")
        audit_event_chain(resolved_second_curator_0061["events"], second_curator_seal_0061,
                          "episode 0061 second curator")
        require(audit_event_pairs(resolved_second_curator_0061["events"],
                                  "episode 0061 second curator") == (38, 38, 38),
                "episode 0061 second curator tool proof is not 38/38/38")
        second_curator_events_text_0061 = resolved_second_curator_0061["events"].read_text(encoding="utf-8")
        for expected_decision_text_0061 in (
            '\\"curatorStatus\\": \\"QUALITY_REJECTED\\"',
            '\\"decision\\": \\"DO_NOT_PROMOTE_CORRECTION_REQUIRED\\"',
            expected_hashes_0061["raw"],
            expected_hashes_0061["originalCandidate"],
            expected_hashes_0061["reducedCandidate"],
            expected_hashes_0061["firstOverlay"],
            "0061-DATASET-AUDIT-REGISTRY-INCONSISTENT",
        ):
            require(expected_decision_text_0061 in second_curator_events_text_0061,
                    f"episode 0061 second curator trace lacks decision binding {expected_decision_text_0061}")

    third_curator_trace_0061 = third_review_0061.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_third_curator_0061 = {
        name: trace_ref(third_curator_trace_0061.get(name, {}),
                        "episode 0061 third curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_third_curator_0061.values()):
        third_curator_seal_0061 = load(resolved_third_curator_0061["seal"])
        third_curator_metadata_0061 = load(resolved_third_curator_0061["metadata"])
        require(third_curator_seal_0061.get("complete") is True and
                third_curator_seal_0061.get("exitCode") == 0 and
                third_curator_seal_0061.get("eventCount") == 250 and
                third_curator_seal_0061.get("initialGit", {}).get("head") ==
                "eb61d8b780d414965e9170f08c2c166d40525e4d" and
                third_curator_seal_0061.get("finalGit", {}).get("head") ==
                "eb61d8b780d414965e9170f08c2c166d40525e4d" and
                third_curator_metadata_0061.get("agent") == "dataset-curator" and
                third_curator_metadata_0061.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                third_curator_metadata_0061.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0061 third curator trace provenance mismatch")
        audit_event_chain(resolved_third_curator_0061["events"], third_curator_seal_0061,
                          "episode 0061 third curator")
        require(audit_event_pairs(resolved_third_curator_0061["events"],
                                  "episode 0061 third curator") == (61, 61, 61),
                "episode 0061 third curator tool proof is not 61/61/61")
        third_curator_events_text_0061 = resolved_third_curator_0061["events"].read_text(encoding="utf-8")
        for expected_decision_text_0061 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0061["raw"],
            expected_hashes_0061["originalCandidate"],
            expected_hashes_0061["reducedCandidate"],
            expected_hashes_0061["priorReview"],
            expected_hashes_0061["firstOverlay"],
            expected_hashes_0061["secondReview"],
            expected_hashes_0061["secondOverlay"],
            "synchronizePromotedCount\\\": 42",
        ):
            require(expected_decision_text_0061 in third_curator_events_text_0061,
                    f"episode 0061 third curator trace lacks decision binding {expected_decision_text_0061}")

    require(third_review_0061.get("decision") == "CURATED_SFT" and
            third_review_0061.get("curatorProvenance", {}).get("decisionTraceId") ==
            "f28b2277-8b10-4934-a747-ed7d7d40860c" and
            third_review_0061.get("approvedExport", {}).get("sha256") ==
            expected_hashes_0061["reducedCandidate"] and
            promotion_0061.get("status") == "CURATED_SFT" and
            promotion_0061.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0061["thirdReview"] and
            promotion_0061.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0061.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion", {}).get("promoted") == 42,
            "episode 0061 third approval or promotion overlay binding mismatch")

    # Episode 0062 preserves its exact minimized quarantine bytes and wording.
    # Independent approval supplies only a byte-identical status promotion.
    episode_id_0062 = "0062-key-handle-strict-malformed-utf16-rejection"
    raw_path_0062 = DATASET / f"raw/v2/{episode_id_0062}.json"
    candidate_path_0062 = DATASET / f"curated/quarantine/{episode_id_0062}.messages.json"
    promoted_path_0062 = DATASET / f"curated/sft/{episode_id_0062}.messages.json"
    review_path_0062 = DATASET / "artifacts/final-curation/0062-independent-review.json"
    promotion_path_0062 = DATASET / f"artifacts/{episode_id_0062}/sft-promotion.json"
    expected_hashes_0062 = {
        "raw": "8eab4dc43a82e7fdaf276f01031bba46c807bf0fe7dbe779cfd1b7b3c2781485",
        "candidate": "4e677ea0865122c1f1cb92c7e4c32e7f6004b30bcaa20b03f1d82db8100ef3b3",
        "messagesCanonical": "32e0cf0d20ef9b06f595361aa0d8787e4eb6c836c71ba5fdbde74f5449893287",
        "patch": "5ff2ce10d47196f5a111e67ba66487f296a92e3aee1451abbb83c7936e52a1eb",
        "verification": "f9812b4b35c15ce1fdc75f7c908cb9794622c5bc05b516432ae2ff1b37e2b504",
        "review": "47527046840c1c2f9f2a56a8e8876a80a09d464425c0db89c7fdbceaedf2952c",
        "promotion": "8b4a4cbd91145f19d7ec2a37a4479940891852a0ed1c7bb8a0e04e5f144ab9c8",
    }
    for label_0062, path_0062, size_0062 in (
        ("raw", raw_path_0062, 60735),
        ("candidate", candidate_path_0062, 36915),
        ("candidate", promoted_path_0062, 36915),
        ("review", review_path_0062, 11293),
        ("promotion", promotion_path_0062, 8119),
    ):
        require(path_0062.is_file(), f"episode 0062 missing {label_0062} artifact")
        if path_0062.is_file():
            require(digest(path_0062) == expected_hashes_0062[label_0062] and
                    path_0062.stat().st_size == size_0062,
                    f"episode 0062 {label_0062} hash or size mismatch")

    candidate_0062 = load(candidate_path_0062)
    promoted_0062 = load(promoted_path_0062)
    review_0062 = load(review_path_0062)
    promotion_0062 = load(promotion_path_0062)
    entry_0062 = by_id.get(episode_id_0062, {})
    candidate_messages_0062 = candidate_0062.get("messages", [])
    candidate_calls_0062 = [call for message in candidate_messages_0062
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    candidate_tools_0062 = [message for message in candidate_messages_0062
                            if message.get("role") == "tool"]
    require(len(candidate_messages_0062) == 38 and
            len(candidate_calls_0062) == len(candidate_tools_0062) == 18 and
            candidate_0062.get("derivation", {}).get("selectedToolCalls") == 18 and
            candidate_0062.get("derivation", {}).get("structuredToolPairs") == 18 and
            candidate_0062.get("derivation", {}).get("messageCount") == 38 and
            candidate_0062.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0062["messagesCanonical"] and
            hashlib.sha256(json.dumps(candidate_messages_0062, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0062["messagesCanonical"],
            "episode 0062 minimized candidate shape or canonical messages hash mismatch")
    require(candidate_0062.get("curationStatus") == "QUARANTINED" and
            candidate_0062.get("independentApprovalRequired") is True and
            candidate_0062.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            }, "episode 0062 immutable quarantine wording or blocked status changed")
    require(promoted_0062 == candidate_0062 and
            promoted_path_0062.read_bytes() == candidate_path_0062.read_bytes(),
            "episode 0062 export is not byte-identical to reviewed quarantine")

    expected_partition_0062 = [
        "incident-0006-javaspec-nested-enum-return-type-support",
        "0050-policy-id-canonical-base64url",
        "0051-policy-version-canonical-unsigned-decimal",
        "0052-policy-rule-id-canonical-base64url",
        "0053-policy-evaluation-id-canonical-base64url",
        "0054-policy-operation-effect-closed-vocabulary",
        "0055-policy-rule-typed-immutable",
        "0056-policy-snapshot-bounded-immutable",
        "0057-policy-decision-immutable-distinct-effect",
        "0058-policy-evaluator-deterministic-composition",
        "0059-key-handle-utf8-byte-bound",
        "0060-policy-denial-event-canonical-secret-minimized",
        "0061-policy-denial-event-strict-malformed-utf16-rejection",
    ]
    runtime_fingerprint_0062 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0062 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    require(candidate_0062.get("partitionFamily") == "kms-key-policy-identity" and
            candidate_0062.get("coPartitionWith") == expected_partition_0062 and
            entry_0062.get("partitionFamily") == "kms-key-policy-identity" and
            entry_0062.get("coPartitionWith") == expected_partition_0062 and
            review_0062.get("partitionFamily") == "kms-key-policy-identity" and
            review_0062.get("coPartitionWith") == expected_partition_0062 and
            promotion_0062.get("partitionFamily") == "kms-key-policy-identity" and
            promotion_0062.get("coPartitionWith") == expected_partition_0062,
            "episode 0062 partition family or co-partition registry mismatch")
    manifest_registry_0062 = entry_0062.get("toolRegistryProvenance", {})
    review_registry_0062 = review_0062.get("toolRegistryProvenance", {})
    promotion_registry_0062 = promotion_0062.get("toolRegistryProvenance", {})
    require(all(registry.get("runtimeCombinedFingerprint") == runtime_fingerprint_0062 and
                registry.get("metadataCombinedFingerprint") == metadata_fingerprint_0062 and
                registry.get("handoffCombinedFingerprint") == metadata_fingerprint_0062 and
                registry.get("valuesPreservedWithoutNormalization") is True
                for registry in (manifest_registry_0062, review_registry_0062, promotion_registry_0062)) and
            manifest_registry_0062.get("runtimeMetadataAndHandoffValuesAgree") is False and
            review_registry_0062.get("valuesAgree") is False and
            promotion_registry_0062.get("valuesAgree") is False and
            any(runtime_fingerprint_0062 in issue and metadata_fingerprint_0062 in issue and
                "valuesAgree=false" in issue for issue in candidate_0062.get("knownIssues", [])),
            "episode 0062 runtime/metadata/handoff registry warning was normalized or lost")

    for ref_0062 in review_0062.get("reviewedArtifacts", []):
        local_ref(ref_0062, "episode 0062 curator reviewed artifact")
    local_ref(entry_0062.get("promotionEvidence", {}), "episode 0062 promotion overlay")
    require(review_0062.get("decision") == "CURATED_SFT" and
            review_0062.get("curatorProvenance", {}).get("decisionTraceId") ==
            "2c805e91-ee1b-45a0-b74f-e3effbab39c3" and
            review_0062.get("approvedExport", {}).get("sha256") == expected_hashes_0062["candidate"] and
            review_0062.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0062.get("blockingFindings") == [] and
            promotion_0062.get("status") == "CURATED_SFT" and
            promotion_0062.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0062["review"] and
            promotion_0062.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0062.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and
            promotion_0062.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") == {
                "raw": 62,
                "promoted": 43,
                "originalQuarantineViews": 62,
                "reducedCorrectionCandidates": 1,
                "totalQuarantineArtifacts": 63,
            }, "episode 0062 review, promotion, quarantine wording, or synchronized counts mismatch")
    require(entry_0062.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0062.get("promotionBlocked") is False and
            entry_0062.get("independentCuratorReviewRequested") is False and
            entry_0062.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0062.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0062.get("derivedSftView", {}).get("sha256") == expected_hashes_0062["candidate"] and
            entry_0062.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0062.get("curatorDecision", {}).get("traceId") ==
            "2c805e91-ee1b-45a0-b74f-e3effbab39c3" and
            entry_0062.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0062["review"] and
            entry_0062.get("promotionEvidence", {}).get("sha256") == expected_hashes_0062["promotion"],
            "episode 0062 manifest promotion or independent-review binding mismatch")
    expected_outputs_0062 = {
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }
    require(candidate_0062.get("outputs") == expected_outputs_0062 and
            review_0062.get("exclusions") == expected_outputs_0062 and
            promotion_0062.get("outputs") == expected_outputs_0062 and
            entry_0062.get("outputs") == expected_outputs_0062 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0062}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0062}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0062}.json").exists(),
            "episode 0062 emitted an unauthorized RL, preference, or evaluation artifact")

    curator_trace_0062 = review_0062.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0062 = {
        name: trace_ref(curator_trace_0062.get(name, {}),
                        "episode 0062 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0062.values()):
        curator_seal_0062 = load(resolved_curator_0062["seal"])
        curator_metadata_0062 = load(resolved_curator_0062["metadata"])
        require(curator_seal_0062.get("complete") is True and
                curator_seal_0062.get("exitCode") == 0 and
                curator_seal_0062.get("eventCount") == 214 and
                curator_seal_0062.get("initialGit", {}).get("head") ==
                "a2b04f17aea833647a07317e2f9a2bb5d50335a3" and
                curator_seal_0062.get("finalGit", {}).get("head") ==
                "a2b04f17aea833647a07317e2f9a2bb5d50335a3" and
                curator_metadata_0062.get("agent") == "dataset-curator" and
                curator_metadata_0062.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0062.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0062 curator trace provenance mismatch")
        audit_event_chain(resolved_curator_0062["events"], curator_seal_0062,
                          "episode 0062 curator")
        require(audit_event_pairs(resolved_curator_0062["events"],
                                  "episode 0062 curator") == (49, 49, 49),
                "episode 0062 curator tool proof is not 49/49/49")
        curator_events_text_0062 = resolved_curator_0062["events"].read_text(encoding="utf-8")
        for expected_decision_text_0062 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0062["raw"],
            expected_hashes_0062["candidate"],
            expected_hashes_0062["messagesCanonical"],
            expected_hashes_0062["patch"],
            expected_hashes_0062["verification"],
            "kms-key-policy-identity",
        ):
            require(expected_decision_text_0062 in curator_events_text_0062,
                    f"episode 0062 curator trace lacks decision binding {expected_decision_text_0062}")

    # Episode 0063 preserves its exact minimized quarantine bytes and wording.
    # Independent approval supplies only a byte-identical status promotion.
    episode_id_0063 = "0063-closed-adr0013-aes-vocabulary"
    raw_path_0063 = DATASET / f"raw/v2/{episode_id_0063}.json"
    candidate_path_0063 = DATASET / f"curated/quarantine/{episode_id_0063}.messages.json"
    promoted_path_0063 = DATASET / f"curated/sft/{episode_id_0063}.messages.json"
    review_path_0063 = DATASET / "artifacts/final-curation/0063-independent-review.json"
    promotion_path_0063 = DATASET / f"artifacts/{episode_id_0063}/sft-promotion.json"
    expected_hashes_0063 = {
        "raw": "1ab2741f8f551d4a32eba245eba382dbe046975beadeec0eb50f098270019be8",
        "candidate": "0169bd6dcd8a81c953bd6e6f93cecb970a1a82e5de5aa7245255c4c4ac5c86b1",
        "messagesCanonical": "49f231a08cbe9a0e456562b878be791f46c565c0802f01b1077ec0b1b926f819",
        "patch": "8ef7332c265212ae569746626fd389cb0d209469117f60d15dcd5e2f9f3309a7",
        "traceValidation": "df92ec66751157a0a200132912e21e337a3eb4f1578dc165afe70939789d7b23",
        "verification": "d5b7c6d1b2666fb6b3d82ec7385e0080da420839fd20340c828384b305a64a31",
        "review": "12450b837b8750ff324656eea2aeed8b67695ef608fa6eecea9dba03f7ef3509",
        "promotion": "3b1e291e2a93e4b939a1c164bf06450fb38b889ef67f332558a171e1f5c5aaed",
    }
    for label_0063, path_0063, size_0063 in (
        ("raw", raw_path_0063, 186531),
        ("candidate", candidate_path_0063, 94717),
        ("candidate", promoted_path_0063, 94717),
        ("review", review_path_0063, 10405),
        ("promotion", promotion_path_0063, 6968),
    ):
        require(path_0063.is_file(), f"episode 0063 missing {label_0063} artifact")
        if path_0063.is_file():
            require(digest(path_0063) == expected_hashes_0063[label_0063] and
                    path_0063.stat().st_size == size_0063,
                    f"episode 0063 {label_0063} hash or size mismatch")

    candidate_0063 = load(candidate_path_0063)
    promoted_0063 = load(promoted_path_0063)
    review_0063 = load(review_path_0063)
    promotion_0063 = load(promotion_path_0063)
    entry_0063 = by_id.get(episode_id_0063, {})
    candidate_messages_0063 = candidate_0063.get("messages", [])
    candidate_calls_0063 = [call for message in candidate_messages_0063
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    candidate_tools_0063 = [message for message in candidate_messages_0063
                            if message.get("role") == "tool"]
    require(len(candidate_messages_0063) == 68 and
            len(candidate_calls_0063) == len(candidate_tools_0063) == 33 and
            candidate_0063.get("derivation", {}).get("selectedToolCalls") == 33 and
            candidate_0063.get("derivation", {}).get("structuredToolPairs") == 33 and
            candidate_0063.get("derivation", {}).get("messageCount") == 68 and
            candidate_0063.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0063["messagesCanonical"] and
            hashlib.sha256(json.dumps(candidate_messages_0063, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0063["messagesCanonical"],
            "episode 0063 minimized candidate shape or canonical messages hash mismatch")
    require(candidate_0063.get("curationStatus") == "QUARANTINED" and
            candidate_0063.get("independentApprovalRequired") is True and
            candidate_0063.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            }, "episode 0063 immutable quarantine wording or blocked status changed")
    require(promoted_0063 == candidate_0063 and
            promoted_path_0063.read_bytes() == candidate_path_0063.read_bytes(),
            "episode 0063 export is not byte-identical to reviewed quarantine")

    runtime_fingerprint_0063 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0063 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    require(candidate_0063.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            candidate_0063.get("coPartitionWith") == [] and
            entry_0063.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0063.get("coPartitionWith") == [] and
            review_0063.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            review_0063.get("coPartitionWith") == [] and
            promotion_0063.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            promotion_0063.get("coPartitionWith") == [] and
            all(value.get("futureContinuationsMustRemainInFamily") is True
                for value in (candidate_0063, entry_0063, review_0063, promotion_0063)),
            "episode 0063 partition family or continuation binding mismatch")
    manifest_registry_0063 = entry_0063.get("toolRegistryProvenance", {})
    review_registry_0063 = review_0063.get("toolRegistryProvenance", {})
    promotion_registry_0063 = promotion_0063.get("toolRegistryProvenance", {})
    require(all(registry.get("runtimeCombinedFingerprint") == runtime_fingerprint_0063 and
                registry.get("metadataCombinedFingerprint") == metadata_fingerprint_0063 and
                registry.get("handoffCombinedFingerprint") == metadata_fingerprint_0063 and
                registry.get("valuesPreservedWithoutNormalization") is True
                for registry in (manifest_registry_0063, review_registry_0063, promotion_registry_0063)) and
            manifest_registry_0063.get("valuesAgree") is False and
            review_registry_0063.get("valuesAgree") is False and
            promotion_registry_0063.get("valuesAgree") is False and
            any("valuesAgree=false" in issue for issue in candidate_0063.get("knownIssues", [])),
            "episode 0063 runtime/metadata/handoff registry warning was normalized or lost")

    for ref_0063 in review_0063.get("reviewedArtifacts", []):
        local_ref(ref_0063, "episode 0063 curator reviewed artifact")
    local_ref(entry_0063.get("promotionEvidence", {}), "episode 0063 promotion overlay")
    require(review_0063.get("decision") == "CURATED_SFT" and
            review_0063.get("curatorProvenance", {}).get("decisionTraceId") ==
            "d109d4c4-7fd3-489b-bcb1-21830a3776fb" and
            review_0063.get("approvedExport", {}).get("sha256") == expected_hashes_0063["candidate"] and
            review_0063.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0063.get("blockingFindings") == [] and
            promotion_0063.get("status") == "CURATED_SFT" and
            promotion_0063.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0063["review"] and
            promotion_0063.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0063.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and
            promotion_0063.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") == {
                "raw": 63,
                "promoted": 44,
                "originalQuarantineViews": 63,
                "reducedCorrectionCandidates": 1,
                "totalQuarantineArtifacts": 64,
            }, "episode 0063 review, promotion, quarantine wording, or synchronized counts mismatch")
    require(entry_0063.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0063.get("promotionBlocked") is False and
            entry_0063.get("independentCuratorReviewRequested") is False and
            entry_0063.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0063.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0063.get("derivedSftView", {}).get("sha256") == expected_hashes_0063["candidate"] and
            entry_0063.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0063.get("curatorDecision", {}).get("traceId") ==
            "d109d4c4-7fd3-489b-bcb1-21830a3776fb" and
            entry_0063.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0063["review"] and
            entry_0063.get("promotionEvidence", {}).get("sha256") == expected_hashes_0063["promotion"],
            "episode 0063 manifest promotion or independent-review binding mismatch")
    expected_outputs_0063 = {
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }
    require(candidate_0063.get("outputs") == expected_outputs_0063 and
            review_0063.get("exclusions") == expected_outputs_0063 and
            promotion_0063.get("outputs") == expected_outputs_0063 and
            entry_0063.get("outputs") == expected_outputs_0063 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0063}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0063}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0063}.json").exists(),
            "episode 0063 emitted an unauthorized RL, preference, or evaluation artifact")

    curator_trace_0063 = review_0063.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0063 = {
        name: trace_ref(curator_trace_0063.get(name, {}),
                        "episode 0063 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0063.values()):
        curator_seal_0063 = load(resolved_curator_0063["seal"])
        curator_metadata_0063 = load(resolved_curator_0063["metadata"])
        require(curator_seal_0063.get("complete") is True and
                curator_seal_0063.get("exitCode") == 0 and
                curator_seal_0063.get("eventCount") == 235 and
                curator_seal_0063.get("initialGit", {}).get("head") ==
                "7b6973d13319dfebfc8f0752060f98e52e6a2192" and
                curator_seal_0063.get("finalGit", {}).get("head") ==
                "7b6973d13319dfebfc8f0752060f98e52e6a2192" and
                curator_metadata_0063.get("agent") == "dataset-curator" and
                curator_metadata_0063.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0063.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0063 curator trace provenance mismatch")
        audit_event_chain(resolved_curator_0063["events"], curator_seal_0063,
                          "episode 0063 curator")
        require(audit_event_pairs(resolved_curator_0063["events"],
                                  "episode 0063 curator") == (57, 57, 57),
                "episode 0063 curator tool proof is not 57/57/57")
        curator_events_text_0063 = resolved_curator_0063["events"].read_text(encoding="utf-8")
        for expected_decision_text_0063 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0063["raw"],
            expected_hashes_0063["candidate"],
            expected_hashes_0063["messagesCanonical"],
            expected_hashes_0063["patch"],
            expected_hashes_0063["traceValidation"],
            expected_hashes_0063["verification"],
            "kms-aes-gcm-vocabulary",
            "synchronizePromotedCount\\\": 44",
        ):
            require(expected_decision_text_0063 in curator_events_text_0063,
                    f"episode 0063 curator trace lacks decision binding {expected_decision_text_0063}")

    # Episode 0064: existing-subject KeyMetadata AES compatibility/eligibility.
    episode_id_0064 = "0064-keymetadata-aes-compatibility-eligibility"
    raw_0064 = raw.get(episode_id_0064, {})
    entry_0064 = by_id.get(episode_id_0064, {})
    candidate_path_0064 = DATASET / f"curated/quarantine/{episode_id_0064}.messages.json"
    promoted_path_0064 = DATASET / f"curated/sft/{episode_id_0064}.messages.json"
    review_path_0064 = DATASET / "artifacts/final-curation/0064-independent-review.json"
    promotion_path_0064 = DATASET / f"artifacts/{episode_id_0064}/sft-promotion.json"
    trace_validation_path_0064 = DATASET / f"artifacts/{episode_id_0064}/trace-validation.json"
    verification_path_0064 = DATASET / f"artifacts/{episode_id_0064}/verification-evidence.json"
    candidate_0064 = load(candidate_path_0064)
    promoted_0064 = load(promoted_path_0064)
    review_0064 = load(review_path_0064)
    promotion_0064 = load(promotion_path_0064)
    trace_validation_0064 = load(trace_validation_path_0064)
    verification_0064 = load(verification_path_0064)
    expected_hashes_0064 = {
        "raw": "bcc58e04bd3cae6bc8082bb9ec3d0667e5c146a460ab30e3e72e3e5b29446d2e",
        "candidate": "088c4687ffd028241e2d5333fef87dde9dadb198e01e85e77614647b9da117bc",
        "messagesCanonical": "67de51b8ce019b4c0d45a4ddeed2a72594d5340249ff394ac3b9b686621511f2",
        "patch": "4af3d6f394636e2bd16b921c0821b1b3947a78596f6132149c108d87c060139c",
        "traceValidation": "b495d18ffb829ddab49ea9f177cec02ad64b391f063179f3e2012e8258035361",
        "verification": "9d596bec56d53b5bcbffe2f58e584e72b3ca4221aacad8ebee0506934a3b81ba",
        "review": "dd8ed51f61b657e36ecbde786118dac9b2ae7111009a976394c6088aaa4dfb81",
        "promotion": "4411766347c6989fb38ce6c82a15d848982de5bb2efed162e8a34906634a934c",
    }
    require(digest(DATASET / f"raw/v2/{episode_id_0064}.json") == expected_hashes_0064["raw"],
            "episode 0064 raw hash mismatch")
    require(digest(candidate_path_0064) == expected_hashes_0064["candidate"] and
            digest(promoted_path_0064) == expected_hashes_0064["candidate"] and
            digest(trace_validation_path_0064) == expected_hashes_0064["traceValidation"] and
            digest(verification_path_0064) == expected_hashes_0064["verification"] and
            digest(review_path_0064) == expected_hashes_0064["review"] and
            digest(promotion_path_0064) == expected_hashes_0064["promotion"] and
            review_path_0064.stat().st_size == 10708 and
            promotion_path_0064.stat().st_size == 7115,
            "episode 0064 candidate, promoted export, review, promotion, or evidence hash mismatch")
    require(candidate_0064.get("curationStatus") == "QUARANTINED" and
            candidate_0064.get("quarantine", {}).get("promotionBlocked") is True and
            candidate_0064.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            candidate_0064.get("derivation", {}).get("selectedToolCalls") == 24 and
            candidate_0064.get("derivation", {}).get("structuredToolPairs") == 24 and
            candidate_0064.get("derivation", {}).get("messageCount") == 50 and
            candidate_0064.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0064["messagesCanonical"] and
            has_sft_tool_structure(candidate_0064),
            "episode 0064 minimized quarantine candidate mismatch")
    candidate_text_0064 = candidate_path_0064.read_text(encoding="utf-8")
    require("/home/" not in candidate_text_0064 and "/tmp/" not in candidate_text_0064 and
            "Full output:" not in candidate_text_0064 and "Output truncated" not in candidate_text_0064,
            "episode 0064 candidate privacy/minimization boundary mismatch")
    checks_0064 = trace_validation_0064.get("checks", {})
    require(checks_0064.get("eventCount") == 347 and
            checks_0064.get("hashChainValid") is True and
            checks_0064.get("assistantToolCalls") == 56 and
            checks_0064.get("toolExecutionStarts") == 56 and
            checks_0064.get("toolExecutionEnds") == 56 and
            checks_0064.get("launcherFingerprintPreBaseline") is True and
            checks_0064.get("baselineKeyMetadataSix") is True and
            checks_0064.get("baselineFullDomainFortyNine") is True and
            checks_0064.get("meaningfulCompilationRed") is True and
            checks_0064.get("finalSelectedGreen") is True and
            checks_0064.get("fullKeyMetadataGreenSeven") is True and
            checks_0064.get("fullDomainGreenFifty") is True and
            checks_0064.get("mavenDomainGreen") is True and
            checks_0064.get("lifecycleAndSigningPreserved") is True and
            checks_0064.get("exactThreePaths") is True and
            checks_0064.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0064 sealed chronology, RED/GREEN, preservation, scope, or registry checks mismatch")
    require(verification_0064.get("green", {}).get("selected") == "1/1" and
            verification_0064.get("green", {}).get("keyMetadata") == "7/7" and
            verification_0064.get("green", {}).get("fullDomain") == "50/50" and
            verification_0064.get("preservation", {}).get("status") == "PASS" and
            verification_0064.get("scope", {}).get("patchSha256") == expected_hashes_0064["patch"] and
            len(verification_0064.get("scope", {}).get("exactChangedPaths", [])) == 3 and
            verification_0064.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            verification_0064.get("coPartitionWith") == ["0063-closed-adr0013-aes-vocabulary"],
            "episode 0064 verification or partition evidence mismatch")
    require(raw_0064.get("parentEpisodeId") == "0063-closed-adr0013-aes-vocabulary" and
            raw_0064.get("continuationId") == "kms-aes-gcm-vocabulary" and
            entry_0064.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0064.get("coPartitionWith") == ["0063-closed-adr0013-aes-vocabulary"] and
            entry_0064.get("promotionBlocked") is False and
            entry_0064.get("independentCuratorReviewRequested") is False,
            "episode 0064 raw/manifest partition or curator-promotion mismatch")
    trace_0064 = entry_0064.get("sealedTraceArtifacts", {})
    resolved_0064 = {
        name: trace_ref(trace_0064.get(name, {}), "episode 0064", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0064.values()):
        seal_0064 = load(resolved_0064["seal"])
        metadata_0064 = load(resolved_0064["metadata"])
        require(seal_0064.get("complete") is True and seal_0064.get("exitCode") == 0 and
                seal_0064.get("eventCount") == 347 and
                seal_0064.get("eventsSha256") == trace_0064.get("events", {}).get("sha256") and
                seal_0064.get("metadataSha256") == trace_0064.get("metadata", {}).get("sha256") and
                metadata_0064.get("agent") == "spec-driven" and
                metadata_0064.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0064.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0064 sealed trace provenance mismatch")
        audit_event_chain(resolved_0064["events"], seal_0064, "episode 0064")
        require(audit_event_pairs(resolved_0064["events"], "episode 0064") == (56, 56, 56),
                "episode 0064 tool proof is not 56/56/56")
        require(runtime_tool_registry_fingerprint(resolved_0064["events"], "episode 0064") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0064.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0064 runtime/metadata registry warning mismatch")

    candidate_messages_0064 = candidate_0064.get("messages", [])
    candidate_calls_0064 = [call for message in candidate_messages_0064
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    candidate_tools_0064 = [message for message in candidate_messages_0064
                            if message.get("role") == "tool"]
    require(len(candidate_messages_0064) == 50 and
            len(candidate_calls_0064) == len(candidate_tools_0064) == 24 and
            hashlib.sha256(json.dumps(candidate_messages_0064, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0064["messagesCanonical"] and
            promoted_0064 == candidate_0064 and
            promoted_path_0064.read_bytes() == candidate_path_0064.read_bytes(),
            "episode 0064 export is not the exact reviewed 24-pair/50-message quarantine artifact")

    runtime_fingerprint_0064 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0064 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    require(all(value.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
                value.get("coPartitionWith") == ["0063-closed-adr0013-aes-vocabulary"] and
                value.get("futureContinuationsMustRemainInFamily") is True
                for value in (candidate_0064, entry_0064, review_0064, promotion_0064)),
            "episode 0064 partition family or episode 0063 co-partition binding mismatch")
    manifest_registry_0064 = entry_0064.get("toolRegistryProvenance", {})
    review_registry_0064 = review_0064.get("toolRegistryProvenance", {})
    promotion_registry_0064 = promotion_0064.get("toolRegistryProvenance", {})
    require(all(registry.get("runtimeCombinedFingerprint") == runtime_fingerprint_0064 and
                registry.get("metadataCombinedFingerprint") == metadata_fingerprint_0064 and
                registry.get("handoffCombinedFingerprint") == metadata_fingerprint_0064 and
                registry.get("valuesAgree") is False and
                registry.get("valuesPreservedWithoutNormalization") is True
                for registry in (manifest_registry_0064, review_registry_0064, promotion_registry_0064)) and
            any("valuesAgree=false" in issue for issue in candidate_0064.get("knownIssues", [])),
            "episode 0064 runtime/metadata/handoff registry warning was normalized or lost")

    for ref_0064 in review_0064.get("reviewedArtifacts", []):
        local_ref(ref_0064, "episode 0064 curator reviewed artifact")
    local_ref(entry_0064.get("promotionEvidence", {}), "episode 0064 promotion overlay")
    require(review_0064.get("decision") == "CURATED_SFT" and
            review_0064.get("curatorProvenance", {}).get("decisionTraceId") ==
            "85ebf1f9-b459-4709-800f-497eb157bdcb" and
            review_0064.get("approvedExport", {}).get("sha256") == expected_hashes_0064["candidate"] and
            review_0064.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0064.get("blockingFindings") == [] and
            promotion_0064.get("status") == "CURATED_SFT" and
            promotion_0064.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0064["review"] and
            promotion_0064.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0064.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and
            promotion_0064.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") == {
                "raw": 64,
                "promoted": 45,
                "originalQuarantineViews": 64,
                "reducedCorrectionCandidates": 1,
                "totalQuarantineArtifacts": 65,
            }, "episode 0064 review, promotion, quarantine wording, or synchronized counts mismatch")
    require(entry_0064.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0064.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0064.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0064.get("derivedSftView", {}).get("sha256") == expected_hashes_0064["candidate"] and
            entry_0064.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0064.get("curatorDecision", {}).get("traceId") ==
            "85ebf1f9-b459-4709-800f-497eb157bdcb" and
            entry_0064.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0064["review"] and
            entry_0064.get("promotionEvidence", {}).get("sha256") == expected_hashes_0064["promotion"],
            "episode 0064 manifest promotion or independent-review binding mismatch")
    expected_outputs_0064 = {
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }
    require(candidate_0064.get("outputs") == expected_outputs_0064 and
            review_0064.get("exclusions") == expected_outputs_0064 and
            promotion_0064.get("outputs") == expected_outputs_0064 and
            entry_0064.get("outputs") == expected_outputs_0064 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0064}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0064}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0064}.json").exists(),
            "episode 0064 emitted an unauthorized RL, preference, or evaluation artifact")

    curator_trace_0064 = review_0064.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0064 = {
        name: trace_ref(curator_trace_0064.get(name, {}),
                        "episode 0064 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0064.values()):
        curator_seal_0064 = load(resolved_curator_0064["seal"])
        curator_metadata_0064 = load(resolved_curator_0064["metadata"])
        require(curator_seal_0064.get("complete") is True and
                curator_seal_0064.get("exitCode") == 0 and
                curator_seal_0064.get("eventCount") == 241 and
                curator_seal_0064.get("initialGit", {}).get("head") ==
                "fab60a64d37b5aa675a657d1a601035df119a405" and
                curator_seal_0064.get("finalGit", {}).get("head") ==
                "fab60a64d37b5aa675a657d1a601035df119a405" and
                curator_metadata_0064.get("agent") == "dataset-curator" and
                curator_metadata_0064.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0064.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0064 curator trace provenance mismatch")
        audit_event_chain(resolved_curator_0064["events"], curator_seal_0064,
                          "episode 0064 curator")
        require(audit_event_pairs(resolved_curator_0064["events"],
                                  "episode 0064 curator") == (54, 54, 54),
                "episode 0064 curator tool proof is not 54/54/54")
        curator_events_text_0064 = resolved_curator_0064["events"].read_text(encoding="utf-8")
        for expected_decision_text_0064 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0064["raw"],
            expected_hashes_0064["candidate"],
            expected_hashes_0064["messagesCanonical"],
            expected_hashes_0064["patch"],
            expected_hashes_0064["traceValidation"],
            expected_hashes_0064["verification"],
            "kms-aes-gcm-vocabulary",
            "0063-closed-adr0013-aes-vocabulary",
            '\\"promotedCount\\": 45',
            '\\"totalQuarantineArtifactCount\\": 65',
        ):
            require(expected_decision_text_0064 in curator_events_text_0064,
                    f"episode 0064 curator trace lacks decision binding {expected_decision_text_0064}")

    # Episode 0065: new-subject immutable eight-byte NonceFixedField value.
    episode_id_0065 = "0065-nonce-fixed-field-immutable-eight-byte"
    raw_0065 = raw.get(episode_id_0065, {})
    entry_0065 = by_id.get(episode_id_0065, {})
    candidate_path_0065 = DATASET / f"curated/quarantine/{episode_id_0065}.messages.json"
    promoted_path_0065 = DATASET / f"curated/sft/{episode_id_0065}.messages.json"
    review_path_0065 = DATASET / "artifacts/final-curation/0065-independent-review.json"
    promotion_path_0065 = DATASET / f"artifacts/{episode_id_0065}/sft-promotion.json"
    trace_validation_path_0065 = DATASET / f"artifacts/{episode_id_0065}/trace-validation.json"
    verification_path_0065 = DATASET / f"artifacts/{episode_id_0065}/verification-evidence.json"
    candidate_0065 = load(candidate_path_0065)
    promoted_0065 = load(promoted_path_0065)
    review_0065 = load(review_path_0065)
    promotion_0065 = load(promotion_path_0065)
    trace_validation_0065 = load(trace_validation_path_0065)
    verification_0065 = load(verification_path_0065)
    expected_hashes_0065 = {
        "raw": "8c9eac03ca5c3ca2a5b2d4bfca1809cb5c72ac28b8a7a7a6e89e3aec159d8000",
        "candidate": "7651485879ac8996bc584969ac7957b57d1ee925b6f63c569607df011954cfa3",
        "messagesCanonical": "08a28902c483a3944228b658d191902bd1211d8e9acdb9cb44a5bea7dcb9a12f",
        "patch": "15501404adaa81bd729f4f19c4f8b1ffddfc95abcd8f40603f4da64090d6094c",
        "traceValidation": "7848ae435116a9be3206ac690cd950da67b73a8b8213dfa69bcb325a45497532",
        "verification": "9b567e6a60aed9b256466d0f64b6d7b29222e4f50435dc9305183aeaad11754c",
        "review": "d19dc694f4a64eddc08ab52cb1e1d351ae82575298b0509d2959a3454aa1f4c1",
        "promotion": "d4b52b24049d50c740debcbcdb9f59c11a7b5817f32586c932825ea6cb5f0d14",
    }
    require(digest(DATASET / f"raw/v2/{episode_id_0065}.json") == expected_hashes_0065["raw"],
            "episode 0065 raw hash mismatch")
    require(digest(candidate_path_0065) == expected_hashes_0065["candidate"] and
            digest(promoted_path_0065) == expected_hashes_0065["candidate"] and
            digest(trace_validation_path_0065) == expected_hashes_0065["traceValidation"] and
            digest(verification_path_0065) == expected_hashes_0065["verification"] and
            digest(review_path_0065) == expected_hashes_0065["review"] and
            digest(promotion_path_0065) == expected_hashes_0065["promotion"] and
            review_path_0065.stat().st_size == 10917 and
            promotion_path_0065.stat().st_size == 7457,
            "episode 0065 candidate, promoted export, review, promotion, or evidence hash mismatch")
    require(candidate_0065.get("curationStatus") == "QUARANTINED" and
            candidate_0065.get("quarantine", {}).get("promotionBlocked") is True and
            candidate_0065.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            candidate_0065.get("quarantine", {}).get("reason") ==
            "Mechanically validated minimized derivation remains blocked pending separate read-only curation." and
            candidate_0065.get("derivation", {}).get("selectedToolCalls") == 26 and
            candidate_0065.get("derivation", {}).get("structuredToolPairs") == 26 and
            candidate_0065.get("derivation", {}).get("messageCount") == 54 and
            candidate_0065.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0065["messagesCanonical"] and
            has_sft_tool_structure(candidate_0065),
            "episode 0065 minimized quarantine candidate mismatch")
    candidate_text_0065 = candidate_path_0065.read_text(encoding="utf-8")
    require("/home/" not in candidate_text_0065 and "/tmp/" not in candidate_text_0065 and
            "Full output:" not in candidate_text_0065 and "Output truncated" not in candidate_text_0065,
            "episode 0065 candidate privacy/minimization boundary mismatch")
    checks_0065 = trace_validation_0065.get("checks", {})
    require(checks_0065.get("eventCount") == 347 and
            checks_0065.get("hashChainValid") is True and
            checks_0065.get("assistantToolCalls") == 56 and
            checks_0065.get("toolExecutionStarts") == 56 and
            checks_0065.get("toolExecutionEnds") == 56 and
            checks_0065.get("launcherFingerprintPreBaseline") is True and
            checks_0065.get("newSubjectAbsentAtBase") is True and
            checks_0065.get("describeCreatedInitialSpec") is True and
            checks_0065.get("productionAbsentThroughFirstSpecEditAndStructuralRed") is True and
            checks_0065.get("generationFirstCreatedProduction") is True and
            checks_0065.get("meaningfulStructuralRed") is True and
            checks_0065.get("generatedCompilationRed") is True and
            checks_0065.get("finalSelectedGreen") is True and
            checks_0065.get("fullSubjectGreen") is True and
            checks_0065.get("fullDomainGreenFiftyOne") is True and
            checks_0065.get("mavenReactorGreenFiftyOne") is True and
            checks_0065.get("defensiveInputAndOutputCopies") is True and
            checks_0065.get("byteContentEqualityAndHash") is True and
            checks_0065.get("exactThreePaths") is True and
            checks_0065.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0065 sealed chronology, RED/GREEN, array semantics, scope, or registry checks mismatch")
    require(verification_0065.get("green", {}).get("baseline") == "50/50" and
            verification_0065.get("green", {}).get("selected") == "1/1" and
            verification_0065.get("green", {}).get("completeSubject") == "1/1" and
            verification_0065.get("green", {}).get("fullDomain") == "51/51" and
            verification_0065.get("arrayValueSemantics", {}).get("status") == "PASS" and
            verification_0065.get("scope", {}).get("patchSha256") == expected_hashes_0065["patch"] and
            len(verification_0065.get("scope", {}).get("exactChangedPaths", [])) == 3 and
            verification_0065.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            verification_0065.get("coPartitionWith") == [
                "0063-closed-adr0013-aes-vocabulary",
                "0064-keymetadata-aes-compatibility-eligibility",
            ], "episode 0065 verification or partition evidence mismatch")
    require(raw_0065.get("parentEpisodeId") == "0064-keymetadata-aes-compatibility-eligibility" and
            raw_0065.get("continuationId") == "kms-aes-gcm-vocabulary" and
            entry_0065.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0065.get("coPartitionWith") == [
                "0063-closed-adr0013-aes-vocabulary",
                "0064-keymetadata-aes-compatibility-eligibility",
            ] and entry_0065.get("promotionBlocked") is False and
            entry_0065.get("independentCuratorReviewRequested") is False,
            "episode 0065 raw/manifest partition or curator-promotion mismatch")
    trace_0065 = entry_0065.get("sealedTraceArtifacts", {})
    resolved_0065 = {
        name: trace_ref(trace_0065.get(name, {}), "episode 0065", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0065.values()):
        seal_0065 = load(resolved_0065["seal"])
        metadata_0065 = load(resolved_0065["metadata"])
        require(seal_0065.get("complete") is True and seal_0065.get("exitCode") == 0 and
                seal_0065.get("eventCount") == 347 and
                seal_0065.get("eventsSha256") == trace_0065.get("events", {}).get("sha256") and
                seal_0065.get("metadataSha256") == trace_0065.get("metadata", {}).get("sha256") and
                metadata_0065.get("agent") == "spec-driven" and
                metadata_0065.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0065.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0065 sealed trace provenance mismatch")
        audit_event_chain(resolved_0065["events"], seal_0065, "episode 0065")
        require(audit_event_pairs(resolved_0065["events"], "episode 0065") == (56, 56, 56),
                "episode 0065 tool proof is not 56/56/56")
        require(runtime_tool_registry_fingerprint(resolved_0065["events"], "episode 0065") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0065.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0065 runtime/metadata registry warning mismatch")

    candidate_messages_0065 = candidate_0065.get("messages", [])
    candidate_calls_0065 = [call for message in candidate_messages_0065
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    candidate_tools_0065 = [message for message in candidate_messages_0065
                            if message.get("role") == "tool"]
    require(len(candidate_messages_0065) == 54 and
            len(candidate_calls_0065) == len(candidate_tools_0065) == 26 and
            hashlib.sha256(json.dumps(candidate_messages_0065, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0065["messagesCanonical"] and
            promoted_0065 == candidate_0065 and
            promoted_path_0065.read_bytes() == candidate_path_0065.read_bytes(),
            "episode 0065 export is not the exact reviewed 26-pair/54-message quarantine artifact")

    expected_co_partition_0065 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
    ]
    require(all(value.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
                value.get("coPartitionWith") == expected_co_partition_0065 and
                value.get("futureContinuationsMustRemainInFamily") is True
                for value in (candidate_0065, entry_0065, review_0065, promotion_0065)),
            "episode 0065 partition family or co-partition binding mismatch")
    runtime_fingerprint_0065 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0065 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    require(all(registry.get("runtimeCombinedFingerprint") == runtime_fingerprint_0065 and
                registry.get("metadataCombinedFingerprint") == metadata_fingerprint_0065 and
                registry.get("handoffCombinedFingerprint") == metadata_fingerprint_0065 and
                registry.get("valuesAgree") is False and
                registry.get("valuesPreservedWithoutNormalization") is True
                for registry in (
                    entry_0065.get("toolRegistryProvenance", {}),
                    review_0065.get("toolRegistryProvenance", {}),
                    promotion_0065.get("toolRegistryProvenance", {}),
                )) and any("valuesAgree=false" in issue for issue in candidate_0065.get("knownIssues", [])),
            "episode 0065 runtime/metadata/handoff registry warning was normalized or lost")

    for ref_0065 in review_0065.get("reviewedArtifacts", []):
        local_ref(ref_0065, "episode 0065 curator reviewed artifact")
    local_ref(entry_0065.get("promotionEvidence", {}), "episode 0065 promotion overlay")
    require(review_0065.get("decision") == "CURATED_SFT" and
            review_0065.get("curatorProvenance", {}).get("decisionTraceId") ==
            "0dddd053-ce08-4b54-9e46-81a661c2a9d7" and
            review_0065.get("approvedExport", {}).get("sha256") == expected_hashes_0065["candidate"] and
            review_0065.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0065.get("blockingFindings") == [] and
            promotion_0065.get("status") == "CURATED_SFT" and
            promotion_0065.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0065["review"] and
            promotion_0065.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0065.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0065.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") == {
                "raw": 65,
                "promoted": 46,
                "originalQuarantineViews": 65,
                "reducedCorrectionCandidates": 1,
                "totalQuarantineArtifacts": 66,
            }, "episode 0065 review, promotion, quarantine wording, or synchronized counts mismatch")
    require(entry_0065.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0065.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0065.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0065.get("derivedSftView", {}).get("sha256") == expected_hashes_0065["candidate"] and
            entry_0065.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0065.get("curatorDecision", {}).get("traceId") ==
            "0dddd053-ce08-4b54-9e46-81a661c2a9d7" and
            entry_0065.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0065["review"] and
            entry_0065.get("promotionEvidence", {}).get("sha256") == expected_hashes_0065["promotion"],
            "episode 0065 manifest promotion or independent-review binding mismatch")
    expected_outputs_0065 = {
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }
    require(candidate_0065.get("outputs") == expected_outputs_0065 and
            review_0065.get("exclusions") == expected_outputs_0065 and
            promotion_0065.get("outputs") == expected_outputs_0065 and
            entry_0065.get("outputs") == expected_outputs_0065 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0065}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0065}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0065}.json").exists(),
            "episode 0065 emitted an unauthorized RL, preference, or evaluation artifact")

    curator_trace_0065 = review_0065.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0065 = {
        name: trace_ref(curator_trace_0065.get(name, {}),
                        "episode 0065 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0065.values()):
        curator_seal_0065 = load(resolved_curator_0065["seal"])
        curator_metadata_0065 = load(resolved_curator_0065["metadata"])
        require(curator_seal_0065.get("complete") is True and
                curator_seal_0065.get("exitCode") == 0 and
                curator_seal_0065.get("eventCount") == 247 and
                curator_seal_0065.get("initialGit", {}).get("head") ==
                "f72a4e192598c9f98c8e224719f0456ccce5b47c" and
                curator_seal_0065.get("finalGit", {}).get("head") ==
                "f72a4e192598c9f98c8e224719f0456ccce5b47c" and
                curator_metadata_0065.get("agent") == "dataset-curator" and
                curator_metadata_0065.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0065.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0065 curator trace provenance mismatch")
        audit_event_chain(resolved_curator_0065["events"], curator_seal_0065,
                          "episode 0065 curator")
        require(audit_event_pairs(resolved_curator_0065["events"],
                                  "episode 0065 curator") == (52, 52, 52),
                "episode 0065 curator tool proof is not 52/52/52")
        curator_events_text_0065 = resolved_curator_0065["events"].read_text(encoding="utf-8")
        for expected_decision_text_0065 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0065["raw"],
            expected_hashes_0065["candidate"],
            expected_hashes_0065["messagesCanonical"],
            expected_hashes_0065["patch"],
            expected_hashes_0065["traceValidation"],
            expected_hashes_0065["verification"],
            "kms-aes-gcm-vocabulary",
            "0063-closed-adr0013-aes-vocabulary",
            "0064-keymetadata-aes-compatibility-eligibility",
            '\\"promoted\\": 46',
            '\\"totalQuarantineArtifacts\\": 66',
        ):
            require(expected_decision_text_0065 in curator_events_text_0065,
                    f"episode 0065 curator trace lacks decision binding {expected_decision_text_0065}")

    # Episode 0066 preserves its chronology correction and fresh independent status-only promotion.
    episode_id_0066 = "0066-nonce-high-water-reservation"
    raw_path_0066 = DATASET / f"raw/v2/{episode_id_0066}.json"
    candidate_path_0066 = DATASET / f"curated/quarantine/{episode_id_0066}.messages.json"
    corrected_candidate_path_0066 = DATASET / f"curated/quarantine/{episode_id_0066}.chronology-a3b043d7.messages.json"
    promoted_path_0066 = DATASET / f"curated/sft/{episode_id_0066}.messages.json"
    trace_validation_path_0066 = DATASET / f"artifacts/{episode_id_0066}/trace-validation.json"
    verification_path_0066 = DATASET / f"artifacts/{episode_id_0066}/verification-evidence.json"
    review_path_0066 = DATASET / "artifacts/final-curation/0066-independent-review.json"
    approval_path_0066 = DATASET / "artifacts/final-curation/0066-independent-rereview-approval.json"
    correction_path_0066 = DATASET / f"artifacts/{episode_id_0066}/curator-correction-overlay.json"
    promotion_path_0066 = DATASET / f"artifacts/{episode_id_0066}/sft-promotion.json"
    raw_0066 = load(raw_path_0066)
    candidate_0066 = load(candidate_path_0066)
    corrected_candidate_0066 = load(corrected_candidate_path_0066)
    promoted_0066 = load(promoted_path_0066)
    trace_validation_0066 = load(trace_validation_path_0066)
    verification_0066 = load(verification_path_0066)
    review_0066 = load(review_path_0066)
    approval_0066 = load(approval_path_0066)
    correction_0066 = load(correction_path_0066)
    promotion_0066 = load(promotion_path_0066)
    entry_0066 = by_id.get(episode_id_0066, {})
    expected_hashes_0066 = {
        "raw": "2ff626ee772ba0620abe510844c401fb5e21e37aa6c4b4fb39ba1e203e50692a",
        "candidate": "64a4cd86081f49562356519b4840f65f9ffaee4b3b6473bd67633ff4c3f60089",
        "messagesCanonical": "b5398f904d06b3f766a3183badd99e989db464e5882ac37033cc3b8d8cc3befd",
        "correctedCandidate": "761e97db29b94fb91a3c4e177a2f1a79ef0ceda60688aa54d9fe36f2ce91dbab",
        "correctedMessagesCanonical": "c3c5a15f327fa4b82b185372a37ba39317f22234988d5ffb0785ff750498baa0",
        "patch": "f1026e21b2295f23048e916cdb8b6a06d603989062df298b5d65f4301250e205",
        "traceValidation": "e03f194bdc70529386e1110be072c49735c1f537d02afd23ac59bf9b53fd33ad",
        "verification": "1a686cf484e89e05a14eca1556baa85b7c02d0ff93d38d6b8beb663af03dabe6",
        "review": "3d7c7adc156c44db9d4fdf0af3b0db1cfb25c64e62975050457a840bdb4d0fdc",
        "approval": "851c50dc50c93e8cd53992d0f762bbd2607031ddaa76da8db8971ad78ff2ae65",
        "correction": "e11dba8e1c686af364176ae54d79a828c273b310eb827dcb9390f6832bc66952",
        "promotion": "7ce087353072577abdbc02734b859821ac0fb843a5dedddf34e4d6238460e599",
    }
    require(digest(raw_path_0066) == expected_hashes_0066["raw"] and
            raw_path_0066.stat().st_size == 111824 and
            digest(candidate_path_0066) == expected_hashes_0066["candidate"] and
            candidate_path_0066.stat().st_size == 61145 and
            digest(corrected_candidate_path_0066) == expected_hashes_0066["correctedCandidate"] and
            corrected_candidate_path_0066.stat().st_size == 62452 and
            digest(trace_validation_path_0066) == expected_hashes_0066["traceValidation"] and
            digest(verification_path_0066) == expected_hashes_0066["verification"] and
            digest(review_path_0066) == expected_hashes_0066["review"] and
            review_path_0066.stat().st_size == 8620 and
            digest(approval_path_0066) == expected_hashes_0066["approval"] and
            approval_path_0066.stat().st_size == 15217 and
            digest(correction_path_0066) == expected_hashes_0066["correction"] and
            correction_path_0066.stat().st_size == 10447 and
            digest(promotion_path_0066) == expected_hashes_0066["promotion"] and
            promotion_path_0066.stat().st_size == 9801 and
            digest(promoted_path_0066) == expected_hashes_0066["correctedCandidate"] and
            promoted_path_0066.stat().st_size == 62452 and
            promoted_path_0066.read_bytes() == corrected_candidate_path_0066.read_bytes() and
            promoted_0066 == corrected_candidate_0066,
            "episode 0066 raw, candidates, review, approval, correction, promotion, or validation evidence hash mismatch")
    candidate_messages_0066 = candidate_0066.get("messages", [])
    candidate_calls_0066 = [call for message in candidate_messages_0066
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    candidate_tools_0066 = [message for message in candidate_messages_0066
                            if message.get("role") == "tool"]
    require(candidate_0066.get("curationStatus") == "QUARANTINED" and
            candidate_0066.get("independentApprovalRequired") is True and
            candidate_0066.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and len(candidate_messages_0066) == 50 and
            len(candidate_calls_0066) == len(candidate_tools_0066) == 24 and
            candidate_0066.get("derivation", {}).get("selectedToolCalls") == 24 and
            candidate_0066.get("derivation", {}).get("structuredToolPairs") == 24 and
            candidate_0066.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0066["messagesCanonical"] and
            hashlib.sha256(json.dumps(candidate_messages_0066, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0066["messagesCanonical"] and has_sft_tool_structure(candidate_0066),
            "episode 0066 minimized quarantine candidate shape mismatch")
    candidate_text_0066 = candidate_path_0066.read_text(encoding="utf-8")
    require("/home/" not in candidate_text_0066 and "/tmp/" not in candidate_text_0066 and
            "Full output:" not in candidate_text_0066 and "Output truncated" not in candidate_text_0066,
            "episode 0066 reviewed candidate privacy/minimization boundary mismatch")
    corrected_messages_0066 = corrected_candidate_0066.get("messages", [])
    corrected_calls_0066 = [call for message in corrected_messages_0066
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    corrected_tools_0066 = [message for message in corrected_messages_0066
                            if message.get("role") == "tool"]
    read_call_id_0066 = "call_SDrJRJ1xAQixHUijvjP5h6Kr|fc_0092f442d8a98f1f016a5995c6f6108191a56f0a0bab6b451c"
    bash_call_id_0066 = "call_5lhxVlrgE2413HT3eRLaAsV7|fc_0092f442d8a98f1f016a5995c6f6208191a0df046637d28c2a"
    expected_corrected_messages_0066 = (
        candidate_messages_0066[:24] +
        [{
            "role": "assistant",
            "tool_calls": candidate_messages_0066[24]["tool_calls"] +
                          candidate_messages_0066[26]["tool_calls"],
        }, candidate_messages_0066[25], candidate_messages_0066[27]] +
        candidate_messages_0066[28:]
    )
    require(corrected_candidate_0066.get("curationStatus") == "QUARANTINED" and
            corrected_candidate_0066.get("independentApprovalRequired") is True and
            corrected_candidate_0066.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW",
                "reason": "Causal assistant-boundary chronology is corrected; promotion remains blocked pending fresh independent read-only rereview.",
            } and corrected_messages_0066 == expected_corrected_messages_0066 and
            len(corrected_messages_0066) == 49 and
            Counter(message.get("role") for message in corrected_messages_0066) ==
            Counter({"system": 1, "user": 1, "assistant": 23, "tool": 24}) and
            len(corrected_calls_0066) == len(corrected_tools_0066) == 24 and
            [call.get("id") for call in corrected_messages_0066[24].get("tool_calls", [])] ==
            [read_call_id_0066, bash_call_id_0066] and
            [message.get("tool_call_id") for message in corrected_messages_0066[25:27]] ==
            [read_call_id_0066, bash_call_id_0066] and
            corrected_candidate_0066.get("derivation", {}).get("selectedToolCalls") == 24 and
            corrected_candidate_0066.get("derivation", {}).get("structuredToolPairs") == 24 and
            corrected_candidate_0066.get("derivation", {}).get("messageCount") == 49 and
            corrected_candidate_0066.get("derivation", {}).get("roleCounts") ==
            {"system": 1, "user": 1, "assistant": 23, "tool": 24} and
            corrected_candidate_0066.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0066["correctedMessagesCanonical"] and
            hashlib.sha256(json.dumps(corrected_messages_0066, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0066["correctedMessagesCanonical"] and
            has_sft_tool_structure(corrected_candidate_0066),
            "episode 0066 corrected candidate grouping, source order, counts, or hash mismatch")
    corrected_candidate_text_0066 = corrected_candidate_path_0066.read_text(encoding="utf-8")
    require("/home/" not in corrected_candidate_text_0066 and
            "/tmp/" not in corrected_candidate_text_0066 and
            "Full output:" not in corrected_candidate_text_0066 and
            "Output truncated" not in corrected_candidate_text_0066,
            "episode 0066 corrected candidate privacy/minimization boundary mismatch")
    checks_0066 = trace_validation_0066.get("checks", {})
    require(checks_0066.get("eventCount") == 270 and
            checks_0066.get("hashChainValid") is True and
            checks_0066.get("assistantToolCalls") == 50 and
            checks_0066.get("toolExecutionStarts") == 49 and
            checks_0066.get("toolExecutionEnds") == 49 and
            checks_0066.get("unexecutedAssistantToolCalls") == 1 and
            checks_0066.get("longDurationDisclosed") is True and
            checks_0066.get("largestEventGapMilliseconds") == 10196567 and
            checks_0066.get("launcherFingerprintPreBaseline") is True and
            checks_0066.get("newSubjectAbsentAtBase") is True and
            checks_0066.get("describeCreatedInitialSpec") is True and
            checks_0066.get("productionAbsentThroughFirstSpecEditAndStructuralRed") is True and
            checks_0066.get("generationFirstCreatedProduction") is True and
            checks_0066.get("generatorAmbiguityStoppedBeforeMeaningfulRed") is True and
            checks_0066.get("meaningfulStructuralRed") is True and
            checks_0066.get("generatedCompilationRed") is True and
            checks_0066.get("finalSelectedGreen") is True and
            checks_0066.get("fullSubjectGreen") is True and
            checks_0066.get("fullDomainGreenFiftyTwo") is True and
            checks_0066.get("mavenReactorGreenFiftyTwo") is True and
            checks_0066.get("firstLastExhaustionBigEndianCovered") is True and
            checks_0066.get("immutableReservationValueSemantics") is True and
            checks_0066.get("exactFourPaths") is True and
            checks_0066.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0066 chronology, RED/GREEN, duration, semantics, scope, or registry checks mismatch")
    require(verification_0066.get("green", {}).get("baseline") == "51/51" and
            verification_0066.get("green", {}).get("selected") == "1/1" and
            verification_0066.get("green", {}).get("completeSubject") == "1/1" and
            verification_0066.get("green", {}).get("fullDomain") == "52/52" and
            verification_0066.get("reservationSemantics", {}).get("status") == "PASS" and
            verification_0066.get("reservationSemantics", {}).get("firstSelectedCounter") == 0 and
            verification_0066.get("reservationSemantics", {}).get("lastSelectedCounter") == 4294967295 and
            verification_0066.get("reservationSemantics", {}).get("terminalCode") ==
            "ENCRYPTION_NONCE_EXHAUSTED" and
            verification_0066.get("scope", {}).get("patchSha256") == expected_hashes_0066["patch"] and
            len(verification_0066.get("scope", {}).get("exactChangedPaths", [])) == 4 and
            verification_0066.get("traceDuration", {}).get("largestEventGapMilliseconds") == 10196567,
            "episode 0066 verification, four-path scope, or duration disclosure mismatch")
    expected_co_partition_0066 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
    ]
    require(raw_0066.get("parentEpisodeId") == "0065-nonce-fixed-field-immutable-eight-byte" and
            raw_0066.get("continuationId") == "kms-aes-gcm-vocabulary" and
            entry_0066.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0066.get("coPartitionWith") == expected_co_partition_0066 and
            candidate_0066.get("coPartitionWith") == expected_co_partition_0066 and
            verification_0066.get("coPartitionWith") == expected_co_partition_0066 and
            entry_0066.get("promotionBlocked") is False and
            entry_0066.get("independentCuratorReviewRequested") is False and
            entry_0066.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0066.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0066.get("derivedSftView", {}).get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0066.get("derivedSftView", {}).get("path") ==
            f"docs/dataset/curated/sft/{episode_id_0066}.messages.json" and
            entry_0066.get("derivedSftView", {}).get("sha256") ==
            expected_hashes_0066["correctedCandidate"] and
            entry_0066.get("derivedSftView", {}).get("messageCount") == 49 and
            entry_0066.get("curatorDecision", {}).get("promotionAuthorized") is True and
            entry_0066.get("curatorDecision", {}).get("traceId") ==
            "c5d81bae-f55b-4728-9045-7c50cc5601f0" and
            entry_0066.get("curatorDecision", {}).get("reviewSha256") ==
            expected_hashes_0066["approval"] and
            entry_0066.get("priorCuratorDecision", {}).get("traceId") ==
            "a3b043d7-048c-4599-9402-665c9dca440e" and
            entry_0066.get("priorCuratorDecision", {}).get("promotionAuthorized") is False and
            entry_0066.get("curationCorrection", {}).get("overlaySha256") ==
            expected_hashes_0066["correction"] and
            entry_0066.get("curationCorrection", {}).get("historicalStatus") ==
            "CORRECTED_PENDING_REREVIEW" and
            entry_0066.get("curationCorrection", {}).get("status") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0066.get("promotionEvidence", {}).get("sha256") ==
            expected_hashes_0066["promotion"] and
            entry_0066.get("sftEligibility", {}).get("status") == "APPROVED",
            "episode 0066 raw/manifest partition, correction history, or promotion status mismatch")
    require(review_0066.get("decision") == "NEEDS_HUMAN_REVIEW" and
            review_0066.get("readOnly") is True and
            review_0066.get("curatorProvenance", {}).get("decisionTraceId") ==
            "a3b043d7-048c-4599-9402-665c9dca440e" and
            review_0066.get("curatorProvenance", {}).get("promotionAuthorized") is False and
            review_0066.get("blockingFindings", [{}])[0].get("id") ==
            "PARALLEL_TOOL_CALLS_FALSELY_SERIALIZED" and
            review_0066.get("requiredCorrection", {}).get("expectedRoleCounts") ==
            {"system": 1, "user": 1, "assistant": 23, "tool": 24} and
            review_0066.get("requiredCorrection", {}).get("expectedMessageCount") == 49 and
            review_0066.get("requiredCorrection", {}).get("freshIndependentRereviewRequired") is True and
            review_0066.get("exclusions") == {
                "promotion": "NOT_AUTHORIZED",
                "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED",
                "evaluation": "NOT_EMITTED",
            }, "episode 0066 curator nonapproval review was not persisted exactly")
    corrected_overlay_0066 = correction_0066.get("correctedDerivedCandidate", {})
    preserved_0066 = correction_0066.get("preservedDisclosures", {})
    require(correction_0066.get("status") == "CORRECTED_PENDING_REREVIEW" and
            correction_0066.get("curatorDecision", {}).get("promotionAuthorized") is False and
            correction_0066.get("curatorDecision", {}).get("persistedReview", {}).get("sha256") ==
            expected_hashes_0066["review"] and
            correction_0066.get("immutableSources", {}).get("rawEpisode", {}).get("sha256") ==
            expected_hashes_0066["raw"] and
            correction_0066.get("immutableSources", {}).get("reviewedQuarantinedSft", {}).get("sha256") ==
            expected_hashes_0066["candidate"] and
            corrected_overlay_0066.get("sha256") == expected_hashes_0066["correctedCandidate"] and
            corrected_overlay_0066.get("messagesCanonicalSha256") ==
            expected_hashes_0066["correctedMessagesCanonical"] and
            corrected_overlay_0066.get("messageCount") == 49 and
            corrected_overlay_0066.get("selectedToolCalls") == 24 and
            corrected_overlay_0066.get("structuredToolPairs") == 24 and
            corrected_overlay_0066.get("roleCounts") ==
            {"system": 1, "user": 1, "assistant": 23, "tool": 24} and
            corrected_overlay_0066.get("groupedToolCallIds") ==
            [read_call_id_0066, bash_call_id_0066] and
            corrected_overlay_0066.get("sourceStartSequences") == [159, 160] and
            corrected_overlay_0066.get("sourceEndSequences") == [161, 162] and
            corrected_overlay_0066.get("toolResultsRetainedInSourceOrder") is True and
            correction_0066.get("effectiveStatus", {}).get("promotionBlocked") is True and
            correction_0066.get("freshRereviewHandoff", {}).get("status") ==
            "PENDING_FRESH_INDEPENDENT_REVIEW" and
            correction_0066.get("freshRereviewHandoff", {}).get("artifactSha256") ==
            expected_hashes_0066["correctedCandidate"],
            "episode 0066 correction overlay, immutable bindings, or fresh-rereview handoff mismatch")
    for ref_0066 in approval_0066.get("reviewedArtifacts", []):
        local_ref(ref_0066, "episode 0066 fresh curator reviewed artifact")
    local_ref(approval_0066.get("approvedExport", {}), "episode 0066 approved export")
    local_ref(entry_0066.get("promotionEvidence", {}), "episode 0066 promotion overlay")
    require(approval_0066.get("decision") == "CURATED_SFT" and
            approval_0066.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            approval_0066.get("curatorProvenance", {}).get("decisionTraceId") ==
            "c5d81bae-f55b-4728-9045-7c50cc5601f0" and
            approval_0066.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            approval_0066.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0066["correctedCandidate"] and
            approval_0066.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            approval_0066.get("approvedExport", {}).get("sha256") ==
            expected_hashes_0066["correctedCandidate"] and
            approval_0066.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            approval_0066.get("priorDecisionAndCorrectionChain", {}).get("priorNonapproval", {}).get("reviewSha256") ==
            expected_hashes_0066["review"] and
            approval_0066.get("priorDecisionAndCorrectionChain", {}).get("correction", {}).get("overlaySha256") ==
            expected_hashes_0066["correction"] and
            approval_0066.get("blockingFindings") == [] and
            approval_0066.get("persistenceRequest", {}).get("synchronizeRawCount") == 66 and
            approval_0066.get("persistenceRequest", {}).get("synchronizePromotedCount") == 47 and
            approval_0066.get("persistenceRequest", {}).get("synchronizeOriginalQuarantineViewCount") == 66 and
            approval_0066.get("persistenceRequest", {}).get("synchronizeCorrectionCandidateCount") == 2 and
            approval_0066.get("persistenceRequest", {}).get("synchronizeTotalQuarantineArtifactCount") == 68,
            "episode 0066 fresh independent approval does not bind the exact correction chain and counts")
    require(promotion_0066.get("status") == "CURATED_SFT" and
            promotion_0066.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            promotion_0066.get("rawEpisode", {}).get("sha256") == expected_hashes_0066["raw"] and
            promotion_0066.get("originalReviewedArtifact", {}).get("sha256") ==
            expected_hashes_0066["candidate"] and
            promotion_0066.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0066["correctedCandidate"] and
            promotion_0066.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0066["correctedCandidate"] and
            promotion_0066.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0066.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0066["approval"] and
            promotion_0066.get("correctionBinding", {}).get("priorNonapprovalReviewSha256") ==
            expected_hashes_0066["review"] and
            promotion_0066.get("correctionBinding", {}).get("correctionOverlaySha256") ==
            expected_hashes_0066["correction"] and
            promotion_0066.get("originalQuarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0066.get("correctedQuarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW",
                "reason": "Causal assistant-boundary chronology is corrected; promotion remains blocked pending fresh independent read-only rereview.",
            } and promotion_0066.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") == {
                "raw": 66,
                "promoted": 47,
                "originalQuarantineViews": 66,
                "correctionCandidates": 2,
                "totalQuarantineArtifacts": 68,
            }, "episode 0066 promotion, immutable history, quarantine wording, or counts mismatch")
    require(all(value.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
                value.get("coPartitionWith") == expected_co_partition_0066 and
                value.get("futureContinuationsMustRemainInFamily") is True
                for value in (approval_0066, promotion_0066)),
            "episode 0066 fresh approval or promotion partition binding mismatch")
    runtime_fingerprint_0066 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0066 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    require(all(registry.get("runtimeCombinedFingerprint") == runtime_fingerprint_0066 and
                registry.get("metadataCombinedFingerprint") == metadata_fingerprint_0066 and
                registry.get("handoffCombinedFingerprint") == metadata_fingerprint_0066 and
                registry.get("valuesAgree") is False and
                registry.get("valuesPreservedWithoutNormalization") is True
                for registry in (
                    entry_0066.get("toolRegistryProvenance", {}),
                    verification_0066.get("toolRegistryProvenance", {}),
                    preserved_0066.get("toolRegistryProvenance", {}),
                    approval_0066.get("toolRegistryProvenance", {}),
                    promotion_0066.get("toolRegistryProvenance", {}),
                )) and any("valuesAgree=false" in issue
                           for issue in candidate_0066.get("knownIssues", [])) and
            any("valuesAgree=false" in issue
                for issue in corrected_candidate_0066.get("knownIssues", [])) and
            preserved_0066.get("retryAndDuration", {}).get("largestEventGapMilliseconds") == 10196567 and
            preserved_0066.get("partition", {}).get("partitionFamily") ==
            "kms-aes-gcm-vocabulary" and
            preserved_0066.get("partition", {}).get("coPartitionWith") ==
            expected_co_partition_0066 and
            "Durable allocation" in preserved_0066.get("overclaimBoundary", "") and
            "scenario completion remain unclaimed" in preserved_0066.get("overclaimBoundary", ""),
            "episode 0066 registry, retry, partition, or overclaim disclosure was normalized or lost")
    trace_0066 = entry_0066.get("sealedTraceArtifacts", {})
    resolved_0066 = {
        name: trace_ref(trace_0066.get(name, {}), "episode 0066", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0066.values()):
        seal_0066 = load(resolved_0066["seal"])
        metadata_0066 = load(resolved_0066["metadata"])
        require(seal_0066.get("complete") is True and seal_0066.get("exitCode") == 0 and
                seal_0066.get("eventCount") == 270 and
                seal_0066.get("eventsSha256") == trace_0066.get("events", {}).get("sha256") and
                seal_0066.get("metadataSha256") == trace_0066.get("metadata", {}).get("sha256") and
                metadata_0066.get("agent") == "spec-driven" and
                metadata_0066.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0066.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0066 sealed trace provenance mismatch")
        audit_event_chain(resolved_0066["events"], seal_0066, "episode 0066")
        require(audit_event_pairs(
                    resolved_0066["events"], "episode 0066",
                    allowed_unstarted_assistant_calls=1) == (50, 49, 49),
                "episode 0066 tool proof is not the disclosed 50/49/49 retry shape")
        require(runtime_tool_registry_fingerprint(resolved_0066["events"], "episode 0066") ==
                runtime_fingerprint_0066 and metadata_0066.get("toolRegistryFingerprint") ==
                metadata_fingerprint_0066,
                "episode 0066 runtime/metadata registry warning mismatch")
    curator_trace_0066 = correction_0066.get("curatorDecision", {}).get("sealedTrace", {})
    resolved_curator_0066 = {
        name: trace_ref(curator_trace_0066.get(name, {}), "episode 0066 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0066.values()):
        curator_seal_0066 = load(resolved_curator_0066["seal"])
        curator_metadata_0066 = load(resolved_curator_0066["metadata"])
        require(curator_seal_0066.get("complete") is True and
                curator_seal_0066.get("exitCode") == 0 and
                curator_seal_0066.get("eventCount") == 291 and
                curator_seal_0066.get("eventsSha256") ==
                curator_trace_0066.get("events", {}).get("sha256") and
                curator_seal_0066.get("metadataSha256") ==
                curator_trace_0066.get("metadata", {}).get("sha256") and
                curator_metadata_0066.get("agent") == "dataset-curator" and
                curator_metadata_0066.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0066.get("captureMode") == "RAW_EVENT_STREAM" and
                curator_metadata_0066.get("initialGit", {}).get("head") ==
                "5e3902d02da3c426f1f30771c112fa4737588607",
                "episode 0066 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0066["events"], curator_seal_0066,
                          "episode 0066 curator")
        require(audit_event_pairs(resolved_curator_0066["events"],
                                  "episode 0066 curator") == (57, 57, 57),
                "episode 0066 curator tool proof is not 57/57/57")
        curator_events_text_0066 = resolved_curator_0066["events"].read_text(encoding="utf-8")
        for expected_decision_text_0066 in (
            "PARALLEL_TOOL_CALLS_FALSELY_SERIALIZED",
            read_call_id_0066,
            bash_call_id_0066,
            '\\"assistant\\": 23',
            '\\"tool\\": 24',
            '\\"expectedMessageCount\\": 49',
            '\\"promotionAuthorized\\": false',
            "CORRECTED_PENDING_REREVIEW",
        ):
            require(expected_decision_text_0066 in curator_events_text_0066,
                    f"episode 0066 curator trace lacks correction binding {expected_decision_text_0066}")
    fresh_curator_trace_0066 = approval_0066.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_fresh_curator_0066 = {
        name: trace_ref(fresh_curator_trace_0066.get(name, {}),
                        "episode 0066 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0066.values()):
        fresh_curator_seal_0066 = load(resolved_fresh_curator_0066["seal"])
        fresh_curator_metadata_0066 = load(resolved_fresh_curator_0066["metadata"])
        require(fresh_curator_seal_0066.get("complete") is True and
                fresh_curator_seal_0066.get("exitCode") == 0 and
                fresh_curator_seal_0066.get("eventCount") == 270 and
                fresh_curator_seal_0066.get("eventsSha256") ==
                fresh_curator_trace_0066.get("events", {}).get("sha256") and
                fresh_curator_seal_0066.get("metadataSha256") ==
                fresh_curator_trace_0066.get("metadata", {}).get("sha256") and
                fresh_curator_seal_0066.get("initialGit", {}).get("head") ==
                "f4edbb2190c96863b33b682eb48990f6d88ecd34" and
                fresh_curator_seal_0066.get("finalGit", {}).get("head") ==
                "f4edbb2190c96863b33b682eb48990f6d88ecd34" and
                fresh_curator_metadata_0066.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0066.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0066.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0066 fresh curator sealed trace provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0066["events"], fresh_curator_seal_0066,
                          "episode 0066 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0066["events"],
                                  "episode 0066 fresh curator") == (62, 62, 62),
                "episode 0066 fresh curator tool proof is not 62/62/62")
        fresh_curator_events_text_0066 = resolved_fresh_curator_0066["events"].read_text(
            encoding="utf-8")
        for expected_decision_text_0066 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            '\\"promotionAuthorized\\": true',
            expected_hashes_0066["raw"],
            expected_hashes_0066["candidate"],
            expected_hashes_0066["correctedCandidate"],
            expected_hashes_0066["correctedMessagesCanonical"],
            expected_hashes_0066["review"],
            expected_hashes_0066["correction"],
            expected_hashes_0066["patch"],
            "PASS_SOURCE_158_CALLS_GROUPED_RESULTS_161_162_SOURCE_ORDER",
            "PASS_VALUES_AGREE_FALSE",
            "kms-aes-gcm-vocabulary",
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW",
        ):
            require(expected_decision_text_0066 in fresh_curator_events_text_0066,
                    f"episode 0066 fresh curator trace lacks approval binding {expected_decision_text_0066}")
    expected_outputs_0066 = {
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }
    require(candidate_0066.get("outputs") == expected_outputs_0066 and
            corrected_candidate_0066.get("outputs") == expected_outputs_0066 and
            approval_0066.get("exclusions") == expected_outputs_0066 and
            promotion_0066.get("outputs") == expected_outputs_0066 and
            entry_0066.get("outputs") == expected_outputs_0066 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0066}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0066}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0066}.json").exists(),
            "episode 0066 emitted an unauthorized RL, preference, or evaluation artifact")

    # Episode 0067: exact byte-reviewed MAGRAEAD v1 envelope promotion.
    episode_id_0067 = "0067-magraead-v1-envelope"
    raw_path_0067 = DATASET / f"raw/v2/{episode_id_0067}.json"
    candidate_path_0067 = DATASET / f"curated/quarantine/{episode_id_0067}.messages.json"
    promoted_path_0067 = DATASET / f"curated/sft/{episode_id_0067}.messages.json"
    trace_validation_path_0067 = DATASET / f"artifacts/{episode_id_0067}/trace-validation.json"
    verification_path_0067 = DATASET / f"artifacts/{episode_id_0067}/verification-evidence.json"
    patch_path_0067 = DATASET / f"artifacts/{episode_id_0067}/worktree.patch"
    review_path_0067 = DATASET / "artifacts/final-curation/0067-independent-review.json"
    promotion_path_0067 = DATASET / f"artifacts/{episode_id_0067}/sft-promotion.json"
    raw_0067 = load(raw_path_0067)
    candidate_0067 = load(candidate_path_0067)
    promoted_0067 = load(promoted_path_0067)
    trace_validation_0067 = load(trace_validation_path_0067)
    verification_0067 = load(verification_path_0067)
    review_0067 = load(review_path_0067)
    promotion_0067 = load(promotion_path_0067)
    entry_0067 = by_id.get(episode_id_0067, {})
    expected_hashes_0067 = {
        "raw": "75e4f09f150ec7759c75895b473191725f26b3854e0be5f9b3d42c20c7d51fab",
        "candidate": "f0d714e19bee2855a49f4bebe2ea9e96b5b6fec0422d738ba94d7633e012ffab",
        "messagesCanonical": "b61755333d61867952d6c0a2c42abf802c44aa5cf926087d9e055b6aa3d05615",
        "patch": "b997236303eb533b678ae922f4d6a6acc448f562791813729a75c0b57efbdc3e",
        "traceValidation": "eb7fc2f81675be359f6ce46632f8c40e8ac61892379321ae989a22fd2f4cdf29",
        "verification": "f48c617e972479d13de82db480294ffbd5fc6a068e6f274c39af06b7fb67ea46",
        "review": "1bd598c0e10081efb941eedec11b1d7f230333966d019ecb9107fd4e9f5b26b9",
        "promotion": "75581029f852bf75a25c462ca3c919981f737bfbef8b244c6c1ce526d149bee8",
    }
    require(digest(raw_path_0067) == expected_hashes_0067["raw"] and
            raw_path_0067.stat().st_size == 179319 and
            digest(candidate_path_0067) == expected_hashes_0067["candidate"] and
            candidate_path_0067.stat().st_size == 100703 and
            digest(promoted_path_0067) == expected_hashes_0067["candidate"] and
            promoted_path_0067.stat().st_size == 100703 and
            promoted_path_0067.read_bytes() == candidate_path_0067.read_bytes() and
            promoted_0067 == candidate_0067 and
            digest(patch_path_0067) == expected_hashes_0067["patch"] and
            digest(trace_validation_path_0067) == expected_hashes_0067["traceValidation"] and
            digest(verification_path_0067) == expected_hashes_0067["verification"] and
            digest(review_path_0067) == expected_hashes_0067["review"] and
            review_path_0067.stat().st_size == 12997 and
            digest(promotion_path_0067) == expected_hashes_0067["promotion"] and
            promotion_path_0067.stat().st_size == 8522,
            "episode 0067 raw, candidate/export, review, promotion, patch, or validation hash mismatch")
    candidate_messages_0067 = candidate_0067.get("messages", [])
    candidate_calls_0067 = [call for message in candidate_messages_0067
                            if message.get("role") == "assistant"
                            for call in message.get("tool_calls", [])]
    candidate_tools_0067 = [message for message in candidate_messages_0067
                            if message.get("role") == "tool"]
    require(candidate_0067.get("curationStatus") == "QUARANTINED" and
            candidate_0067.get("independentApprovalRequired") is True and
            candidate_0067.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and len(candidate_messages_0067) == 78 and
            Counter(message.get("role") for message in candidate_messages_0067) ==
            Counter({"system": 1, "user": 1, "assistant": 38, "tool": 38}) and
            len(candidate_calls_0067) == len(candidate_tools_0067) == 38 and
            candidate_0067.get("derivation", {}).get("selectedToolCalls") == 38 and
            candidate_0067.get("derivation", {}).get("structuredToolPairs") == 38 and
            candidate_0067.get("derivation", {}).get("messageCount") == 78 and
            candidate_0067.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0067["messagesCanonical"] and
            hashlib.sha256(json.dumps(candidate_messages_0067, sort_keys=True,
                                      separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest() ==
            expected_hashes_0067["messagesCanonical"] and has_sft_tool_structure(candidate_0067),
            "episode 0067 exact 38-pair/78-message quarantine candidate mismatch")
    candidate_text_0067 = candidate_path_0067.read_text(encoding="utf-8")
    require("/home/" not in candidate_text_0067 and "/tmp/" not in candidate_text_0067 and
            "Full output:" not in candidate_text_0067 and "Output truncated" not in candidate_text_0067,
            "episode 0067 candidate privacy/minimization boundary mismatch")
    checks_0067 = trace_validation_0067.get("checks", {})
    require(checks_0067.get("eventCount") == 641 and
            checks_0067.get("hashChainValid") is True and
            checks_0067.get("assistantToolCalls") == 105 and
            checks_0067.get("toolExecutionStarts") == 105 and
            checks_0067.get("toolExecutionEnds") == 105 and
            checks_0067.get("launcherFingerprintPreBaseline") is True and
            checks_0067.get("newSubjectAbsentAtBase") is True and
            checks_0067.get("describeCreatedInitialSpec") is True and
            checks_0067.get("productionAbsentThroughFirstSpecEditAndStructuralRed") is True and
            checks_0067.get("generationFirstCreatedProduction") is True and
            checks_0067.get("generatorAmbiguityStopsBeforeMeaningfulRed") == 4 and
            checks_0067.get("boundedGeneratorEvidenceCorrectionsPreservedBehavior") is True and
            checks_0067.get("meaningfulStructuralRed") is True and
            checks_0067.get("generatedCompilationRed") is True and
            checks_0067.get("cleanGeneratedRedAfterSpecOnlyOverloadCorrection") is True and
            checks_0067.get("proxyArrayFailureAndBehaviorPreservingCorrectionDisclosed") is True and
            checks_0067.get("finalSelectedGreen") is True and
            checks_0067.get("fullSubjectGreen") is True and
            checks_0067.get("fullDomainGreenFiftyThree") is True and
            checks_0067.get("mavenReactorGreenFiftyThree") is True and
            checks_0067.get("exactThreePaths") is True and
            checks_0067.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0067 sealed generator/RED/GREEN chronology, scope, or registry checks mismatch")
    require(verification_0067.get("green", {}).get("baseline") == "52/52" and
            verification_0067.get("green", {}).get("selected") == "1/1" and
            verification_0067.get("green", {}).get("completeSubject") == "1/1" and
            verification_0067.get("green", {}).get("fullDomain") == "53/53" and
            verification_0067.get("formatSemantics", {}).get("checkedTotalsBeforeSliceCopyAllocation") is True and
            verification_0067.get("canonicalAad", {}).get("status") == "PASS" and
            verification_0067.get("roundTripAndValueSemantics", {}).get("status") == "PASS" and
            verification_0067.get("scope", {}).get("patchSha256") == expected_hashes_0067["patch"] and
            len(verification_0067.get("scope", {}).get("exactChangedPaths", [])) == 3 and
            verification_0067.get("overclaimAnalysis", {}).get("status") == "PASS",
            "episode 0067 envelope semantics, three-path scope, or overclaim boundary mismatch")
    expected_co_partition_0067 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
    ]
    require(raw_0067.get("parentEpisodeId") == "0066-nonce-high-water-reservation" and
            raw_0067.get("continuationId") == "kms-aes-gcm-vocabulary" and
            all(value.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
                value.get("coPartitionWith") == expected_co_partition_0067 and
                value.get("futureContinuationsMustRemainInFamily") is True
                for value in (candidate_0067, entry_0067, review_0067, promotion_0067)) and
            verification_0067.get("coPartitionWith") == expected_co_partition_0067,
            "episode 0067 partition family or co-partition binding mismatch")
    runtime_fingerprint_0067 = "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d"
    metadata_fingerprint_0067 = "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5"
    require(all(registry.get("runtimeCombinedFingerprint") == runtime_fingerprint_0067 and
                registry.get("metadataCombinedFingerprint") == metadata_fingerprint_0067 and
                registry.get("handoffCombinedFingerprint") == metadata_fingerprint_0067 and
                registry.get("valuesAgree") is False and
                registry.get("valuesPreservedWithoutNormalization") is True
                for registry in (
                    entry_0067.get("toolRegistryProvenance", {}),
                    verification_0067.get("toolRegistryProvenance", {}),
                    review_0067.get("toolRegistryProvenance", {}),
                    promotion_0067.get("toolRegistryProvenance", {}),
                )) and any("valuesAgree=false" in issue for issue in candidate_0067.get("knownIssues", [])),
            "episode 0067 registry mismatch was normalized or lost")
    for ref_0067 in review_0067.get("reviewedArtifacts", []):
        local_ref(ref_0067, "episode 0067 curator reviewed artifact")
    local_ref(review_0067.get("approvedExport", {}), "episode 0067 approved export")
    local_ref(entry_0067.get("promotionEvidence", {}), "episode 0067 promotion overlay")
    require(review_0067.get("decision") == "CURATED_SFT" and
            review_0067.get("curatorProvenance", {}).get("decisionTraceId") ==
            "94b20174-28a8-4aa5-ba72-63aaa8c1f948" and
            review_0067.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            review_0067.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0067["candidate"] and
            review_0067.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0067.get("approvedExport", {}).get("sha256") == expected_hashes_0067["candidate"] and
            review_0067.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0067.get("blockingFindings") == [] and
            review_0067.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            review_0067.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            review_0067.get("persistenceRequest", {}).get("synchronizeRawCount") == 67 and
            review_0067.get("persistenceRequest", {}).get("synchronizePromotedCount") == 48 and
            review_0067.get("persistenceRequest", {}).get("synchronizeOriginalQuarantineViewCount") == 67 and
            review_0067.get("persistenceRequest", {}).get("synchronizeCorrectionCandidateCount") == 2 and
            review_0067.get("persistenceRequest", {}).get("synchronizeTotalQuarantineArtifactCount") == 69,
            "episode 0067 independent approval does not bind exact bytes, partial coverage, or counts")
    require(promotion_0067.get("status") == "CURATED_SFT" and
            promotion_0067.get("rawEpisode", {}).get("sha256") == expected_hashes_0067["raw"] and
            promotion_0067.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0067["candidate"] and
            promotion_0067.get("promotedArtifact", {}).get("sha256") == expected_hashes_0067["candidate"] and
            promotion_0067.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0067.get("independentCuration", {}).get("reviewSha256") == expected_hashes_0067["review"] and
            promotion_0067.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0067.get("chronologyPreservation", {}).get("preGenerationFrameworkStops") == 4 and
            promotion_0067.get("chronologyPreservation", {}).get("generatedCompilationRed") is True and
            promotion_0067.get("chronologyPreservation", {}).get("proxyArrayReferenceEqualityFailure") is True and
            promotion_0067.get("persistenceSynchronization", {}).get("auditValidatorCountsAfterPromotion") == {
                "raw": 67,
                "promoted": 48,
                "originalQuarantineViews": 67,
                "correctionCandidates": 2,
                "totalQuarantineArtifacts": 69,
            }, "episode 0067 promotion, quarantine wording, chronology, or counts mismatch")
    require(entry_0067.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0067.get("promotionBlocked") is False and
            entry_0067.get("independentCuratorReviewRequested") is False and
            entry_0067.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0067.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0067.get("derivedSftView", {}).get("sha256") == expected_hashes_0067["candidate"] and
            entry_0067.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0067.get("curatorDecision", {}).get("traceId") ==
            "94b20174-28a8-4aa5-ba72-63aaa8c1f948" and
            entry_0067.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0067["review"] and
            entry_0067.get("promotionEvidence", {}).get("sha256") == expected_hashes_0067["promotion"] and
            entry_0067.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            entry_0067.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED",
            "episode 0067 manifest promotion, review binding, or partial evidence boundary mismatch")
    expected_outputs_0067 = {
        "rl": "NOT_EMITTED",
        "preference": "NOT_EMITTED",
        "evaluation": "NOT_EMITTED",
    }
    require(candidate_0067.get("outputs") == expected_outputs_0067 and
            review_0067.get("exclusions") == expected_outputs_0067 and
            promotion_0067.get("outputs") == expected_outputs_0067 and
            entry_0067.get("outputs") == expected_outputs_0067 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0067}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0067}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0067}.json").exists(),
            "episode 0067 emitted an unauthorized RL, preference, or evaluation artifact")
    trace_0067 = entry_0067.get("sealedTraceArtifacts", {})
    resolved_0067 = {
        name: trace_ref(trace_0067.get(name, {}), "episode 0067", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0067.values()):
        seal_0067 = load(resolved_0067["seal"])
        metadata_0067 = load(resolved_0067["metadata"])
        require(seal_0067.get("complete") is True and seal_0067.get("exitCode") == 0 and
                seal_0067.get("eventCount") == 641 and
                seal_0067.get("eventsSha256") == trace_0067.get("events", {}).get("sha256") and
                seal_0067.get("metadataSha256") == trace_0067.get("metadata", {}).get("sha256") and
                metadata_0067.get("agent") == "spec-driven" and
                metadata_0067.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0067.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0067 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0067["events"], seal_0067, "episode 0067")
        require(audit_event_pairs(resolved_0067["events"], "episode 0067") == (105, 105, 105),
                "episode 0067 source tool proof is not 105/105/105")
        require(runtime_tool_registry_fingerprint(resolved_0067["events"], "episode 0067") ==
                runtime_fingerprint_0067 and metadata_0067.get("toolRegistryFingerprint") ==
                metadata_fingerprint_0067,
                "episode 0067 source runtime/metadata registry warning mismatch")
    curator_trace_0067 = review_0067.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0067 = {
        name: trace_ref(curator_trace_0067.get(name, {}),
                        "episode 0067 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0067.values()):
        curator_seal_0067 = load(resolved_curator_0067["seal"])
        curator_metadata_0067 = load(resolved_curator_0067["metadata"])
        require(curator_seal_0067.get("complete") is True and
                curator_seal_0067.get("exitCode") == 0 and
                curator_seal_0067.get("eventCount") == 218 and
                curator_seal_0067.get("eventsSha256") ==
                curator_trace_0067.get("events", {}).get("sha256") and
                curator_seal_0067.get("metadataSha256") ==
                curator_trace_0067.get("metadata", {}).get("sha256") and
                curator_seal_0067.get("initialGit", {}).get("head") ==
                "51e49cffc22a89a036bdd40e13502042093e92fb" and
                curator_seal_0067.get("finalGit", {}).get("head") ==
                "51e49cffc22a89a036bdd40e13502042093e92fb" and
                curator_metadata_0067.get("agent") == "dataset-curator" and
                curator_metadata_0067.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0067.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0067 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0067["events"], curator_seal_0067,
                          "episode 0067 curator")
        require(audit_event_pairs(resolved_curator_0067["events"],
                                  "episode 0067 curator") == (53, 53, 53),
                "episode 0067 curator tool proof is not 53/53/53")
        curator_events_text_0067 = resolved_curator_0067["events"].read_text(encoding="utf-8")
        for expected_decision_text_0067 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"PROMOTE_BYTE_IDENTICAL_CANDIDATE\\"',
            '\\"requestedPersistedOverlayStatus\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0067["raw"],
            expected_hashes_0067["candidate"],
            expected_hashes_0067["messagesCanonical"],
            expected_hashes_0067["patch"],
            expected_hashes_0067["traceValidation"],
            expected_hashes_0067["verification"],
            "selected38PairSourceMappingAndChronology",
            "canonicalRequirementsAndPartialDomainCoverage",
            "kms-aes-gcm-vocabulary",
            "0066-nonce-high-water-reservation",
        ):
            require(expected_decision_text_0067 in curator_events_text_0067,
                    f"episode 0067 curator trace lacks approval binding {expected_decision_text_0067}")

    # Episode 0068: exact byte-reviewed AES key-use audit-event promotion.
    episode_id_0068 = "0068-aes-key-use-audit-event"
    raw_path_0068 = DATASET / f"raw/v2/{episode_id_0068}.json"
    candidate_path_0068 = DATASET / f"curated/quarantine/{episode_id_0068}.messages.json"
    promoted_path_0068 = DATASET / f"curated/sft/{episode_id_0068}.messages.json"
    trace_validation_path_0068 = DATASET / f"artifacts/{episode_id_0068}/trace-validation.json"
    verification_path_0068 = DATASET / f"artifacts/{episode_id_0068}/verification-evidence.json"
    review_path_0068 = DATASET / "artifacts/final-curation/0068-independent-review.json"
    promotion_path_0068 = DATASET / f"artifacts/{episode_id_0068}/sft-promotion.json"
    raw_0068 = raw.get(episode_id_0068, {})
    candidate_0068 = load(candidate_path_0068)
    promoted_0068 = load(promoted_path_0068)
    trace_validation_0068 = load(trace_validation_path_0068)
    verification_0068 = load(verification_path_0068)
    review_0068 = load(review_path_0068)
    promotion_0068 = load(promotion_path_0068)
    entry_0068 = by_id.get(episode_id_0068, {})
    expected_hashes_0068 = {
        "raw": "c8fb033cf917d8723df98428b5e7e01be2fe5f70ca6ab34450153512bf63aa70",
        "candidate": "559dde9e54613038c3f8f5f084351ab2f4a90b7647dbdcadcaec5fab49695f85",
        "messagesCanonical": "9aa7c28e9bc1a8799414a8fca2054c23922d8e09a9762e84f54f3929c73e1c25",
        "patch": "3d5a4ae9ae856a574d545ea4e975a025a44a8487e69f806b0b107509515dad9e",
        "traceValidation": "52417172901f42fb5208002c26480b87c6dd837a4ac36e2f2d11a6fd431a091d",
        "verification": "a87bcd01cd4c7b734a038fed0852bbb808fb17e773d9e0caaa451e9d3cf8b9d6",
        "review": "0cf9f3b4fcd64bd724aba15597497d09fe7885e2d4a24736c78db5d2fd143be6",
        "promotion": "68ddbf932fd092e05e3773322b4b2d8f6caef413c9abf2ec467d2567a862ed2f",
    }
    require(digest(raw_path_0068) == expected_hashes_0068["raw"] and
            digest(candidate_path_0068) == expected_hashes_0068["candidate"] and
            digest(promoted_path_0068) == expected_hashes_0068["candidate"] and
            promoted_path_0068.read_bytes() == candidate_path_0068.read_bytes() and
            promoted_0068 == candidate_0068 and
            digest(trace_validation_path_0068) == expected_hashes_0068["traceValidation"] and
            digest(verification_path_0068) == expected_hashes_0068["verification"] and
            digest(review_path_0068) == expected_hashes_0068["review"] and
            review_path_0068.stat().st_size == 13233 and
            digest(promotion_path_0068) == expected_hashes_0068["promotion"] and
            promotion_path_0068.stat().st_size == 8950 and
            digest(DATASET / f"artifacts/{episode_id_0068}/worktree.patch") == expected_hashes_0068["patch"],
            "episode 0068 immutable, export, review, or promotion artifact hashes mismatch")
    canonical_messages_0068 = hashlib.sha256(json.dumps(
        candidate_0068.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    require(canonical_messages_0068 == expected_hashes_0068["messagesCanonical"] and
            candidate_0068.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0068["messagesCanonical"] and
            candidate_0068.get("derivation", {}).get("selectedToolCalls") == 33 and
            candidate_0068.get("derivation", {}).get("structuredToolPairs") == 33 and
            candidate_0068.get("derivation", {}).get("messageCount") == 68 and
            len(candidate_0068.get("messages", [])) == 68 and
            has_sft_tool_structure(candidate_0068),
            "episode 0068 candidate shape, structure, or canonical message hash mismatch")
    require(raw_0068.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0068.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0068.get("provenance", {}).get("promptVersion") == "bdd-java-spec-driven-v9" and
            raw_0068.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0068.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0068.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW" and not raw_exit_code_contradictions(raw_0068),
            "episode 0068 raw provenance, curation, termination, or exit-code evidence mismatch")
    require(trace_validation_0068.get("checks", {}).get("hashChainValid") is True and
            trace_validation_0068.get("checks", {}).get("eventCount") == 364 and
            trace_validation_0068.get("checks", {}).get("assistantToolCalls") == 65 and
            trace_validation_0068.get("checks", {}).get("toolExecutionStarts") == 65 and
            trace_validation_0068.get("checks", {}).get("toolExecutionEnds") == 65 and
            trace_validation_0068.get("checks", {}).get("generationFirstCreatedAllThreeProductionSubjects") is True and
            trace_validation_0068.get("checks", {}).get("singleCoherentMultiTypeEventBehavior") is True and
            trace_validation_0068.get("checks", {}).get("fullDomainGreenFiftyFour") is True and
            trace_validation_0068.get("checks", {}).get("exactSevenPaths") is True and
            trace_validation_0068.get("checks", {}).get("zeroPendingDryRunSkippedDiagnosticsDisclosedNotGreen") is True,
            "episode 0068 seal, generation, atomicity, RED/GREEN, diagnostic, or scope checks mismatch")
    require(verification_0068.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0068.get("callerIdentity", {}).get("maximumStrictUtf8Bytes") == 512 and
            verification_0068.get("typedMatching", {}).get("typeMapping") == {
                "ENCRYPT": "KEY_USED_FOR_ENCRYPT", "DECRYPT": "KEY_USED_FOR_DECRYPT"} and
            verification_0068.get("secrecyReflection", {}).get("status") == "PASS" and
            len(verification_0068.get("scope", {}).get("exactChangedPaths", [])) == 7 and
            verification_0068.get("partitionFamily") == "kms-aes-gcm-vocabulary",
            "episode 0068 behavior atomicity, strict caller/type, reflection secrecy, scope, or partition mismatch")
    expected_co_partition_0068 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
    ]
    require(candidate_0068.get("curationStatus") == "QUARANTINED" and
            candidate_0068.get("independentApprovalRequired") is True and
            candidate_0068.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and candidate_0068.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0068 immutable quarantine wording or output exclusions changed")
    for ref_0068 in review_0068.get("reviewedArtifacts", []):
        local_ref(ref_0068, "episode 0068 curator reviewed artifact")
    local_ref(review_0068.get("approvedExport", {}), "episode 0068 approved export")
    local_ref(entry_0068.get("promotionEvidence", {}), "episode 0068 promotion overlay")
    require(review_0068.get("decision") == "CURATED_SFT" and
            review_0068.get("curatorProvenance", {}).get("decisionTraceId") ==
            "183bc7db-a492-41fd-91e0-3d219131a3d9" and
            review_0068.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            review_0068.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0068["candidate"] and
            review_0068.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0068.get("approvedExport", {}).get("sha256") == expected_hashes_0068["candidate"] and
            review_0068.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0068.get("blockingFindings") == [] and
            review_0068.get("replayValidation", {}).get("status") == "NOT_CLAIMED_BY_CURATOR" and
            review_0068.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            review_0068.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            review_0068.get("persistenceRequest", {}).get("synchronizeRawCount") == 68 and
            review_0068.get("persistenceRequest", {}).get("synchronizePromotedCount") == 49 and
            review_0068.get("persistenceRequest", {}).get("synchronizeOriginalQuarantineViewCount") == 68 and
            review_0068.get("persistenceRequest", {}).get("synchronizeCorrectionCandidateCount") == 2 and
            review_0068.get("persistenceRequest", {}).get("synchronizeTotalQuarantineArtifactCount") == 70,
            "episode 0068 independent approval does not bind exact bytes, warnings, partial coverage, or counts")
    require(promotion_0068.get("status") == "CURATED_SFT" and
            promotion_0068.get("rawEpisode", {}).get("sha256") == expected_hashes_0068["raw"] and
            promotion_0068.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0068["candidate"] and
            promotion_0068.get("promotedArtifact", {}).get("sha256") == expected_hashes_0068["candidate"] and
            promotion_0068.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0068.get("independentCuration", {}).get("reviewSha256") == expected_hashes_0068["review"] and
            promotion_0068.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0068.get("chronologyPreservation", {}).get(
                "zeroPendingDryRunSkippedDiagnosticsPreservedNotGreen") is True and
            promotion_0068.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") == {
                    "raw": 68,
                    "promoted": 49,
                    "originalQuarantineViews": 68,
                    "correctionCandidates": 2,
                    "totalQuarantineArtifacts": 70,
                },
            "episode 0068 promotion, quarantine wording, diagnostic warning, or counts mismatch")
    require(entry_0068.get("sha256") == expected_hashes_0068["raw"] and
            entry_0068.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0068.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0068.get("promotionBlocked") is False and
            entry_0068.get("independentCuratorReviewRequested") is False and
            entry_0068.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0068.get("derivedSftView", {}).get("sha256") == expected_hashes_0068["candidate"] and
            entry_0068.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0068.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0068.get("curatorDecision", {}).get("traceId") ==
            "183bc7db-a492-41fd-91e0-3d219131a3d9" and
            entry_0068.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0068["review"] and
            entry_0068.get("promotionEvidence", {}).get("sha256") == expected_hashes_0068["promotion"] and
            entry_0068.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0068.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            entry_0068.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            entry_0068.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0068.get("coPartitionWith") == expected_co_partition_0068,
            "episode 0068 manifest promotion, review binding, warnings, or partition mismatch")
    require(entry_0068.get("outputs") == {
                "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"} and
            review_0068.get("exclusions") == {
                "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"} and
            promotion_0068.get("outputs") == {
                "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"} and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0068}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0068}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0068}.json").exists(),
            "episode 0068 emitted an unauthorized RL, preference, or evaluation artifact")
    trace_0068 = entry_0068.get("sealedTraceArtifacts", {})
    resolved_0068 = {
        name: trace_ref(trace_0068.get(name, {}), "episode 0068", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0068.values()):
        seal_0068 = load(resolved_0068["seal"])
        metadata_0068 = load(resolved_0068["metadata"])
        require(seal_0068.get("complete") is True and seal_0068.get("exitCode") == 0 and
                seal_0068.get("eventCount") == 364 and
                seal_0068.get("eventsSha256") == trace_0068.get("events", {}).get("sha256") and
                seal_0068.get("metadataSha256") == trace_0068.get("metadata", {}).get("sha256") and
                metadata_0068.get("agent") == "spec-driven" and
                metadata_0068.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0068.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0068 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0068["events"], seal_0068, "episode 0068")
        require(audit_event_pairs(resolved_0068["events"], "episode 0068") == (65, 65, 65),
                "episode 0068 source tool proof is not 65/65/65")
        require(runtime_tool_registry_fingerprint(resolved_0068["events"], "episode 0068") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0068.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0068 source runtime/metadata registry warning mismatch")
    curator_trace_0068 = review_0068.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0068 = {
        name: trace_ref(curator_trace_0068.get(name, {}),
                        "episode 0068 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0068.values()):
        curator_seal_0068 = load(resolved_curator_0068["seal"])
        curator_metadata_0068 = load(resolved_curator_0068["metadata"])
        require(curator_seal_0068.get("complete") is True and
                curator_seal_0068.get("exitCode") == 0 and
                curator_seal_0068.get("eventCount") == 245 and
                curator_seal_0068.get("eventsSha256") ==
                curator_trace_0068.get("events", {}).get("sha256") and
                curator_seal_0068.get("metadataSha256") ==
                curator_trace_0068.get("metadata", {}).get("sha256") and
                curator_seal_0068.get("initialGit", {}).get("head") ==
                "5e46e94ee78af45153a4209d605bd151bd7d3738" and
                curator_seal_0068.get("finalGit", {}).get("head") ==
                "5e46e94ee78af45153a4209d605bd151bd7d3738" and
                curator_metadata_0068.get("agent") == "dataset-curator" and
                curator_metadata_0068.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0068.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0068 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0068["events"], curator_seal_0068,
                          "episode 0068 curator")
        require(audit_event_pairs(resolved_curator_0068["events"],
                                  "episode 0068 curator") == (62, 62, 62),
                "episode 0068 curator tool proof is not 62/62/62")
        curator_events_text_0068 = resolved_curator_0068["events"].read_text(encoding="utf-8")
        for expected_decision_text_0068 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            '\\"status\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0068["raw"],
            expected_hashes_0068["candidate"],
            expected_hashes_0068["messagesCanonical"],
            expected_hashes_0068["patch"],
            expected_hashes_0068["traceValidation"],
            expected_hashes_0068["verification"],
            "PASS_NO_SELECTED_PARALLEL_GROUPS",
            "PASS_PARTIAL_DOMAIN_NO_SCENARIO_COMPLETION",
            "kms-aes-gcm-vocabulary",
            "0067-magraead-v1-envelope",
        ):
            require(expected_decision_text_0068 in curator_events_text_0068,
                    f"episode 0068 curator trace lacks approval binding {expected_decision_text_0068}")

    # Episode 0069: exact byte-reviewed AES operation failure-code vocabulary promotion.
    episode_id_0069 = "0069-aes-operation-failure-code-vocabulary"
    raw_path_0069 = DATASET / f"raw/v2/{episode_id_0069}.json"
    candidate_path_0069 = DATASET / f"curated/quarantine/{episode_id_0069}.messages.json"
    promoted_path_0069 = DATASET / f"curated/sft/{episode_id_0069}.messages.json"
    trace_validation_path_0069 = DATASET / f"artifacts/{episode_id_0069}/trace-validation.json"
    verification_path_0069 = DATASET / f"artifacts/{episode_id_0069}/verification-evidence.json"
    patch_path_0069 = DATASET / f"artifacts/{episode_id_0069}/worktree.patch"
    review_path_0069 = DATASET / "artifacts/final-curation/0069-independent-review.json"
    promotion_path_0069 = DATASET / f"artifacts/{episode_id_0069}/sft-promotion.json"
    raw_0069 = raw.get(episode_id_0069, {})
    candidate_0069 = load(candidate_path_0069)
    promoted_0069 = load(promoted_path_0069)
    trace_validation_0069 = load(trace_validation_path_0069)
    verification_0069 = load(verification_path_0069)
    review_0069 = load(review_path_0069)
    promotion_0069 = load(promotion_path_0069)
    entry_0069 = by_id.get(episode_id_0069, {})
    expected_hashes_0069 = {
        "raw": "1ec819e0696d2aff4b9f77bb8845c90bc3bb55ad03dd4600371b3351b6a68db6",
        "candidate": "661eb8d05318dcd5eabaafd79fcb4d556af930257b3c05a2a1e0b26d841a7057",
        "messagesCanonical": "c46dff8032b28e3da505736b67ae7534bde8b54a5ea2bfdbfddafd231e3668ab",
        "patch": "e7a921866c88d4f0f1dcdd51c8098b23a40034cfab886acf4c3953bf0286ff3a",
        "traceValidation": "0f202222808e177764591cd88a74d67e9f2d337557ba8f004a1b5b3b2a7c480d",
        "verification": "581dfabbd532b72cb8aa5a1ab677b4d1c7807b48d257b0d73412a66b5441fb86",
        "review": "d642c8a2faa66a144330225bdff2e290745d3ac2d81526b222aac1a12cb3f225",
        "promotion": "818dee2a88fdbea2d64b95245983e6dd49d1b4fd0cf387e9e948a8523e11a5c7",
    }
    require(digest(raw_path_0069) == expected_hashes_0069["raw"] and
            digest(candidate_path_0069) == expected_hashes_0069["candidate"] and
            digest(promoted_path_0069) == expected_hashes_0069["candidate"] and
            promoted_path_0069.read_bytes() == candidate_path_0069.read_bytes() and
            promoted_0069 == candidate_0069 and
            digest(trace_validation_path_0069) == expected_hashes_0069["traceValidation"] and
            digest(verification_path_0069) == expected_hashes_0069["verification"] and
            digest(patch_path_0069) == expected_hashes_0069["patch"] and
            patch_path_0069.stat().st_size == 6806 and
            digest(review_path_0069) == expected_hashes_0069["review"] and
            review_path_0069.stat().st_size == 12961 and
            digest(promotion_path_0069) == expected_hashes_0069["promotion"] and
            promotion_path_0069.stat().st_size == 8703,
            "episode 0069 raw, candidate/export, evidence, review, promotion, or patch hashes mismatch")
    canonical_messages_0069 = hashlib.sha256(json.dumps(
        candidate_0069.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    require(canonical_messages_0069 == expected_hashes_0069["messagesCanonical"] and
            candidate_0069.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0069["messagesCanonical"] and
            candidate_0069.get("derivation", {}).get("selectedToolCalls") == 26 and
            candidate_0069.get("derivation", {}).get("structuredToolPairs") == 26 and
            candidate_0069.get("derivation", {}).get("messageCount") == 54 and
            candidate_0069.get("derivation", {}).get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 26, "tool": 26} and
            len(candidate_0069.get("messages", [])) == 54 and
            has_sft_tool_structure(candidate_0069),
            "episode 0069 candidate shape, structure, or canonical message hash mismatch")
    require(candidate_0069.get("curationStatus") == "QUARANTINED" and
            candidate_0069.get("independentApprovalRequired") is True and
            candidate_0069.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and candidate_0069.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0069 quarantine wording or output exclusions mismatch")
    require(raw_0069.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0069.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0069.get("provenance", {}).get("promptVersion") == "bdd-java-spec-driven-v9" and
            raw_0069.get("provenance", {}).get("initialCommit") ==
            "85578a493cf520482e8613b5f832cd3bbd1d0c0b" and
            raw_0069.get("provenance", {}).get("finalCommit") ==
            "7b3e8058a3dcb08d66d02e8180d6c903456fdfee" and
            raw_0069.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0069.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0069.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW" and not raw_exit_code_contradictions(raw_0069),
            "episode 0069 raw provenance, curation, termination, or exit-code evidence mismatch")
    checks_0069 = trace_validation_0069.get("checks", {})
    require(checks_0069.get("hashChainValid") is True and
            checks_0069.get("eventCount") == 293 and
            checks_0069.get("assistantToolCalls") == 49 and
            checks_0069.get("toolExecutionStarts") == 49 and
            checks_0069.get("toolExecutionEnds") == 49 and
            checks_0069.get("selectedDerivedToolPairs") == 26 and
            checks_0069.get("selectedParallelAssistantToolCallGroups") == 0 and
            checks_0069.get("generationFirstCreatedProductionSubject") is True and
            checks_0069.get("baselineGreenFiftyFour") is True and
            checks_0069.get("meaningfulStructuralRed") is True and
            checks_0069.get("generationDryRunNoWrites") is True and
            checks_0069.get("generatedCompilationRed") is True and
            checks_0069.get("fullDomainGreenFiftyFive") is True and
            checks_0069.get("mavenModuleGreenFiftyFive") is True and
            checks_0069.get("zeroPending") is True and
            checks_0069.get("exactFourPaths") is True and
            checks_0069.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0069 seal, generation, RED/GREEN, registry, or scope checks mismatch")
    generation_0069 = trace_validation_0069.get("generationBoundaryEvidence", {})
    require(generation_0069.get("generationToolCallId") ==
            "call_z0X93nPMpTtHOuKgIwZIyWvh|fc_0f688ddebcd57ba2016a59f6a4f4f0819190f443f289e6ae51" and
            generation_0069.get("subjects", [{}])[0].get("outputLine") ==
            "Generated enum skeleton: src/main/java/com/magrathea/trustengine/kms/encryption/AesOperationFailureCode.java" and
            generation_0069.get("productionAbsentThroughSpecificationEditStructuralRedAndDryRun") is True,
            "episode 0069 describe/generate first-creation boundary mismatch")
    expected_codes_0069 = [
        "DECRYPTION_FAILED",
        "ENCRYPTION_NONCE_ALLOCATION_FAILURE",
        "ENCRYPTION_NONCE_EXHAUSTED",
        "ENCRYPTION_AUDIT_COMMIT_FAILURE",
        "DECRYPTION_AUDIT_COMMIT_FAILURE",
    ]
    require(verification_0069.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0069.get("vocabulary", {}).get("exactCodes") == expected_codes_0069 and
            verification_0069.get("vocabulary", {}).get("lookupContract") ==
            "STRICT_EQUALITY_NO_NORMALIZATION" and
            verification_0069.get("strictRejection", {}).get("nonEchoing") is True and
            verification_0069.get("strictRejection", {}).get("code") ==
            "INVALID_AES_OPERATION_FAILURE_CODE" and
            verification_0069.get("exceptionAlignment", {}).get("behaviorUnchanged") is True and
            verification_0069.get("exceptionAlignment", {}).get("publicReturnType") == "String" and
            len(verification_0069.get("scope", {}).get("exactChangedPaths", [])) == 4 and
            verification_0069.get("partitionFamily") == "kms-aes-gcm-vocabulary",
            "episode 0069 vocabulary, strict rejection, exception alignment, scope, or partition mismatch")
    expected_co_partition_0069 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
        "0068-aes-key-use-audit-event",
    ]
    for ref_0069 in review_0069.get("reviewedArtifacts", []):
        local_ref(ref_0069, "episode 0069 curator reviewed artifact")
    local_ref(review_0069.get("approvedExport", {}), "episode 0069 approved export")
    local_ref(entry_0069.get("promotionEvidence", {}), "episode 0069 promotion overlay")
    require(review_0069.get("decision") == "CURATED_SFT" and
            review_0069.get("curatorProvenance", {}).get("decisionTraceId") ==
            "9b90b433-5f15-4668-a2b8-8bf91298f3f8" and
            review_0069.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            review_0069.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0069["candidate"] and
            review_0069.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0069.get("approvedExport", {}).get("sha256") == expected_hashes_0069["candidate"] and
            review_0069.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0069.get("blockingFindings") == [] and
            review_0069.get("replayValidation", {}).get("status") == "NOT_CLAIMED_BY_CURATOR" and
            review_0069.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            review_0069.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            review_0069.get("persistenceRequest", {}).get("synchronizeRawCount") == 69 and
            review_0069.get("persistenceRequest", {}).get("synchronizePromotedCount") == 50 and
            review_0069.get("persistenceRequest", {}).get("synchronizeOriginalQuarantineViewCount") == 69 and
            review_0069.get("persistenceRequest", {}).get("synchronizeCorrectionCandidateCount") == 2 and
            review_0069.get("persistenceRequest", {}).get("synchronizeTotalQuarantineArtifactCount") == 71,
            "episode 0069 independent approval does not bind exact bytes, warnings, partial coverage, or counts")
    require(promotion_0069.get("status") == "CURATED_SFT" and
            promotion_0069.get("rawEpisode", {}).get("sha256") == expected_hashes_0069["raw"] and
            promotion_0069.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0069["candidate"] and
            promotion_0069.get("promotedArtifact", {}).get("sha256") == expected_hashes_0069["candidate"] and
            promotion_0069.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0069.get("independentCuration", {}).get("reviewSha256") == expected_hashes_0069["review"] and
            promotion_0069.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0069.get("chronologyPreservation", {}).get("generatedCompilationRed") is True and
            promotion_0069.get("chronologyPreservation", {}).get("fiveExactCodesAndStrictLookup") is True and
            promotion_0069.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") == {
                    "raw": 69,
                    "promoted": 50,
                    "originalQuarantineViews": 69,
                    "correctionCandidates": 2,
                    "totalQuarantineArtifacts": 71,
                },
            "episode 0069 promotion, quarantine wording, chronology, vocabulary, or counts mismatch")
    require(entry_0069.get("sha256") == expected_hashes_0069["raw"] and
            entry_0069.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0069.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0069.get("promotionBlocked") is False and
            entry_0069.get("independentCuratorReviewRequested") is False and
            entry_0069.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0069.get("derivedSftView", {}).get("sha256") == expected_hashes_0069["candidate"] and
            entry_0069.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0069.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0069.get("curatorDecision", {}).get("traceId") ==
            "9b90b433-5f15-4668-a2b8-8bf91298f3f8" and
            entry_0069.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0069["review"] and
            entry_0069.get("promotionEvidence", {}).get("sha256") == expected_hashes_0069["promotion"] and
            entry_0069.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0069.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            entry_0069.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            entry_0069.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0069.get("coPartitionWith") == expected_co_partition_0069,
            "episode 0069 manifest promotion, review binding, warnings, or partition mismatch")
    require(sum(1 for entry in entries if entry.get("traceId") ==
                "35f3f96f-66a9-4317-84ae-ab3fb9471ab1") == 1 and
            sum(1 for episode in raw.values() if episode.get("provenance", {}).get("finalCommit") ==
                "7b3e8058a3dcb08d66d02e8180d6c903456fdfee") == 1,
            "episode 0069 trace or implementation commit is duplicated in the registry")
    for ref_0069 in raw_0069.get("artifacts", []):
        local_ref(ref_0069, "episode 0069 raw artifact")
    expected_outputs_0069 = {
        "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"}
    require(entry_0069.get("outputs") == expected_outputs_0069 and
            review_0069.get("exclusions") == expected_outputs_0069 and
            promotion_0069.get("outputs") == expected_outputs_0069 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0069}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0069}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0069}.json").exists(),
            "episode 0069 emitted an unauthorized RL, preference, or evaluation artifact")
    trace_0069 = entry_0069.get("sealedTraceArtifacts", {})
    resolved_0069 = {
        name: trace_ref(trace_0069.get(name, {}), "episode 0069", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0069.values()):
        seal_0069 = load(resolved_0069["seal"])
        metadata_0069 = load(resolved_0069["metadata"])
        require(seal_0069.get("complete") is True and seal_0069.get("exitCode") == 0 and
                seal_0069.get("eventCount") == 293 and
                seal_0069.get("eventsSha256") == trace_0069.get("events", {}).get("sha256") and
                seal_0069.get("metadataSha256") == trace_0069.get("metadata", {}).get("sha256") and
                metadata_0069.get("agent") == "spec-driven" and
                metadata_0069.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0069.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0069 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0069["events"], seal_0069, "episode 0069")
        require(audit_event_pairs(resolved_0069["events"], "episode 0069") == (49, 49, 49),
                "episode 0069 source tool proof is not 49/49/49")
        require(runtime_tool_registry_fingerprint(resolved_0069["events"], "episode 0069") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0069.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0069 source runtime/metadata registry warning mismatch")
    curator_trace_0069 = review_0069.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0069 = {
        name: trace_ref(curator_trace_0069.get(name, {}),
                        "episode 0069 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0069.values()):
        curator_seal_0069 = load(resolved_curator_0069["seal"])
        curator_metadata_0069 = load(resolved_curator_0069["metadata"])
        require(curator_seal_0069.get("complete") is True and
                curator_seal_0069.get("exitCode") == 0 and
                curator_seal_0069.get("eventCount") == 238 and
                curator_seal_0069.get("eventsSha256") ==
                curator_trace_0069.get("events", {}).get("sha256") and
                curator_seal_0069.get("metadataSha256") ==
                curator_trace_0069.get("metadata", {}).get("sha256") and
                curator_seal_0069.get("initialGit", {}).get("head") ==
                "c82b888efc13ef83ebfe6c495e9756a9773b62d5" and
                curator_seal_0069.get("finalGit", {}).get("head") ==
                "c82b888efc13ef83ebfe6c495e9756a9773b62d5" and
                curator_metadata_0069.get("agent") == "dataset-curator" and
                curator_metadata_0069.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0069.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0069 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0069["events"], curator_seal_0069,
                          "episode 0069 curator")
        require(audit_event_pairs(resolved_curator_0069["events"],
                                  "episode 0069 curator") == (56, 56, 56),
                "episode 0069 curator tool proof is not 56/56/56")
        curator_events_text_0069 = resolved_curator_0069["events"].read_text(encoding="utf-8")
        for expected_decision_text_0069 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            '\\"promotionAuthorized\\": true',
            expected_hashes_0069["raw"],
            expected_hashes_0069["candidate"],
            expected_hashes_0069["messagesCanonical"],
            expected_hashes_0069["patch"],
            expected_hashes_0069["traceValidation"],
            expected_hashes_0069["verification"],
            "PASS_ALL_SELECTED_CALLS_NONPARALLEL_AND_ORDERED",
            "PRESERVE_NO_SCENARIO_COMPLETION",
            "kms-aes-gcm-vocabulary",
            "0068-aes-key-use-audit-event",
            '\\"promoted\\": 50',
            '\\"totalQuarantineArtifacts\\": 71',
        ):
            require(expected_decision_text_0069 in curator_events_text_0069,
                    f"episode 0069 curator trace lacks approval binding {expected_decision_text_0069}")

    # Episode 0070: exact byte-reviewed KeyMetadata least-capability promotion.
    episode_id_0070 = "0070-keymetadata-empty-usages-least-capability"
    raw_path_0070 = DATASET / f"raw/v2/{episode_id_0070}.json"
    candidate_path_0070 = DATASET / f"curated/quarantine/{episode_id_0070}.messages.json"
    promoted_path_0070 = DATASET / f"curated/sft/{episode_id_0070}.messages.json"
    trace_validation_path_0070 = DATASET / f"artifacts/{episode_id_0070}/trace-validation.json"
    verification_path_0070 = DATASET / f"artifacts/{episode_id_0070}/verification-evidence.json"
    patch_path_0070 = DATASET / f"artifacts/{episode_id_0070}/worktree.patch"
    review_path_0070 = DATASET / "artifacts/final-curation/0070-independent-review.json"
    promotion_path_0070 = DATASET / f"artifacts/{episode_id_0070}/sft-promotion.json"
    raw_0070 = raw.get(episode_id_0070, {})
    candidate_0070 = load(candidate_path_0070)
    promoted_0070 = load(promoted_path_0070)
    trace_validation_0070 = load(trace_validation_path_0070)
    verification_0070 = load(verification_path_0070)
    review_0070 = load(review_path_0070)
    promotion_0070 = load(promotion_path_0070)
    entry_0070 = by_id.get(episode_id_0070, {})
    expected_hashes_0070 = {
        "raw": "ac36a00b8c4b76920af0b41ab933bb539fa3c0646d71fcf75cbca6a3f67dee22",
        "candidate": "77feeeca3fbf0b09dfa1e192950ef8b95e3024e2f8e2a6314d8d94d61fcdbe2c",
        "messagesCanonical": "e46482fb52e07a90df4e7c79f242cf4cbbd66cfbdde628160691bd1045b29876",
        "patch": "de4630c3cbb775b8846149137df38d056173377057ccd3b1880206b89cafd7d3",
        "traceValidation": "e95d556528f1de5b2b561915b04efdee4a80f113a740bbe0f57269c925de7105",
        "verification": "6fb05ad424c62ecbbffc38f62786106561f7a7ef3c014ae0542ee779700f47dd",
        "review": "16dc53663b340b8d24ec794822b9d3269666121d5d8ee187925f103f4232d519",
        "promotion": "8b1b3ca4dbd7885bd78ececa25fa639c88e5003dacc61255379008963f2e82d7",
    }
    require(digest(raw_path_0070) == expected_hashes_0070["raw"] and
            digest(candidate_path_0070) == expected_hashes_0070["candidate"] and
            digest(promoted_path_0070) == expected_hashes_0070["candidate"] and
            promoted_path_0070.read_bytes() == candidate_path_0070.read_bytes() and
            promoted_0070 == candidate_0070 and
            digest(trace_validation_path_0070) == expected_hashes_0070["traceValidation"] and
            digest(verification_path_0070) == expected_hashes_0070["verification"] and
            digest(patch_path_0070) == expected_hashes_0070["patch"] and
            patch_path_0070.stat().st_size == 5890 and
            digest(review_path_0070) == expected_hashes_0070["review"] and
            review_path_0070.stat().st_size == 13140 and
            digest(promotion_path_0070) == expected_hashes_0070["promotion"] and
            promotion_path_0070.stat().st_size == 8579,
            "episode 0070 raw, candidate/export, evidence, review, promotion, or patch hashes mismatch")
    canonical_messages_0070 = hashlib.sha256(json.dumps(
        candidate_0070.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    require(canonical_messages_0070 == expected_hashes_0070["messagesCanonical"] and
            candidate_0070.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0070["messagesCanonical"] and
            candidate_0070.get("derivation", {}).get("selectedToolCalls") == 24 and
            candidate_0070.get("derivation", {}).get("structuredToolPairs") == 24 and
            candidate_0070.get("derivation", {}).get("messageCount") == 50 and
            candidate_0070.get("derivation", {}).get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 24, "tool": 24} and
            len(candidate_0070.get("messages", [])) == 50 and
            has_sft_tool_structure(candidate_0070),
            "episode 0070 candidate shape, structure, or canonical message hash mismatch")
    require(candidate_0070.get("curationStatus") == "QUARANTINED" and
            candidate_0070.get("independentApprovalRequired") is True and
            candidate_0070.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and candidate_0070.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0070 quarantine wording or output exclusions mismatch")
    require(raw_0070.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0070.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0070.get("provenance", {}).get("promptVersion") == "bdd-java-spec-driven-v9" and
            raw_0070.get("provenance", {}).get("initialCommit") ==
            "33b3461eaa2ed79c6655dad8f5b53148e8940cd9" and
            raw_0070.get("provenance", {}).get("finalCommit") ==
            "35841407c9bf746f66c1de14cd26d0ff8b46f7a4" and
            raw_0070.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0070.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0070.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW" and not raw_exit_code_contradictions(raw_0070),
            "episode 0070 raw provenance, curation, termination, or exit-code evidence mismatch")
    checks_0070 = trace_validation_0070.get("checks", {})
    require(checks_0070.get("hashChainValid") is True and
            checks_0070.get("eventCount") == 318 and
            checks_0070.get("assistantToolCalls") == 57 and
            checks_0070.get("toolExecutionStarts") == 57 and
            checks_0070.get("toolExecutionEnds") == 57 and
            checks_0070.get("selectedDerivedToolPairs") == 24 and
            checks_0070.get("selectedParallelAssistantToolCallGroups") == 0 and
            checks_0070.get("existingSubjectAndSpecification") is True and
            checks_0070.get("describeOrGenerationRequired") is False and
            checks_0070.get("baselineGreenFiftyFive") is True and
            checks_0070.get("meaningfulConstructionRed") is True and
            checks_0070.get("finalSelectedGreen") is True and
            checks_0070.get("fullSubjectGreenEight") is True and
            checks_0070.get("fullDomainGreenFiftySix") is True and
            checks_0070.get("mavenModuleJdk21Green") is True and
            checks_0070.get("fullReactorJdk21Green") is True and
            checks_0070.get("signingRegressionScenarioGreen") is True and
            checks_0070.get("zeroPending") is True and
            checks_0070.get("singleCoherentLeastCapabilityBehavior") is True and
            checks_0070.get("emptyUsagesNoEligibilityCovered") is True and
            checks_0070.get("nonemptyCompatibilityPreserved") is True and
            checks_0070.get("specificationWeakening") is False and
            checks_0070.get("exactThreePaths") is True and
            checks_0070.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0070 seal, existing-subject RED/GREEN, registry, or scope checks mismatch")
    require(verification_0070.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0070.get("productionCreation", {}).get("mode") ==
            "NOT_APPLICABLE_EXISTING_SUBJECT" and
            verification_0070.get("red", {}).get("classification") == "CONSTRUCTION_FAILURE" and
            verification_0070.get("red", {}).get("reportSummary", {}).get("broken") == 1 and
            verification_0070.get("leastCapabilityContract", {}).get("status") == "PASS" and
            verification_0070.get("leastCapabilityContract", {}).get("permitsContentSigning") is False and
            verification_0070.get("leastCapabilityContract", {}).get("permitsEncryption") is False and
            verification_0070.get("leastCapabilityContract", {}).get("permitsDecryption") is False and
            verification_0070.get("compatibilityPreservation", {}).get("status") == "PASS" and
            verification_0070.get("regressionRepair", {}).get("expectedOutcome") == "KEY_USAGE_DENIED" and
            verification_0070.get("regressionRepair", {}).get("providerOperationAttempted") is False and
            len(verification_0070.get("scope", {}).get("exactChangedPaths", [])) == 3 and
            verification_0070.get("partitionFamily") == "kms-aes-gcm-vocabulary",
            "episode 0070 least-capability, construction RED, regression, scope, or partition mismatch")
    expected_co_partition_0070 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
        "0068-aes-key-use-audit-event",
        "0069-aes-operation-failure-code-vocabulary",
    ]
    for ref_0070 in review_0070.get("reviewedArtifacts", []):
        local_ref(ref_0070, "episode 0070 curator reviewed artifact")
    local_ref(review_0070.get("approvedExport", {}), "episode 0070 approved export")
    local_ref(entry_0070.get("promotionEvidence", {}), "episode 0070 promotion overlay")
    require(review_0070.get("decision") == "CURATED_SFT" and
            review_0070.get("curatorProvenance", {}).get("decisionTraceId") ==
            "9a8bf4d2-1295-45c7-8e36-d04bbd4a35ab" and
            review_0070.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            review_0070.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0070["candidate"] and
            review_0070.get("reviewedArtifact", {}).get("dispositionAtReview") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            review_0070.get("approvedExport", {}).get("sha256") == expected_hashes_0070["candidate"] and
            review_0070.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0070.get("blockingFindings") == [] and
            review_0070.get("replayValidation", {}).get("status") == "NOT_CLAIMED_BY_CURATOR" and
            review_0070.get("requirementCoverage", {}).get("coverage") ==
            "PARTIAL_DOMAIN_EVIDENCE_WITH_ACCEPTANCE_CORROBORATION" and
            review_0070.get("requirementCoverage", {}).get("scenarioCompletion") ==
            "CORROBORATED_NOT_CLAIMED" and
            review_0070.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            review_0070.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            review_0070.get("coPartitionWith") == expected_co_partition_0070 and
            review_0070.get("persistenceRequest", {}).get("synchronizeRawCount") == 70 and
            review_0070.get("persistenceRequest", {}).get("synchronizePromotedCount") == 51 and
            review_0070.get("persistenceRequest", {}).get("synchronizeOriginalQuarantineViewCount") == 70 and
            review_0070.get("persistenceRequest", {}).get("synchronizeCorrectionCandidateCount") == 2 and
            review_0070.get("persistenceRequest", {}).get("synchronizeTotalQuarantineArtifactCount") == 72,
            "episode 0070 independent approval does not bind exact bytes, warnings, partial coverage, partition, or counts")
    require(promotion_0070.get("status") == "CURATED_SFT" and
            promotion_0070.get("rawEpisode", {}).get("sha256") == expected_hashes_0070["raw"] and
            promotion_0070.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0070["candidate"] and
            promotion_0070.get("promotedArtifact", {}).get("sha256") == expected_hashes_0070["candidate"] and
            promotion_0070.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0070.get("independentCuration", {}).get("reviewSha256") == expected_hashes_0070["review"] and
            promotion_0070.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0070.get("chronologyPreservation", {}).get("leastCapabilityRepair") is True and
            promotion_0070.get("chronologyPreservation", {}).get("nonemptyCompatibilityPreserved") is True and
            promotion_0070.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") == {
                    "raw": 70,
                    "promoted": 51,
                    "originalQuarantineViews": 70,
                    "correctionCandidates": 2,
                    "totalQuarantineArtifacts": 72,
                },
            "episode 0070 promotion, quarantine wording, chronology, or counts mismatch")
    require(entry_0070.get("sha256") == expected_hashes_0070["raw"] and
            entry_0070.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0070.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0070.get("promotionBlocked") is False and
            entry_0070.get("independentCuratorReviewRequested") is False and
            entry_0070.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0070.get("derivedSftView", {}).get("sha256") == expected_hashes_0070["candidate"] and
            entry_0070.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0070.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0070.get("curatorDecision", {}).get("traceId") ==
            "9a8bf4d2-1295-45c7-8e36-d04bbd4a35ab" and
            entry_0070.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0070["review"] and
            entry_0070.get("promotionEvidence", {}).get("sha256") == expected_hashes_0070["promotion"] and
            entry_0070.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0070.get("requirementCoverage", {}).get("coverage") ==
            "PARTIAL_DOMAIN_EVIDENCE_WITH_ACCEPTANCE_CORROBORATION" and
            entry_0070.get("requirementCoverage", {}).get("scenarioCompletion") ==
            "CORROBORATED_NOT_CLAIMED" and
            entry_0070.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0070.get("coPartitionWith") == expected_co_partition_0070,
            "episode 0070 manifest promotion, review binding, warnings, partial boundary, or partition mismatch")
    require(sum(1 for entry in entries if entry.get("traceId") ==
                "e95336b6-a2b4-4764-a7c4-feee29091fda") == 1 and
            sum(1 for episode in raw.values() if episode.get("provenance", {}).get("finalCommit") ==
                "35841407c9bf746f66c1de14cd26d0ff8b46f7a4") == 1,
            "episode 0070 trace or implementation commit is duplicated in the registry")
    for ref_0070 in raw_0070.get("artifacts", []):
        local_ref(ref_0070, "episode 0070 raw artifact")
    expected_outputs_0070 = {
        "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"}
    require(entry_0070.get("outputs") == expected_outputs_0070 and
            review_0070.get("exclusions") == expected_outputs_0070 and
            promotion_0070.get("outputs") == expected_outputs_0070 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0070}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0070}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0070}.json").exists(),
            "episode 0070 emitted an unauthorized RL, preference, or evaluation artifact")
    trace_0070 = entry_0070.get("sealedTraceArtifacts", {})
    resolved_0070 = {
        name: trace_ref(trace_0070.get(name, {}), "episode 0070", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0070.values()):
        seal_0070 = load(resolved_0070["seal"])
        metadata_0070 = load(resolved_0070["metadata"])
        require(seal_0070.get("complete") is True and seal_0070.get("exitCode") == 0 and
                seal_0070.get("eventCount") == 318 and
                seal_0070.get("eventsSha256") == trace_0070.get("events", {}).get("sha256") and
                seal_0070.get("metadataSha256") == trace_0070.get("metadata", {}).get("sha256") and
                metadata_0070.get("agent") == "spec-driven" and
                metadata_0070.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0070.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0070 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0070["events"], seal_0070, "episode 0070")
        require(audit_event_pairs(resolved_0070["events"], "episode 0070") == (57, 57, 57),
                "episode 0070 source tool proof is not 57/57/57")
        require(runtime_tool_registry_fingerprint(resolved_0070["events"], "episode 0070") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0070.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0070 source runtime/metadata registry warning mismatch")
    curator_trace_0070 = review_0070.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0070 = {
        name: trace_ref(curator_trace_0070.get(name, {}),
                        "episode 0070 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0070.values()):
        curator_seal_0070 = load(resolved_curator_0070["seal"])
        curator_metadata_0070 = load(resolved_curator_0070["metadata"])
        require(curator_seal_0070.get("complete") is True and
                curator_seal_0070.get("exitCode") == 0 and
                curator_seal_0070.get("eventCount") == 230 and
                curator_seal_0070.get("eventsSha256") ==
                curator_trace_0070.get("events", {}).get("sha256") and
                curator_seal_0070.get("metadataSha256") ==
                curator_trace_0070.get("metadata", {}).get("sha256") and
                curator_seal_0070.get("initialGit", {}).get("head") ==
                "daf4b4a1f0e869b2071530dd9eb15b5620b99768" and
                curator_seal_0070.get("finalGit", {}).get("head") ==
                "daf4b4a1f0e869b2071530dd9eb15b5620b99768" and
                curator_metadata_0070.get("agent") == "dataset-curator" and
                curator_metadata_0070.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0070.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0070 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0070["events"], curator_seal_0070,
                          "episode 0070 curator")
        require(audit_event_pairs(resolved_curator_0070["events"],
                                  "episode 0070 curator") == (49, 49, 49),
                "episode 0070 curator tool proof is not 49/49/49")
        curator_events_text_0070 = resolved_curator_0070["events"].read_text(encoding="utf-8")
        for expected_decision_text_0070 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0070["raw"],
            expected_hashes_0070["candidate"],
            expected_hashes_0070["messagesCanonical"],
            expected_hashes_0070["patch"],
            expected_hashes_0070["traceValidation"],
            expected_hashes_0070["verification"],
            "Mapped all 24 selected pairs to chronological singleton source calls",
            "REQ-KMS-SIGNING-003",
            "kms-aes-gcm-vocabulary",
            "0069-aes-operation-failure-code-vocabulary",
            "RL/preference/evaluation outputs absent",
        ):
            require(expected_decision_text_0070 in curator_events_text_0070,
                    f"episode 0070 curator trace lacks approval binding {expected_decision_text_0070}")

    # Episode 0071: independently approved MAGNONCE authority candidate.
    episode_id_0071 = "0071-magnonce-authority-canonical-encoding"
    raw_path_0071 = DATASET / f"raw/v2/{episode_id_0071}.json"
    candidate_path_0071 = DATASET / f"curated/quarantine/{episode_id_0071}.messages.json"
    promoted_path_0071 = DATASET / f"curated/sft/{episode_id_0071}.messages.json"
    review_path_0071 = DATASET / "artifacts/final-curation/0071-independent-review.json"
    promotion_path_0071 = DATASET / f"artifacts/{episode_id_0071}/sft-promotion.json"
    trace_validation_path_0071 = DATASET / f"artifacts/{episode_id_0071}/trace-validation.json"
    verification_path_0071 = DATASET / f"artifacts/{episode_id_0071}/verification-evidence.json"
    patch_path_0071 = DATASET / f"artifacts/{episode_id_0071}/worktree.patch"
    raw_0071 = raw.get(episode_id_0071, {})
    candidate_0071 = load(candidate_path_0071)
    review_0071 = load(review_path_0071)
    promotion_0071 = load(promotion_path_0071)
    trace_validation_0071 = load(trace_validation_path_0071)
    verification_0071 = load(verification_path_0071)
    entry_0071 = by_id.get(episode_id_0071, {})
    expected_hashes_0071 = {
        "raw": "39f6992deb58c654e012c17175346a048a857ae60708f6df0886052f4604c4d2",
        "candidate": "3da48e03de990b5988e2b7fc4b5b16c3fa68cc48359bf9d65699b78c8eac0b6b",
        "messagesCanonical": "3ae84db5f2ca9a1baec8637bfdd752c91c139615a548b831e0a452992b34415f",
        "patch": "fdb9e84355f9ed8ab9d42cd6e5f26e62c9d197e583ed493dda1b59e4111cedd7",
        "traceValidation": "0a51f7fe43800d40017684a5c6a056a55e029787eb60d2bddc676127c8ba0f60",
        "verification": "dee77bf31462e990f01edf41fe17d1a12d689d667d973707f463ccae5eb88e68",
        "review": "0db8bbc0f2b75cf2599b1f4d4e71aa10ff159f0d1a869545e5beebd4b41e9596",
        "promotion": "ddd491186f7dfeac9f7581a3c6366f214fe1a9b3ab79bbb725f0c62357ad34d6",
    }
    require(digest(raw_path_0071) == expected_hashes_0071["raw"] and
            raw_path_0071.stat().st_size == 114833 and
            digest(candidate_path_0071) == expected_hashes_0071["candidate"] and
            candidate_path_0071.stat().st_size == 76462 and
            digest(promoted_path_0071) == expected_hashes_0071["candidate"] and
            promoted_path_0071.read_bytes() == candidate_path_0071.read_bytes() and
            digest(review_path_0071) == expected_hashes_0071["review"] and
            review_path_0071.stat().st_size == 13757 and
            digest(promotion_path_0071) == expected_hashes_0071["promotion"] and
            promotion_path_0071.stat().st_size == 9167 and
            digest(trace_validation_path_0071) == expected_hashes_0071["traceValidation"] and
            digest(verification_path_0071) == expected_hashes_0071["verification"] and
            digest(patch_path_0071) == expected_hashes_0071["patch"] and
            patch_path_0071.stat().st_size == 9569,
            "episode 0071 raw, candidate, evidence, or patch hashes mismatch")
    canonical_messages_0071 = hashlib.sha256(json.dumps(
        candidate_0071.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    require(canonical_messages_0071 == expected_hashes_0071["messagesCanonical"] and
            candidate_0071.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0071["messagesCanonical"] and
            candidate_0071.get("derivation", {}).get("selectedToolCalls") == 23 and
            candidate_0071.get("derivation", {}).get("structuredToolPairs") == 23 and
            candidate_0071.get("derivation", {}).get("messageCount") == 48 and
            candidate_0071.get("derivation", {}).get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 23, "tool": 23} and
            len(candidate_0071.get("messages", [])) == 48 and
            has_sft_tool_structure(candidate_0071),
            "episode 0071 candidate shape, structure, or canonical hash mismatch")
    require(candidate_0071.get("curationStatus") == "QUARANTINED" and
            candidate_0071.get("independentApprovalRequired") is True and
            candidate_0071.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and candidate_0071.get("outputs") == {
                "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"},
            "episode 0071 quarantine wording or output exclusions mismatch")
    require(raw_0071.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0071.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0071.get("provenance", {}).get("initialCommit") ==
            "6f2b59910e8f46e5f4f15e2ac98b5792e816965a" and
            raw_0071.get("provenance", {}).get("finalCommit") ==
            "870bc194d38d01adaea56c60c864a38efa684c82" and
            raw_0071.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0071.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0071.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW" and not raw_exit_code_contradictions(raw_0071),
            "episode 0071 raw provenance, curation, termination, or exit evidence mismatch")
    checks_0071 = trace_validation_0071.get("checks", {})
    require(checks_0071.get("hashChainValid") is True and
            checks_0071.get("eventCount") == 317 and
            checks_0071.get("assistantToolCalls") == 51 and
            checks_0071.get("toolExecutionStarts") == 51 and
            checks_0071.get("toolExecutionEnds") == 51 and
            checks_0071.get("selectedDerivedToolPairs") == 23 and
            checks_0071.get("parallelAssistantToolCallGroups") == 0 and
            checks_0071.get("newSubjectAbsentAtBase") is True and
            checks_0071.get("describeCreatedInitialSpec") is True and
            checks_0071.get("productionAbsentThroughFirstSpecEditAndStructuralRed") is True and
            checks_0071.get("generationFirstCreatedProduction") is True and
            checks_0071.get("productionCreationMode") == "JAVASPEC_RUN_GENERATE" and
            checks_0071.get("meaningfulStructuralRed") is True and
            checks_0071.get("generatedCompilationRed") is True and
            checks_0071.get("redReportsAbsentAsDisclosed") is True and
            checks_0071.get("finalSelectedGreen") is True and
            checks_0071.get("fullDomainGreenFiftyEight") is True and
            checks_0071.get("mavenReactorGreenFiftyEight") is True and
            checks_0071.get("zeroPending") is True and
            checks_0071.get("singleCoherentAuthorityEncodingBehavior") is True and
            checks_0071.get("specificationWeakening") is False and
            checks_0071.get("exactThreePaths") is True and
            checks_0071.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0071 seal, generation, RED/GREEN, registry, or scope checks mismatch")
    require(verification_0071.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0071.get("productionCreation", {}).get("mode") ==
            "JAVASPEC_RUN_GENERATE" and
            verification_0071.get("red", {}).get("generatedClassification") ==
            "COMPILATION_FAILURE" and
            verification_0071.get("canonicalAuthorityContract", {}).get("status") == "PASS" and
            verification_0071.get("canonicalAuthorityContract", {}).get("networkByteOrder") is True and
            verification_0071.get("canonicalAuthorityContract", {}).get("totalLengthBytes") ==
            "60..314" and
            verification_0071.get("canonicalAuthorityContract", {}).get("nonEchoing") is True and
            len(verification_0071.get("scope", {}).get("exactChangedPaths", [])) == 3 and
            verification_0071.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            verification_0071.get("requirementCoverage", {}).get("scenarioCompletion") ==
            "NOT_CLAIMED",
            "episode 0071 encoding, generated RED, scope, coverage, or partition mismatch")
    expected_co_partition_0071 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
        "0068-aes-key-use-audit-event",
        "0069-aes-operation-failure-code-vocabulary",
        "0070-keymetadata-empty-usages-least-capability",
    ]
    require(entry_0071.get("sha256") == expected_hashes_0071["raw"] and
            entry_0071.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0071.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0071.get("promotionBlocked") is False and
            entry_0071.get("independentCuratorReviewRequested") is False and
            entry_0071.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0071.get("derivedSftView", {}).get("sha256") == expected_hashes_0071["candidate"] and
            entry_0071.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0071.get("derivedSftView", {}).get("quarantineDispositionPreserved") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            entry_0071.get("curatorDecision", {}).get("traceId") ==
            "022378e5-252d-43db-8c32-dd93ab994338" and
            entry_0071.get("curatorDecision", {}).get("reviewSha256") == expected_hashes_0071["review"] and
            entry_0071.get("promotionEvidence", {}).get("sha256") == expected_hashes_0071["promotion"] and
            entry_0071.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0071.get("requirementCoverage", {}).get("coverage") ==
            "PARTIAL_DOMAIN_EVIDENCE" and
            entry_0071.get("requirementCoverage", {}).get("scenarioCompletion") ==
            "NOT_CLAIMED" and
            entry_0071.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0071.get("coPartitionWith") == expected_co_partition_0071,
            "episode 0071 manifest promotion, review binding, warnings, partial boundary, or partition mismatch")
    require(review_0071.get("decision") == "CURATED_SFT" and
            review_0071.get("curatorProvenance", {}).get("curatorStatus") == "APPROVED" and
            review_0071.get("curatorProvenance", {}).get("decision") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            review_0071.get("curatorProvenance", {}).get("decisionTraceId") ==
            "022378e5-252d-43db-8c32-dd93ab994338" and
            review_0071.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0071["candidate"] and
            review_0071.get("approvedExport", {}).get("sha256") == expected_hashes_0071["candidate"] and
            review_0071.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0071.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            review_0071.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            review_0071.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            review_0071.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            review_0071.get("coPartitionWith") == expected_co_partition_0071 and
            review_0071.get("checks", {}).get("absentRedReports") ==
            "PASS_SEALED_CONSOLE_EVIDENCE_ONLY" and
            not review_0071.get("blockingFindings"),
            "episode 0071 independent review approval, warning, partial boundary, or partition mismatch")
    require(promotion_0071.get("status") == "CURATED_SFT" and
            promotion_0071.get("rawEpisode", {}).get("sha256") == expected_hashes_0071["raw"] and
            promotion_0071.get("reviewedArtifact", {}).get("sha256") == expected_hashes_0071["candidate"] and
            promotion_0071.get("promotedArtifact", {}).get("sha256") == expected_hashes_0071["candidate"] and
            promotion_0071.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0071.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0071["review"] and
            promotion_0071.get("independentCuration", {}).get("decisionTraceId") ==
            "022378e5-252d-43db-8c32-dd93ab994338" and
            promotion_0071.get("quarantineWording") == {
                "curationStatus": "QUARANTINED",
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and promotion_0071.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            promotion_0071.get("requirementCoverage", {}).get("coverage") == "PARTIAL_DOMAIN_EVIDENCE" and
            promotion_0071.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            promotion_0071.get("coPartitionWith") == expected_co_partition_0071 and
            promotion_0071.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") == {
                    "raw": 71,
                    "promoted": 52,
                    "originalQuarantineViews": 71,
                    "correctionCandidates": 2,
                    "totalQuarantineArtifacts": 73,
                },
            "episode 0071 promotion, immutable quarantine wording, warnings, partial boundary, partition, or counts mismatch")
    require(sum(1 for entry in entries if entry.get("traceId") ==
                "f10a5803-6f3b-493a-8246-734853e8aadf") == 1 and
            sum(1 for episode in raw.values() if episode.get("provenance", {}).get("finalCommit") ==
                "870bc194d38d01adaea56c60c864a38efa684c82") == 1,
            "episode 0071 trace or implementation commit is duplicated")
    for ref_0071 in raw_0071.get("artifacts", []):
        local_ref(ref_0071, "episode 0071 raw artifact")
    expected_outputs_0071 = {
        "evaluation": "NOT_EMITTED", "preference": "NOT_EMITTED", "rl": "NOT_EMITTED"}
    require(entry_0071.get("outputs") == expected_outputs_0071 and
            review_0071.get("exclusions") == expected_outputs_0071 and
            promotion_0071.get("outputs") == expected_outputs_0071 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0071}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0071}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0071}.json").exists(),
            "episode 0071 emitted an unauthorized RL, preference, or evaluation artifact")
    trace_0071 = entry_0071.get("sealedTraceArtifacts", {})
    resolved_0071 = {
        name: trace_ref(trace_0071.get(name, {}), "episode 0071", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0071.values()):
        seal_0071 = load(resolved_0071["seal"])
        metadata_0071 = load(resolved_0071["metadata"])
        require(seal_0071.get("complete") is True and seal_0071.get("exitCode") == 0 and
                seal_0071.get("eventCount") == 317 and
                seal_0071.get("eventsSha256") == trace_0071.get("events", {}).get("sha256") and
                seal_0071.get("metadataSha256") == trace_0071.get("metadata", {}).get("sha256") and
                metadata_0071.get("agent") == "spec-driven" and
                metadata_0071.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0071.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0071 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0071["events"], seal_0071, "episode 0071")
        require(audit_event_pairs(resolved_0071["events"], "episode 0071") == (51, 51, 51),
                "episode 0071 source tool proof is not 51/51/51")
        require(runtime_tool_registry_fingerprint(resolved_0071["events"], "episode 0071") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0071.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0071 source runtime/metadata registry warning mismatch")
    curator_trace_0071 = review_0071.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0071 = {
        name: trace_ref(curator_trace_0071.get(name, {}),
                        "episode 0071 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0071.values()):
        curator_seal_0071 = load(resolved_curator_0071["seal"])
        curator_metadata_0071 = load(resolved_curator_0071["metadata"])
        require(curator_seal_0071.get("complete") is True and
                curator_seal_0071.get("exitCode") == 0 and
                curator_seal_0071.get("eventCount") == 240 and
                curator_seal_0071.get("eventsSha256") ==
                curator_trace_0071.get("events", {}).get("sha256") and
                curator_seal_0071.get("metadataSha256") ==
                curator_trace_0071.get("metadata", {}).get("sha256") and
                curator_seal_0071.get("initialGit", {}).get("head") ==
                "ddb79d984ae4a2c2a33777b2be34711a94f14996" and
                curator_seal_0071.get("finalGit", {}).get("head") ==
                "ddb79d984ae4a2c2a33777b2be34711a94f14996" and
                curator_metadata_0071.get("agent") == "dataset-curator" and
                curator_metadata_0071.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0071.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0071 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0071["events"], curator_seal_0071,
                          "episode 0071 curator")
        require(audit_event_pairs(resolved_curator_0071["events"],
                                  "episode 0071 curator") == (53, 53, 53),
                "episode 0071 curator tool proof is not 53/53/53")
        curator_events_text_0071 = resolved_curator_0071["events"].read_text(encoding="utf-8")
        for expected_decision_text_0071 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT\\"',
            '\\"requestedPersistedOverlayStatus\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0071["raw"],
            expected_hashes_0071["candidate"],
            expected_hashes_0071["messagesCanonical"],
            expected_hashes_0071["patch"],
            expected_hashes_0071["traceValidation"],
            expected_hashes_0071["verification"],
            "PASS_51_SOURCE_TRIPLES_23_SELECTED_EXACT_AND_ORDERED",
            "PASS_57_BASELINE_DESCRIBE_STRUCTURAL_RED_GENERATED_RED_1_SELECTED_1_SUBJECT_58_FULL_AND_MAVEN",
            "REQ-KMS-ENCRYPTION-005-case-01",
            "kms-aes-gcm-vocabulary",
            "Preserve raw and quarantine bytes unchanged",
        ):
            require(expected_decision_text_0071 in curator_events_text_0071,
                    f"episode 0071 curator trace lacks approval binding {expected_decision_text_0071}")

    # Episode 0072: fresh-rereview-approved strict MAGNONCE parser minimized candidate.
    episode_id_0072 = "0072-magnonce-authority-strict-parsing"
    raw_path_0072 = DATASET / f"raw/v2/{episode_id_0072}.json"
    candidate_path_0072 = DATASET / f"curated/quarantine/{episode_id_0072}.messages.json"
    minimized_candidate_path_0072 = DATASET / (
        f"curated/quarantine/{episode_id_0072}.minimized-6cb92688.messages.json")
    trace_validation_path_0072 = DATASET / f"artifacts/{episode_id_0072}/trace-validation.json"
    verification_path_0072 = DATASET / f"artifacts/{episode_id_0072}/verification-evidence.json"
    patch_path_0072 = DATASET / f"artifacts/{episode_id_0072}/worktree.patch"
    review_path_0072 = DATASET / "artifacts/final-curation/0072-independent-review.json"
    fresh_review_path_0072 = DATASET / "artifacts/final-curation/0072-independent-rereview-approval.json"
    rejection_overlay_path_0072 = DATASET / f"artifacts/{episode_id_0072}/curator-rejection-overlay.json"
    promotion_path_0072 = DATASET / f"artifacts/{episode_id_0072}/sft-promotion.json"
    promoted_path_0072 = DATASET / f"curated/sft/{episode_id_0072}.messages.json"
    raw_0072 = raw.get(episode_id_0072, {})
    candidate_0072 = load(candidate_path_0072)
    minimized_candidate_0072 = load(minimized_candidate_path_0072)
    trace_validation_0072 = load(trace_validation_path_0072)
    verification_0072 = load(verification_path_0072)
    review_0072 = load(review_path_0072)
    fresh_review_0072 = load(fresh_review_path_0072)
    rejection_overlay_0072 = load(rejection_overlay_path_0072)
    promotion_0072 = load(promotion_path_0072)
    entry_0072 = by_id.get(episode_id_0072, {})
    expected_hashes_0072 = {
        "raw": "ad638173c2b961777c496ff713081cb371480beb8cc68539dcf3057ca8aeb8d2",
        "candidate": "6cb926889f3e2cfdd604e8e65d50cb2e4aca1ec9fabe5be054489edaeabcda06",
        "messagesCanonical": "12b8eb5719d91b12abe8794599763d9d67da8ae372987e00439327c13a8df5c9",
        "minimizedCandidate": "c978b9d40e2ecf04afc8d7a97643a6d309b0fd6fb1ef03fc79c37fadf8a397f8",
        "minimizedMessagesCanonical": "689a181dd945f5d7388a7d281eaa9f17f496afdcd9565c3644ed081d466967a4",
        "review": "b3b821746b30d81c5d9fd73b417553f5fc5626136ff5d425ac16313528e3edc3",
        "freshReview": "821cb9cd4a2550724be4e3f77eb6084912272033846f9ddf10e4db942f38de44",
        "rejectionOverlay": "1b43ee77f7309dc8bd6dd58b140d9c03c3264b0c650ea1b5514770c1f55341e2",
        "promotion": "36246a8a74b070cbb8e5cd365b00d289b9122a267122699614d121d5211ac57a",
        "patch": "c9570c71b8ec1b29acdc4160da971858b174f576d0b699fd1a94142ecc5f8449",
        "traceValidation": "e08c5ed7cbf8968f173a1f49d7270f5f52e3a866cae08053d4774a9585463037",
        "verification": "4eef699ddf266c4719b70bd3aaa3383148005ded2da7a5b1d579e68be2b363dd",
    }
    require(digest(raw_path_0072) == expected_hashes_0072["raw"] and
            raw_path_0072.stat().st_size == 121527 and
            digest(candidate_path_0072) == expected_hashes_0072["candidate"] and
            candidate_path_0072.stat().st_size == 81933 and
            digest(minimized_candidate_path_0072) == expected_hashes_0072["minimizedCandidate"] and
            minimized_candidate_path_0072.stat().st_size == 66184 and
            digest(review_path_0072) == expected_hashes_0072["review"] and
            review_path_0072.stat().st_size == 8058 and
            digest(fresh_review_path_0072) == expected_hashes_0072["freshReview"] and
            fresh_review_path_0072.stat().st_size == 15857 and
            digest(rejection_overlay_path_0072) == expected_hashes_0072["rejectionOverlay"] and
            rejection_overlay_path_0072.stat().st_size == 12990 and
            digest(promotion_path_0072) == expected_hashes_0072["promotion"] and
            promotion_path_0072.stat().st_size == 12039 and
            digest(promoted_path_0072) == expected_hashes_0072["minimizedCandidate"] and
            promoted_path_0072.read_bytes() == minimized_candidate_path_0072.read_bytes() and
            digest(trace_validation_path_0072) == expected_hashes_0072["traceValidation"] and
            digest(verification_path_0072) == expected_hashes_0072["verification"] and
            digest(patch_path_0072) == expected_hashes_0072["patch"] and
            patch_path_0072.stat().st_size == 12426,
            "episode 0072 raw, candidate, evidence, or patch hashes mismatch")
    canonical_messages_0072 = hashlib.sha256(json.dumps(
        candidate_0072.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    require(canonical_messages_0072 == expected_hashes_0072["messagesCanonical"] and
            candidate_0072.get("derivation", {}).get("messagesCanonicalSha256") ==
            expected_hashes_0072["messagesCanonical"] and
            candidate_0072.get("derivation", {}).get("selectedToolCalls") == 20 and
            candidate_0072.get("derivation", {}).get("structuredToolPairs") == 20 and
            candidate_0072.get("derivation", {}).get("messageCount") == 42 and
            candidate_0072.get("derivation", {}).get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 20, "tool": 20} and
            len(candidate_0072.get("messages", [])) == 42 and
            has_sft_tool_structure(candidate_0072),
            "episode 0072 candidate shape, structure, or canonical hash mismatch")
    expected_co_partition_0072 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
        "0068-aes-key-use-audit-event",
        "0069-aes-operation-failure-code-vocabulary",
        "0070-keymetadata-empty-usages-least-capability",
        "0071-magnonce-authority-canonical-encoding",
    ]
    require(candidate_0072.get("curationStatus") == "QUARANTINED" and
            candidate_0072.get("independentApprovalRequired") is True and
            candidate_0072.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated minimized derivation remains blocked pending separate read-only curation.",
            } and candidate_0072.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0072 original quarantine wording or output exclusions mismatch")
    minimized_messages_0072 = minimized_candidate_0072.get("messages", [])
    minimized_canonical_0072 = hashlib.sha256(json.dumps(
        minimized_messages_0072, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    minimized_derivation_0072 = minimized_candidate_0072.get("derivation", {})
    collapsed_0072 = minimized_derivation_0072.get("outputMinimization", {}).get(
        "collapsedSourceObservations", [])
    original_tool_by_id_0072 = {
        message.get("tool_call_id"): message.get("content")
        for message in candidate_0072.get("messages", []) if message.get("role") == "tool"}
    minimized_tool_by_id_0072 = {
        message.get("tool_call_id"): message.get("content")
        for message in minimized_messages_0072 if message.get("role") == "tool"}
    baseline_call_id_0072 = (
        "call_3B0opG0GEGFY52U2lN5EHakR|"
        "fc_003d5b7e95498344016a5b0e364d44819194d8995da4bd2b8b")
    full_domain_call_id_0072 = (
        "call_9BEr4Gbmk3Yb9ItBhs7PWCQ0|"
        "fc_003d5b7e95498344016a5b122dbca48191bfbe068ba21767e4")
    collapsed_ids_0072 = {baseline_call_id_0072, full_domain_call_id_0072}
    require(minimized_canonical_0072 == expected_hashes_0072["minimizedMessagesCanonical"] and
            minimized_derivation_0072.get("messagesCanonicalSha256") ==
            expected_hashes_0072["minimizedMessagesCanonical"] and
            minimized_derivation_0072.get("selectedToolCalls") == 20 and
            minimized_derivation_0072.get("structuredToolPairs") == 20 and
            minimized_derivation_0072.get("messageCount") == 42 and
            len(minimized_messages_0072) == 42 and
            has_sft_tool_structure(minimized_candidate_0072) and
            minimized_candidate_0072.get("curationStatus") == "QUARANTINED" and
            minimized_candidate_0072.get("quarantine", {}).get("promotionBlocked") is True and
            minimized_candidate_0072.get("quarantine", {}).get("disposition") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            minimized_candidate_0072.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            minimized_candidate_0072.get("coPartitionWith") == expected_co_partition_0072 and
            minimized_candidate_0072.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0072 minimized candidate shape, status, output exclusions, or partition mismatch")
    require(len(collapsed_0072) == 2 and
            {item.get("toolCallId") for item in collapsed_0072} == collapsed_ids_0072 and
            [item.get("sourceObservationByteSize") for item in collapsed_0072] == [10192, 10192] and
            [item.get("sourceObservationLineCount") for item in collapsed_0072] == [87, 87] and
            [item.get("omittedRepetitiveSuccessfulListingLines") for item in collapsed_0072] == [84, 84] and
            hashlib.sha256(original_tool_by_id_0072[baseline_call_id_0072].encode(
                "utf-8")).hexdigest() ==
            "1e42bd938f63450bd815e636c36ecc06cb4d3bf9246be198dd6e48aa3f40efdf" and
            hashlib.sha256(original_tool_by_id_0072[full_domain_call_id_0072].encode(
                "utf-8")).hexdigest() ==
            "a426499cff5041ea9362aaf4af487ffa28d9315149a5d5ed99cac44e08eb8b30" and
            set(original_tool_by_id_0072) == set(minimized_tool_by_id_0072) and
            all(original_tool_by_id_0072[call_id] == minimized_tool_by_id_0072[call_id]
                for call_id in set(original_tool_by_id_0072) - collapsed_ids_0072) and
            "Examples: 58 total, 58 passed, 0 failed, 0 broken, 0 skipped, 0 pending." in
            minimized_tool_by_id_0072[baseline_call_id_0072] and
            "Examples: 59 total, 59 passed, 0 failed, 0 broken, 0 skipped, 0 pending." in
            minimized_tool_by_id_0072[full_domain_call_id_0072],
            "episode 0072 minimized candidate collapse registry or unchanged causal evidence mismatch")
    checks_0072 = trace_validation_0072.get("checks", {})
    require(raw_0072.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0072.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0072.get("provenance", {}).get("initialCommit") ==
            "bf37ac66c141861ff8e373ea0781f00c6194146d" and
            raw_0072.get("provenance", {}).get("finalCommit") ==
            "5ab27429b225666a2c8c95bf6d52ee79aa51a7c1" and
            raw_0072.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0072.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0072.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW" and not raw_exit_code_contradictions(raw_0072),
            "episode 0072 raw provenance, curation, termination, or exit evidence mismatch")
    require(checks_0072.get("hashChainValid") is True and
            checks_0072.get("eventCount") == 256 and
            checks_0072.get("assistantToolCalls") == 50 and
            checks_0072.get("toolExecutionStarts") == 50 and
            checks_0072.get("toolExecutionEnds") == 50 and
            checks_0072.get("parallelAssistantToolCallGroups") == 6 and
            checks_0072.get("selectedParallelAssistantToolCallGroups") == 0 and
            checks_0072.get("selectedDerivedToolPairs") == 20 and
            checks_0072.get("existingSubjectAtBase") is True and
            checks_0072.get("describeGenerationNotApplicable") is True and
            checks_0072.get("meaningfulMissingMemberCompilationRed") is True and
            checks_0072.get("redReportAbsentAsDisclosed") is True and
            checks_0072.get("finalSelectedGreen") is True and
            checks_0072.get("fullSubjectGreenTwo") is True and
            checks_0072.get("fullDomainGreenFiftyNine") is True and
            checks_0072.get("mavenModuleGreenFiftyNine") is True and
            checks_0072.get("zeroPending") is True and
            checks_0072.get("singleCoherentAuthorityParsingBehavior") is True and
            checks_0072.get("specificationWeakening") is False and
            checks_0072.get("exactTwoPaths") is True and
            checks_0072.get("runtimeMetadataAndHandoffAgree") is False and
            checks_0072.get("largestEventGapMilliseconds") == 599145,
            "episode 0072 seal, RED/GREEN, registry, duration, or scope checks mismatch")
    require(verification_0072.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0072.get("productionCreation", {}).get("mode") ==
            "NOT_APPLICABLE_EXISTING_SUBJECT" and
            verification_0072.get("red", {}).get("classification") ==
            "MISSING_PRODUCTION_MEMBER" and
            verification_0072.get("strictAuthorityParsingContract", {}).get("status") == "PASS" and
            verification_0072.get("strictAuthorityParsingContract", {}).get("normalization") is False and
            verification_0072.get("strictAuthorityParsingContract", {}).get("nonEchoing") is True and
            len(verification_0072.get("scope", {}).get("exactChangedPaths", [])) == 2 and
            verification_0072.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            verification_0072.get("coPartitionWith") == expected_co_partition_0072 and
            verification_0072.get("requirementCoverage", {}).get("scenarioCompletion") ==
            "NOT_CLAIMED",
            "episode 0072 parser, RED, scope, coverage, or partition mismatch")
    require(entry_0072.get("sha256") == expected_hashes_0072["raw"] and
            entry_0072.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0072.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0072.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0072.get("curatorRereviewRequired") is False and
            entry_0072.get("promotionBlocked") is False and
            entry_0072.get("independentCuratorReviewRequested") is False and
            entry_0072.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0072.get("curatorDecision", {}).get("status") == "APPROVED" and
            entry_0072.get("curatorDecision", {}).get("promotionAuthorized") is True and
            entry_0072.get("curatorDecision", {}).get("traceId") ==
            "efe70613-f3a2-4102-a7d1-a8b70d609373" and
            entry_0072.get("curatorDecision", {}).get("reviewSha256") ==
            expected_hashes_0072["freshReview"] and
            entry_0072.get("priorCurationHistory", {}).get("qualityRejection", {}).get("reviewSha256") ==
            expected_hashes_0072["review"] and
            entry_0072.get("derivedSftView", {}).get("sha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            entry_0072.get("derivedSftView", {}).get("reviewedArtifactSha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            entry_0072.get("derivedSftView", {}).get("reviewedRejectedCandidate", {}).get("sha256") ==
            expected_hashes_0072["candidate"] and
            entry_0072.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0072.get("correctionOverlay", {}).get("sha256") ==
            expected_hashes_0072["rejectionOverlay"] and
            entry_0072.get("promotionEvidence", {}).get("sha256") ==
            expected_hashes_0072["promotion"] and
            entry_0072.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0072.get("traceDurationProvenance", {}).get("durationMilliseconds") == 1261042 and
            entry_0072.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0072.get("coPartitionWith") == expected_co_partition_0072,
            "episode 0072 manifest approval, preserved rejection, warnings, duration, or partition mismatch")
    require(sum(1 for entry in entries if entry.get("traceId") ==
                "9a03acb4-205b-4461-a68c-d9cee907084a") == 1 and
            sum(1 for entry in entries if entry.get("episodeId") == episode_id_0072) == 1,
            "episode 0072 trace or episode ID is duplicated")
    for ref_0072 in raw_0072.get("artifacts", []):
        local_ref(ref_0072, "episode 0072 raw artifact")
    expected_outputs_0072 = {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"}
    require(entry_0072.get("outputs") == expected_outputs_0072 and
            fresh_review_0072.get("exclusions") == expected_outputs_0072 and
            promotion_0072.get("outputs") == expected_outputs_0072 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0072}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0072}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0072}.json").exists(),
            "episode 0072 emitted an unauthorized RL, preference, or evaluation artifact")
    require(review_0072.get("decision") == "QUALITY_REJECTED" and
            review_0072.get("curatorProvenance", {}).get("decision") == "REJECT_SFT_PROMOTION" and
            review_0072.get("curatorProvenance", {}).get("promotionAuthorized") is False and
            review_0072.get("curatorProvenance", {}).get("decisionTraceId") ==
            "29d16026-6d88-47c9-85c6-c3489c90203e" and
            review_0072.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            review_0072.get("coPartitionWith") == expected_co_partition_0072 and
            review_0072.get("blockingFindings", [{}])[0].get("id") ==
            "SFT-QUALITY-REPETITIVE-SUCCESS-OUTPUT" and
            review_0072.get("requiredCorrection", {}).get(
                "preserveExistingRawAndReviewedCandidateBytes") is True and
            review_0072.get("requiredCorrection", {}).get("freshIndependentRereviewRequired") is True,
            "episode 0072 independent QUALITY_REJECTED review mismatch")
    for ref_0072 in review_0072.get("reviewedArtifacts", []):
        local_ref(ref_0072, "episode 0072 curator reviewed artifact")
    require(fresh_review_0072.get("decision") == "CURATED_SFT" and
            fresh_review_0072.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            fresh_review_0072.get("curatorProvenance", {}).get("decision") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            fresh_review_0072.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            fresh_review_0072.get("curatorProvenance", {}).get("decisionTraceId") ==
            "efe70613-f3a2-4102-a7d1-a8b70d609373" and
            fresh_review_0072.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            fresh_review_0072.get("approvedExport", {}).get("sha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            fresh_review_0072.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            fresh_review_0072.get("priorDecisionAndCorrectionChain", {}).get(
                "qualityRejection", {}).get("reviewSha256") == expected_hashes_0072["review"] and
            fresh_review_0072.get("priorDecisionAndCorrectionChain", {}).get(
                "correction", {}).get("overlaySha256") == expected_hashes_0072["rejectionOverlay"] and
            fresh_review_0072.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            fresh_review_0072.get("traceDurationProvenance", {}).get(
                "largestEventGapMilliseconds") == 599145 and
            fresh_review_0072.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            fresh_review_0072.get("coPartitionWith") == expected_co_partition_0072 and
            fresh_review_0072.get("blockingFindings") == [],
            "episode 0072 fresh independent rereview approval mismatch")
    for ref_0072 in fresh_review_0072.get("reviewedArtifacts", []):
        local_ref(ref_0072, "episode 0072 fresh curator reviewed artifact")
    local_ref(fresh_review_0072.get("approvedExport", {}),
              "episode 0072 fresh curator approved export")
    require(promotion_0072.get("status") == "CURATED_SFT" and
            promotion_0072.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            promotion_0072.get("rawEpisode", {}).get("sha256") == expected_hashes_0072["raw"] and
            promotion_0072.get("originalReviewedArtifact", {}).get("sha256") ==
            expected_hashes_0072["candidate"] and
            promotion_0072.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            promotion_0072.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            promotion_0072.get("promotedArtifact", {}).get("byteIdenticalToReviewedArtifact") is True and
            promotion_0072.get("independentCuration", {}).get("decisionTraceId") ==
            "efe70613-f3a2-4102-a7d1-a8b70d609373" and
            promotion_0072.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0072["freshReview"] and
            promotion_0072.get("correctionBinding", {}).get("priorRejectionReviewSha256") ==
            expected_hashes_0072["review"] and
            promotion_0072.get("correctionBinding", {}).get("rejectionOverlaySha256") ==
            expected_hashes_0072["rejectionOverlay"] and
            promotion_0072.get("originalQuarantineImmutable") is True and
            promotion_0072.get("minimizedQuarantineImmutable") is True and
            promotion_0072.get("priorRejectionImmutable") is True and
            promotion_0072.get("rejectionOverlayImmutable") is True and
            promotion_0072.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            promotion_0072.get("traceDurationProvenance", {}).get(
                "largestEventGapMilliseconds") == 599145 and
            promotion_0072.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            promotion_0072.get("coPartitionWith") == expected_co_partition_0072 and
            promotion_0072.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") == {
                    "raw": 72,
                    "promoted": 53,
                    "originalQuarantineViews": 72,
                    "correctionCandidates": 3,
                    "totalQuarantineArtifacts": 75,
                },
            "episode 0072 promotion, append-only history, warnings, partition, or counts mismatch")
    local_ref(promotion_0072.get("rawEpisode", {}), "episode 0072 promotion raw")
    local_ref(promotion_0072.get("originalReviewedArtifact", {}),
              "episode 0072 promotion original candidate")
    local_ref(promotion_0072.get("reviewedArtifact", {}),
              "episode 0072 promotion minimized candidate")
    local_ref(promotion_0072.get("promotedArtifact", {}),
              "episode 0072 promoted artifact")
    require(rejection_overlay_0072.get("status") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            rejection_overlay_0072.get("curatorDecision", {}).get("persistedReview", {}).get("sha256") ==
            expected_hashes_0072["review"] and
            rejection_overlay_0072.get("immutableSources", {}).get("rawEpisode", {}).get("sha256") ==
            expected_hashes_0072["raw"] and
            rejection_overlay_0072.get("immutableSources", {}).get(
                "reviewedQuarantinedSft", {}).get("sha256") == expected_hashes_0072["candidate"] and
            rejection_overlay_0072.get("correctedDerivedCandidate", {}).get("sha256") ==
            expected_hashes_0072["minimizedCandidate"] and
            rejection_overlay_0072.get("correctedDerivedCandidate", {}).get(
                "messagesCanonicalSha256") == expected_hashes_0072["minimizedMessagesCanonical"] and
            rejection_overlay_0072.get("effectiveStatus", {}).get("promotionBlocked") is True and
            rejection_overlay_0072.get("freshRereviewHandoff", {}).get("status") ==
            "PENDING_FRESH_INDEPENDENT_REVIEW" and
            rejection_overlay_0072.get("freshRereviewHandoff", {}).get("prohibitedOutputs") ==
            ["PROMOTION", "RL", "PREFERENCE", "EVALUATION"],
            "episode 0072 rejection overlay hash binding or blocked handoff mismatch")
    for ref_name_0072 in ("rawEpisode", "reviewedQuarantinedSft", "traceValidation",
                           "verificationEvidence", "implementationPatch"):
        local_ref(rejection_overlay_0072.get("immutableSources", {}).get(ref_name_0072, {}),
                  f"episode 0072 rejection overlay {ref_name_0072}")
    local_ref(entry_0072.get("correctionOverlay", {}), "episode 0072 manifest rejection overlay")
    curator_trace_0072 = review_0072.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0072 = {
        name: trace_ref(curator_trace_0072.get(name, {}), "episode 0072 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0072.values()):
        curator_seal_0072 = load(resolved_curator_0072["seal"])
        curator_metadata_0072 = load(resolved_curator_0072["metadata"])
        require(curator_seal_0072.get("complete") is True and
                curator_seal_0072.get("exitCode") == 0 and
                curator_seal_0072.get("eventCount") == 253 and
                curator_seal_0072.get("eventsSha256") ==
                curator_trace_0072.get("events", {}).get("sha256") and
                curator_seal_0072.get("metadataSha256") ==
                curator_trace_0072.get("metadata", {}).get("sha256") and
                curator_seal_0072.get("initialGit", {}).get("head") ==
                "5f68ca0d27a858e2a3e1ff7df0724a8637ef4ea8" and
                curator_seal_0072.get("finalGit", {}).get("head") ==
                "5f68ca0d27a858e2a3e1ff7df0724a8637ef4ea8" and
                curator_metadata_0072.get("agent") == "dataset-curator" and
                curator_metadata_0072.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0072.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0072 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0072["events"], curator_seal_0072,
                          "episode 0072 curator")
        require(audit_event_pairs(resolved_curator_0072["events"],
                                  "episode 0072 curator") == (60, 60, 60),
                "episode 0072 curator tool proof is not 60/60/60")
        curator_events_text_0072 = resolved_curator_0072["events"].read_text(encoding="utf-8")
        for expected_decision_text_0072 in (
            '\\"curatorStatus\\": \\"QUALITY_REJECTED\\"',
            '\\"decision\\": \\"REJECT_SFT_PROMOTION\\"',
            expected_hashes_0072["raw"],
            expected_hashes_0072["candidate"],
            expected_hashes_0072["patch"],
            expected_hashes_0072["traceValidation"],
            expected_hashes_0072["verification"],
            "SFT-QUALITY-REPETITIVE-SUCCESS-OUTPUT",
            "kms-aes-gcm-vocabulary",
            "Do not promote or overwrite the reviewed candidate",
        ):
            require(expected_decision_text_0072 in curator_events_text_0072,
                    f"episode 0072 curator trace lacks rejection binding {expected_decision_text_0072}")
    fresh_curator_trace_0072 = fresh_review_0072.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_fresh_curator_0072 = {
        name: trace_ref(fresh_curator_trace_0072.get(name, {}),
                        "episode 0072 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0072.values()):
        fresh_curator_seal_0072 = load(resolved_fresh_curator_0072["seal"])
        fresh_curator_metadata_0072 = load(resolved_fresh_curator_0072["metadata"])
        require(fresh_curator_seal_0072.get("complete") is True and
                fresh_curator_seal_0072.get("exitCode") == 0 and
                fresh_curator_seal_0072.get("eventCount") == 325 and
                fresh_curator_seal_0072.get("eventsSha256") ==
                fresh_curator_trace_0072.get("events", {}).get("sha256") and
                fresh_curator_seal_0072.get("metadataSha256") ==
                fresh_curator_trace_0072.get("metadata", {}).get("sha256") and
                fresh_curator_seal_0072.get("initialGit", {}).get("head") ==
                "9cfdda3a4cae9cdf50f58cb65c618dc6a2522493" and
                fresh_curator_seal_0072.get("finalGit", {}).get("head") ==
                "9cfdda3a4cae9cdf50f58cb65c618dc6a2522493" and
                fresh_curator_metadata_0072.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0072.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0072.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0072 fresh curator sealed trace provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0072["events"], fresh_curator_seal_0072,
                          "episode 0072 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0072["events"],
                                  "episode 0072 fresh curator") == (59, 59, 59),
                "episode 0072 fresh curator tool proof is not 59/59/59")
        fresh_curator_events_text_0072 = resolved_fresh_curator_0072["events"].read_text(
            encoding="utf-8")
        for expected_fresh_decision_text_0072 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0072["raw"],
            expected_hashes_0072["candidate"],
            expected_hashes_0072["minimizedCandidate"],
            expected_hashes_0072["minimizedMessagesCanonical"],
            expected_hashes_0072["review"],
            expected_hashes_0072["rejectionOverlay"],
            expected_hashes_0072["patch"],
            "PASS_ONLY_TWO_84_LINE_SUCCESS_LISTINGS_COLLAPSED",
            "REQ-KMS-ENCRYPTION-005-case-24",
            "kms-aes-gcm-vocabulary",
            "requireByteIdenticalExport",
        ):
            require(expected_fresh_decision_text_0072 in fresh_curator_events_text_0072,
                    f"episode 0072 fresh curator trace lacks approval binding {expected_fresh_decision_text_0072}")
    trace_0072 = entry_0072.get("sealedTraceArtifacts", {})
    resolved_0072 = {
        name: trace_ref(trace_0072.get(name, {}), "episode 0072", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0072.values()):
        seal_0072 = load(resolved_0072["seal"])
        metadata_0072 = load(resolved_0072["metadata"])
        require(seal_0072.get("complete") is True and seal_0072.get("exitCode") == 0 and
                seal_0072.get("eventCount") == 256 and
                seal_0072.get("eventsSha256") == trace_0072.get("events", {}).get("sha256") and
                seal_0072.get("metadataSha256") == trace_0072.get("metadata", {}).get("sha256") and
                metadata_0072.get("agent") == "spec-driven" and
                metadata_0072.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0072.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0072 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0072["events"], seal_0072, "episode 0072")
        require(audit_event_pairs(resolved_0072["events"], "episode 0072") == (50, 50, 50),
                "episode 0072 source tool proof is not 50/50/50")
        require(runtime_tool_registry_fingerprint(resolved_0072["events"], "episode 0072") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0072.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0072 source runtime/metadata registry warning mismatch")

    # Episode 0073: behavior-verified canonical MAGNONCE directory basename.
    episode_id_0073 = "0073-magnonce-directory-basename"
    raw_path_0073 = DATASET / f"raw/v2/{episode_id_0073}.json"
    candidate_path_0073 = DATASET / f"curated/quarantine/{episode_id_0073}.messages.json"
    minimized_candidate_path_0073 = DATASET / (
        f"curated/quarantine/{episode_id_0073}.minimized-f89ec0bc.messages.json")
    trace_validation_path_0073 = DATASET / f"artifacts/{episode_id_0073}/trace-validation.json"
    verification_path_0073 = DATASET / f"artifacts/{episode_id_0073}/verification-evidence.json"
    patch_path_0073 = DATASET / f"artifacts/{episode_id_0073}/worktree.patch"
    review_path_0073 = DATASET / "artifacts/final-curation/0073-independent-review.json"
    fresh_review_path_0073 = DATASET / "artifacts/final-curation/0073-independent-rereview-approval.json"
    rejection_overlay_path_0073 = DATASET / f"artifacts/{episode_id_0073}/curator-rejection-overlay.json"
    promotion_path_0073 = DATASET / f"artifacts/{episode_id_0073}/sft-promotion.json"
    promoted_path_0073 = DATASET / f"curated/sft/{episode_id_0073}.messages.json"
    raw_0073 = raw.get(episode_id_0073, {})
    candidate_0073 = load(candidate_path_0073)
    minimized_candidate_0073 = load(minimized_candidate_path_0073)
    trace_validation_0073 = load(trace_validation_path_0073)
    verification_0073 = load(verification_path_0073)
    review_0073 = load(review_path_0073)
    fresh_review_0073 = load(fresh_review_path_0073)
    rejection_overlay_0073 = load(rejection_overlay_path_0073)
    promotion_0073 = load(promotion_path_0073)
    entry_0073 = by_id.get(episode_id_0073, {})
    expected_hashes_0073 = {
        "raw": "fb9891833265598e209b32ffdedad56c4ee3ddb0da97fe6abb20c6bbb2f92e65",
        "candidate": "f89ec0bc392e99f94db71544663501fc8f9673ea2bf3d0349306c5052d936d4f",
        "messagesCanonical": "7c0c664e127779749af43ce28d1e88cebfaf37bc672baec23d2b39cbdb65babd",
        "minimizedCandidate": "dead59a0cf40d6f5b7f2fbe9f05621365c8f3166e66890c48b9ca8611c55b7cc",
        "minimizedMessagesCanonical": "90333d7ff82abf7fa59f0691b73b4c24e9e3fc40171db6e14a4642f4e63e5309",
        "traceValidation": "e200004eae68097fb69fc2452c437a8389168a5da45dea802f8ffebeb899227e",
        "verification": "6151943e8c8e78028176e6bbf088a15d90339c5b03fcf311290489def3c051d9",
        "patch": "e9c8e55eecc1473be3d4b8d2be4b807141c4014125424982fdfa3c3bce46e348",
        "review": "708e0d70767c28399898d81f72413bf7bdb81e0196bab433e5f5678656f7f010",
        "freshReview": "d1f7d1de0cf129cfacfbcffeafa7f6b7d6f89dd981d753ba163c18aae312d35b",
        "rejectionOverlay": "ce7f123e6c9774432c965a2c225746c90c39d8da028dc4c924ebf7d3df52b219",
        "promotion": "7392c8644783d7f0eb69a53682f0face57bd9431e40853a6091a18dabc98717e",
    }
    require(raw_path_0073.is_file() and digest(raw_path_0073) == expected_hashes_0073["raw"] and
            raw_path_0073.stat().st_size == 122567 and
            candidate_path_0073.is_file() and digest(candidate_path_0073) == expected_hashes_0073["candidate"] and
            candidate_path_0073.stat().st_size == 58000 and
            digest(minimized_candidate_path_0073) == expected_hashes_0073["minimizedCandidate"] and
            minimized_candidate_path_0073.stat().st_size == 57457 and
            digest(review_path_0073) == expected_hashes_0073["review"] and
            review_path_0073.stat().st_size == 9883 and
            digest(fresh_review_path_0073) == expected_hashes_0073["freshReview"] and
            fresh_review_path_0073.stat().st_size == 15879 and
            digest(rejection_overlay_path_0073) == expected_hashes_0073["rejectionOverlay"] and
            rejection_overlay_path_0073.stat().st_size == 14159 and
            digest(promotion_path_0073) == expected_hashes_0073["promotion"] and
            promotion_path_0073.stat().st_size == 11491 and
            digest(promoted_path_0073) == expected_hashes_0073["minimizedCandidate"] and
            promoted_path_0073.read_bytes() == minimized_candidate_path_0073.read_bytes() and
            digest(trace_validation_path_0073) == expected_hashes_0073["traceValidation"] and
            digest(verification_path_0073) == expected_hashes_0073["verification"] and
            digest(patch_path_0073) == expected_hashes_0073["patch"] and
            patch_path_0073.stat().st_size == 4788,
            "episode 0073 raw, candidate, evidence, or patch hashes mismatch")
    canonical_messages_0073 = hashlib.sha256(json.dumps(
        candidate_0073.get("messages", []), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    derivation_0073 = candidate_0073.get("derivation", {})
    collapsed_0073 = derivation_0073.get("outputMinimization", {}).get(
        "collapsedSuccessfulSuiteObservations", [])
    expected_co_partition_0073 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
        "0068-aes-key-use-audit-event",
        "0069-aes-operation-failure-code-vocabulary",
        "0070-keymetadata-empty-usages-least-capability",
        "0071-magnonce-authority-canonical-encoding",
        "0072-magnonce-authority-strict-parsing",
    ]
    require(canonical_messages_0073 == expected_hashes_0073["messagesCanonical"] and
            derivation_0073.get("messagesCanonicalSha256") == expected_hashes_0073["messagesCanonical"] and
            derivation_0073.get("selectedToolCalls") == 26 and
            derivation_0073.get("structuredToolPairs") == 26 and
            derivation_0073.get("messageCount") == 54 and
            derivation_0073.get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 26, "tool": 26} and
            len(candidate_0073.get("messages", [])) == 54 and
            has_sft_tool_structure(candidate_0073) and
            candidate_0073.get("curationStatus") == "QUARANTINED" and
            candidate_0073.get("independentApprovalRequired") is True and
            candidate_0073.get("quarantine") == {
                "promotionBlocked": True,
                "disposition": "NEEDS_INDEPENDENT_CURATOR_REVIEW",
                "reason": "Mechanically validated proactively minimized derivation remains blocked pending separate read-only curation.",
            } and candidate_0073.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            candidate_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            candidate_0073.get("coPartitionWith") == expected_co_partition_0073 and
            [item.get("omittedRepetitiveSuccessfulListingLines") for item in collapsed_0073] == [144, 84],
            "episode 0073 candidate shape, minimization, status, outputs, or partition mismatch")
    minimized_messages_0073 = minimized_candidate_0073.get("messages", [])
    minimized_derivation_0073 = minimized_candidate_0073.get("derivation", {})
    minimized_canonical_0073 = hashlib.sha256(json.dumps(
        minimized_messages_0073, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    minimized_call_ids_0073 = [
        call.get("id")
        for message in minimized_messages_0073 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    ]
    setup_call_id_0073 = (
        "call_tb04VNzxDNBgUUCdauXjnT2X|"
        "fc_01a52e9fb701f3c5016a5b228036288191a694249ede732034")
    redundant_patch_call_id_0073 = (
        "call_uIwvQPjzlUcHTdUbmcfV9bkz|"
        "fc_01a52e9fb701f3c5016a5b235120648191be5b827704b25d3d")
    final_patch_call_id_0073 = (
        "call_4GQM4AIHzTlyHiNtnQlBt5Bm|"
        "fc_01a52e9fb701f3c5016a5b23857110819185d7b37a51f7760a")
    minimized_tool_by_id_0073 = {
        message.get("tool_call_id"): message.get("content", "")
        for message in minimized_messages_0073 if message.get("role") == "tool"
    }
    bounded_setup_0073 = minimized_derivation_0073.get(
        "outputMinimization", {}).get("boundedFailedSetupObservation", {})
    require(minimized_canonical_0073 == expected_hashes_0073["minimizedMessagesCanonical"] and
            minimized_derivation_0073.get("messagesCanonicalSha256") ==
            expected_hashes_0073["minimizedMessagesCanonical"] and
            minimized_derivation_0073.get("selectedToolCalls") == 26 and
            minimized_derivation_0073.get("structuredToolPairs") == 26 and
            minimized_derivation_0073.get("messageCount") == 54 and
            minimized_derivation_0073.get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 26, "tool": 26} and
            len(minimized_messages_0073) == 54 and
            has_sft_tool_structure(minimized_candidate_0073) and
            minimized_candidate_0073.get("curationStatus") == "QUARANTINED" and
            minimized_candidate_0073.get("quarantine", {}).get("promotionBlocked") is True and
            minimized_candidate_0073.get("quarantine", {}).get("disposition") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            minimized_candidate_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            minimized_candidate_0073.get("coPartitionWith") == expected_co_partition_0073 and
            minimized_candidate_0073.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0073 minimized candidate shape, status, outputs, or partition mismatch")
    require(minimized_call_ids_0073.count(setup_call_id_0073) == 1 and
            redundant_patch_call_id_0073 not in minimized_call_ids_0073 and
            minimized_call_ids_0073.count(final_patch_call_id_0073) == 1 and
            bounded_setup_0073.get("sourceObservationSha256") ==
            "f4475b678ef452782345e4e9f9508fbf929635fefbc077f15b22e285dd493068" and
            bounded_setup_0073.get("sourceObservationByteSize") == 5324 and
            bounded_setup_0073.get("sourceObservationLineCount") == 33 and
            bounded_setup_0073.get("sealedExitCode") == 64 and
            bounded_setup_0073.get("omittedRepetitiveLines") == 29 and
            "Command exited with code 64" in minimized_tool_by_id_0073.get(setup_call_id_0073, "") and
            len(minimized_tool_by_id_0073.get(setup_call_id_0073, "").encode("utf-8")) < 600 and
            "diff --git a/trust-engine-kms-domain/src/main/java" in
            minimized_tool_by_id_0073.get(final_patch_call_id_0073, ""),
            "episode 0073 bounded Java 8 evidence or complete patch deduplication mismatch")
    checks_0073 = trace_validation_0073.get("checks", {})
    require(raw_0073.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0073.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0073.get("provenance", {}).get("initialCommit") ==
            "7f6d7252e9aa8925bbd03f849932e914d49be9d7" and
            raw_0073.get("provenance", {}).get("finalCommit") ==
            "8de643220c2cad611c1b889a42e5e56c97b9c51f" and
            raw_0073.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0073.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0073.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW" and not raw_exit_code_contradictions(raw_0073),
            "episode 0073 raw provenance, curation, termination, or exit evidence mismatch")
    require(checks_0073.get("hashChainValid") is True and
            checks_0073.get("eventCount") == 328 and
            checks_0073.get("assistantToolCalls") == 53 and
            checks_0073.get("toolExecutionStarts") == 53 and
            checks_0073.get("toolExecutionEnds") == 53 and
            checks_0073.get("parallelAssistantToolCallGroups") == 0 and
            checks_0073.get("selectedDerivedToolPairs") == 26 and
            checks_0073.get("newSubjectAbsentAtBase") is True and
            checks_0073.get("describeCreatedInitialSpecification") is True and
            checks_0073.get("productionAbsentThroughFirstSpecificationEdit") is True and
            checks_0073.get("productionCreationMode") == "JAVASPEC_RUN_GENERATE" and
            checks_0073.get("generationFirstCreatedProduction") is True and
            checks_0073.get("meaningfulStructuralMissingSubjectRed") is True and
            checks_0073.get("meaningfulGeneratedMissingMemberCompilationRed") is True and
            checks_0073.get("redReportsAbsentAsDisclosed") is True and
            checks_0073.get("selectedGreenOne") is True and
            checks_0073.get("fullSubjectGreenOne") is True and
            checks_0073.get("fullDomainGreenSixty") is True and
            checks_0073.get("mavenModuleExitZero") is True and
            checks_0073.get("mavenLogEmptyAsDisclosed") is True and
            checks_0073.get("zeroPending") is True and
            checks_0073.get("exactTwoPaths") is True and
            checks_0073.get("runtimeMetadataAndHandoffAgree") is False and
            checks_0073.get("correctedNoExampleSetupFailures") == 3,
            "episode 0073 seal, generation, RED/GREEN, warnings, or scope checks mismatch")
    require(verification_0073.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0073.get("productionCreation", {}).get("mode") == "JAVASPEC_RUN_GENERATE" and
            verification_0073.get("directoryBasenameContract", {}).get("status") == "PASS" and
            verification_0073.get("directoryBasenameContract", {}).get("normalization") is False and
            verification_0073.get("directoryBasenameContract", {}).get("pathRootFilesystemOperations") is False and
            len(verification_0073.get("scope", {}).get("exactChangedPaths", [])) == 2 and
            verification_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            verification_0073.get("coPartitionWith") == expected_co_partition_0073 and
            verification_0073.get("requirementCoverage", {}).get("scenarioCompletion") == "NOT_CLAIMED" and
            verification_0073.get("baseline", {}).get(
                "correctedNoExampleAttempts", [{}, {}, {}])[2].get("exitCode") == 1,
            "episode 0073 basename, immutable setup evidence, scope, coverage, or partition mismatch")
    require(entry_0073.get("sha256") == expected_hashes_0073["raw"] and
            entry_0073.get("datasetWriterStatus") == "ACCEPTED_RAW" and
            entry_0073.get("effectiveCurationStatus") == "CURATED_SFT" and
            entry_0073.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            entry_0073.get("curatorRereviewRequired") is False and
            entry_0073.get("promotionBlocked") is False and
            entry_0073.get("independentCuratorReviewRequested") is False and
            entry_0073.get("sftEligibility", {}).get("status") == "APPROVED" and
            entry_0073.get("curatorDecision", {}).get("status") == "APPROVED" and
            entry_0073.get("curatorDecision", {}).get("promotionAuthorized") is True and
            entry_0073.get("curatorDecision", {}).get("traceId") ==
            "f3642f9e-9f25-4f47-80ab-d48d0e33ea21" and
            entry_0073.get("curatorDecision", {}).get("reviewSha256") ==
            expected_hashes_0073["freshReview"] and
            entry_0073.get("priorCurationHistory", {}).get("qualityRejection", {}).get(
                "reviewSha256") == expected_hashes_0073["review"] and
            entry_0073.get("derivedSftView", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            entry_0073.get("derivedSftView", {}).get("reviewedArtifactSha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            entry_0073.get("derivedSftView", {}).get("reviewedRejectedCandidate", {}).get(
                "sha256") == expected_hashes_0073["candidate"] and
            entry_0073.get("derivedSftView", {}).get("status") == "CURATED_SFT" and
            entry_0073.get("correctionOverlay", {}).get("sha256") ==
            expected_hashes_0073["rejectionOverlay"] and
            entry_0073.get("promotionEvidence", {}).get("sha256") ==
            expected_hashes_0073["promotion"] and
            entry_0073.get("effectiveEvidenceCorrections", {}).get(
                "setupAttemptExitCode", {}).get("recordedValue") == 1 and
            entry_0073.get("effectiveEvidenceCorrections", {}).get(
                "setupAttemptExitCode", {}).get("effectiveValue") == 64 and
            entry_0073.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0073.get("traceDurationProvenance", {}).get("durationMilliseconds") == 552538 and
            entry_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0073.get("coPartitionWith") == expected_co_partition_0073 and
            sum(1 for entry in entries if entry.get("episodeId") == episode_id_0073) == 1,
            "episode 0073 manifest approval, preserved rejection, warnings, duration, or partition mismatch")
    require(review_0073.get("decision") == "QUALITY_REJECTED" and
            review_0073.get("curatorProvenance", {}).get("decision") == "REJECT_SFT_PROMOTION" and
            review_0073.get("curatorProvenance", {}).get("promotionAuthorized") is False and
            review_0073.get("curatorProvenance", {}).get("decisionTraceId") ==
            "6fac788a-0526-41ab-8172-e3b7c79633c0" and
            review_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            review_0073.get("coPartitionWith") == expected_co_partition_0073 and
            [finding.get("id") for finding in review_0073.get("blockingFindings", [])] == [
                "0073-SETUP-EXIT-CODE-MISMATCH", "0073-DUPLICATE-FINAL-PATCH-OUTPUT"] and
            review_0073.get("requiredCorrection", {}).get("setupExitCodeCorrectionViaOverlay") == 64 and
            review_0073.get("requiredCorrection", {}).get("removeRedundantToolPair") ==
            redundant_patch_call_id_0073 and
            review_0073.get("requiredCorrection", {}).get("retainFinalPatchToolPair") ==
            final_patch_call_id_0073 and
            review_0073.get("requiredCorrection", {}).get("freshIndependentRereviewRequired") is True and
            review_0073.get("correctedCandidate", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"],
            "episode 0073 independent QUALITY_REJECTED review mismatch")
    for ref_0073 in review_0073.get("reviewedArtifacts", []):
        local_ref(ref_0073, "episode 0073 curator reviewed artifact")
    require(fresh_review_0073.get("decision") == "CURATED_SFT" and
            fresh_review_0073.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            fresh_review_0073.get("curatorProvenance", {}).get("decision") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            fresh_review_0073.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            fresh_review_0073.get("curatorProvenance", {}).get("decisionTraceId") ==
            "f3642f9e-9f25-4f47-80ab-d48d0e33ea21" and
            fresh_review_0073.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            fresh_review_0073.get("approvedExport", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            fresh_review_0073.get("approvedExport", {}).get(
                "byteIdenticalToReviewedArtifact") is True and
            fresh_review_0073.get("priorDecisionAndCorrectionChain", {}).get(
                "qualityRejection", {}).get("reviewSha256") == expected_hashes_0073["review"] and
            fresh_review_0073.get("priorDecisionAndCorrectionChain", {}).get(
                "correction", {}).get("overlaySha256") == expected_hashes_0073["rejectionOverlay"] and
            fresh_review_0073.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            fresh_review_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            fresh_review_0073.get("coPartitionWith") == expected_co_partition_0073 and
            fresh_review_0073.get("blockingFindings") == [],
            "episode 0073 fresh independent rereview approval mismatch")
    for ref_0073 in fresh_review_0073.get("reviewedArtifacts", []):
        local_ref(ref_0073, "episode 0073 fresh curator reviewed artifact")
    local_ref(fresh_review_0073.get("approvedExport", {}),
              "episode 0073 fresh curator approved export")
    require(promotion_0073.get("status") == "CURATED_SFT" and
            promotion_0073.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            promotion_0073.get("rawEpisode", {}).get("sha256") == expected_hashes_0073["raw"] and
            promotion_0073.get("originalReviewedArtifact", {}).get("sha256") ==
            expected_hashes_0073["candidate"] and
            promotion_0073.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            promotion_0073.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            promotion_0073.get("promotedArtifact", {}).get(
                "byteIdenticalToReviewedArtifact") is True and
            promotion_0073.get("independentCuration", {}).get("decisionTraceId") ==
            "f3642f9e-9f25-4f47-80ab-d48d0e33ea21" and
            promotion_0073.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0073["freshReview"] and
            promotion_0073.get("correctionBinding", {}).get("priorRejectionReviewSha256") ==
            expected_hashes_0073["review"] and
            promotion_0073.get("correctionBinding", {}).get("rejectionOverlaySha256") ==
            expected_hashes_0073["rejectionOverlay"] and
            promotion_0073.get("originalQuarantineImmutable") is True and
            promotion_0073.get("minimizedQuarantineImmutable") is True and
            promotion_0073.get("priorRejectionImmutable") is True and
            promotion_0073.get("rejectionOverlayImmutable") is True and
            promotion_0073.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            promotion_0073.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            promotion_0073.get("coPartitionWith") == expected_co_partition_0073 and
            promotion_0073.get("persistenceSynchronization", {}).get(
                "auditValidatorCountsAfterPromotion") == {
                    "raw": 73, "promoted": 54, "originalQuarantineViews": 73,
                    "correctionCandidates": 4, "totalQuarantineArtifacts": 77,
                },
            "episode 0073 promotion, append-only history, partition, or counts mismatch")
    local_ref(promotion_0073.get("rawEpisode", {}), "episode 0073 promotion raw")
    local_ref(promotion_0073.get("originalReviewedArtifact", {}),
              "episode 0073 promotion original candidate")
    local_ref(promotion_0073.get("reviewedArtifact", {}),
              "episode 0073 promotion minimized candidate")
    local_ref(promotion_0073.get("promotedArtifact", {}),
              "episode 0073 promoted artifact")
    correction_0073 = rejection_overlay_0073.get("effectiveEvidenceCorrections", {}).get(
        "setupAttemptExitCode", {})
    require(rejection_overlay_0073.get("status") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            rejection_overlay_0073.get("curatorDecision", {}).get(
                "persistedReview", {}).get("sha256") == expected_hashes_0073["review"] and
            rejection_overlay_0073.get("immutableSources", {}).get(
                "rawEpisode", {}).get("sha256") == expected_hashes_0073["raw"] and
            rejection_overlay_0073.get("immutableSources", {}).get(
                "reviewedQuarantinedSft", {}).get("sha256") == expected_hashes_0073["candidate"] and
            rejection_overlay_0073.get("immutableSources", {}).get(
                "verificationEvidence", {}).get("sha256") == expected_hashes_0073["verification"] and
            correction_0073.get("jsonPointer") ==
            "/baseline/correctedNoExampleAttempts/2/exitCode" and
            correction_0073.get("recordedValue") == 1 and
            correction_0073.get("effectiveValue") == 64 and
            correction_0073.get("sourceObservationSha256") ==
            "f4475b678ef452782345e4e9f9508fbf929635fefbc077f15b22e285dd493068" and
            rejection_overlay_0073.get("correctedDerivedCandidate", {}).get("sha256") ==
            expected_hashes_0073["minimizedCandidate"] and
            rejection_overlay_0073.get("correctedDerivedCandidate", {}).get(
                "messagesCanonicalSha256") == expected_hashes_0073["minimizedMessagesCanonical"] and
            rejection_overlay_0073.get("correctedDerivedCandidate", {}).get(
                "removedRedundantPatchPair", {}).get("toolCallId") == redundant_patch_call_id_0073 and
            rejection_overlay_0073.get("correctedDerivedCandidate", {}).get(
                "retainedFinalPatchPair", {}).get("toolCallId") == final_patch_call_id_0073 and
            rejection_overlay_0073.get("effectiveStatus", {}).get("promotionBlocked") is True and
            rejection_overlay_0073.get("freshRereviewHandoff", {}).get("status") ==
            "PENDING_FRESH_INDEPENDENT_REVIEW" and
            rejection_overlay_0073.get("freshRereviewHandoff", {}).get("prohibitedOutputs") ==
            ["PROMOTION", "RL", "PREFERENCE", "EVALUATION"],
            "episode 0073 rejection overlay correction, hash binding, or blocked handoff mismatch")
    for ref_name_0073 in ("rawEpisode", "reviewedQuarantinedSft", "traceValidation",
                          "verificationEvidence", "implementationPatch"):
        local_ref(rejection_overlay_0073.get("immutableSources", {}).get(ref_name_0073, {}),
                  f"episode 0073 rejection overlay {ref_name_0073}")
    local_ref(entry_0073.get("correctionOverlay", {}), "episode 0073 manifest rejection overlay")
    expected_outputs_0073 = {"rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"}
    require(entry_0073.get("outputs") == expected_outputs_0073 and
            review_0073.get("exclusions") == {
                "promotion": "NOT_AUTHORIZED", "rl": "NOT_EMITTED",
                "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"} and
            fresh_review_0073.get("exclusions") == expected_outputs_0073 and
            promotion_0073.get("outputs") == expected_outputs_0073 and
            not (DATASET / f"rl/v1/sidecars/{episode_id_0073}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0073}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0073}.json").exists(),
            "episode 0073 emitted an unauthorized RL, preference, or evaluation artifact")
    curator_trace_0073 = review_0073.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0073 = {
        name: trace_ref(curator_trace_0073.get(name, {}),
                        "episode 0073 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0073.values()):
        curator_seal_0073 = load(resolved_curator_0073["seal"])
        curator_metadata_0073 = load(resolved_curator_0073["metadata"])
        require(curator_seal_0073.get("complete") is True and
                curator_seal_0073.get("exitCode") == 0 and
                curator_seal_0073.get("eventCount") == 255 and
                curator_seal_0073.get("eventsSha256") ==
                curator_trace_0073.get("events", {}).get("sha256") and
                curator_seal_0073.get("metadataSha256") ==
                curator_trace_0073.get("metadata", {}).get("sha256") and
                curator_seal_0073.get("initialGit", {}).get("head") ==
                "977b78a70983447c6f90f5ab84e7e532e1bd4068" and
                curator_seal_0073.get("finalGit", {}).get("head") ==
                "977b78a70983447c6f90f5ab84e7e532e1bd4068" and
                curator_metadata_0073.get("agent") == "dataset-curator" and
                curator_metadata_0073.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0073.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0073 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0073["events"], curator_seal_0073,
                          "episode 0073 curator")
        require(audit_event_pairs(resolved_curator_0073["events"],
                                  "episode 0073 curator") == (56, 56, 56),
                "episode 0073 curator tool proof is not 56/56/56")
        curator_events_text_0073 = resolved_curator_0073["events"].read_text(encoding="utf-8")
        for expected_decision_text_0073 in (
            "QUALITY_REJECTED", "0073-SETUP-EXIT-CODE-MISMATCH",
            "0073-DUPLICATE-FINAL-PATCH-OUTPUT", expected_hashes_0073["raw"],
            expected_hashes_0073["candidate"], expected_hashes_0073["verification"],
            "f4475b678ef452782345e4e9f9508fbf929635fefbc077f15b22e285dd493068",
            redundant_patch_call_id_0073, final_patch_call_id_0073,
        ):
            require(expected_decision_text_0073 in curator_events_text_0073,
                    f"episode 0073 curator trace lacks rejection binding {expected_decision_text_0073}")
    fresh_curator_trace_0073 = fresh_review_0073.get("curatorProvenance", {}).get(
        "sealedTrace", {})
    resolved_fresh_curator_0073 = {
        name: trace_ref(fresh_curator_trace_0073.get(name, {}),
                        "episode 0073 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0073.values()):
        fresh_curator_seal_0073 = load(resolved_fresh_curator_0073["seal"])
        fresh_curator_metadata_0073 = load(resolved_fresh_curator_0073["metadata"])
        require(fresh_curator_seal_0073.get("complete") is True and
                fresh_curator_seal_0073.get("exitCode") == 0 and
                fresh_curator_seal_0073.get("eventCount") == 232 and
                fresh_curator_seal_0073.get("eventsSha256") ==
                fresh_curator_trace_0073.get("events", {}).get("sha256") and
                fresh_curator_seal_0073.get("metadataSha256") ==
                fresh_curator_trace_0073.get("metadata", {}).get("sha256") and
                fresh_curator_seal_0073.get("initialGit", {}).get("head") ==
                "df9ced95523cd82779afdb10d1e12c2d1a73b63a" and
                fresh_curator_seal_0073.get("finalGit", {}).get("head") ==
                "df9ced95523cd82779afdb10d1e12c2d1a73b63a" and
                fresh_curator_metadata_0073.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0073.get("promptVersion") ==
                "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0073.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0073 fresh curator sealed trace provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0073["events"], fresh_curator_seal_0073,
                          "episode 0073 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0073["events"],
                                  "episode 0073 fresh curator") == (49, 49, 49),
                "episode 0073 fresh curator tool proof is not 49/49/49")
        fresh_curator_events_text_0073 = resolved_fresh_curator_0073["events"].read_text(
            encoding="utf-8")
        for expected_fresh_decision_text_0073 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0073["raw"], expected_hashes_0073["candidate"],
            expected_hashes_0073["minimizedCandidate"],
            expected_hashes_0073["minimizedMessagesCanonical"],
            expected_hashes_0073["review"], expected_hashes_0073["rejectionOverlay"],
            expected_hashes_0073["verification"], expected_hashes_0073["patch"],
            "PASS_CALL_UIWV_ABSENT", "PASS_CALL_4GQM_PRESENT_ONCE",
            "PASS_PARTIAL_CASE_21_NO_SCENARIO_COMPLETION", "kms-aes-gcm-vocabulary",
        ):
            require(expected_fresh_decision_text_0073 in fresh_curator_events_text_0073,
                    f"episode 0073 fresh curator trace lacks approval binding {expected_fresh_decision_text_0073}")
    trace_0073 = entry_0073.get("sealedTraceArtifacts", {})
    resolved_0073 = {
        name: trace_ref(trace_0073.get(name, {}), "episode 0073", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_0073.values()):
        seal_0073 = load(resolved_0073["seal"])
        metadata_0073 = load(resolved_0073["metadata"])
        require(seal_0073.get("complete") is True and seal_0073.get("exitCode") == 0 and
                seal_0073.get("eventCount") == 328 and
                seal_0073.get("eventsSha256") == trace_0073.get("events", {}).get("sha256") and
                seal_0073.get("metadataSha256") == trace_0073.get("metadata", {}).get("sha256") and
                metadata_0073.get("agent") == "spec-driven" and
                metadata_0073.get("promptVersion") == "bdd-java-spec-driven-v9" and
                metadata_0073.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0073 source sealed trace provenance mismatch")
        audit_event_chain(resolved_0073["events"], seal_0073, "episode 0073")
        require(audit_event_pairs(resolved_0073["events"], "episode 0073") == (53, 53, 53),
                "episode 0073 source tool proof is not 53/53/53")
        require(runtime_tool_registry_fingerprint(resolved_0073["events"], "episode 0073") ==
                "e173ee8606117faa8c98e39f2a851f2206b1505f9e1b60cb68e039bd33ad057d" and
                metadata_0073.get("toolRegistryFingerprint") ==
                "e18c268c80292aed3a9b410b6a8298c07dc338d634cc9c36d2884b7ca9e063d5",
                "episode 0073 source runtime/metadata registry warning mismatch")

    # Episode 0074: preserve the independent QUALITY_REJECTED history, validate the
    # minimized candidate and defect/retry partition correction, then require the
    # latest append-only overlay to be the fresh independent approval.
    episode_id_0074 = "0074-magnonce-authority-state-basename"
    incident_id_0007 = "incident-0007-javaspec-nested-enum-record-component-support"
    raw_path_0074 = DATASET / f"raw/v2/{episode_id_0074}.json"
    candidate_path_0074 = DATASET / f"curated/quarantine/{episode_id_0074}.messages.json"
    minimized_candidate_path_0074 = DATASET / (
        f"curated/quarantine/{episode_id_0074}.minimized-656b2558.messages.json")
    incident_path_0007 = DATASET / f"incidents/{incident_id_0007}.json"
    trace_validation_path_0074 = DATASET / f"artifacts/{episode_id_0074}/trace-validation.json"
    verification_path_0074 = DATASET / f"artifacts/{episode_id_0074}/verification-evidence.json"
    patch_path_0074 = DATASET / f"artifacts/{episode_id_0074}/worktree.patch"
    review_path_0074 = DATASET / "artifacts/final-curation/0074-independent-review.json"
    fresh_review_path_0074 = DATASET / "artifacts/final-curation/0074-independent-rereview-approval.json"
    rejection_overlay_path_0074 = DATASET / f"artifacts/{episode_id_0074}/curator-rejection-overlay.json"
    promotion_path_0074 = DATASET / f"artifacts/{episode_id_0074}/sft-promotion.json"
    promoted_path_0074 = DATASET / f"curated/sft/{episode_id_0074}.messages.json"
    expected_hashes_0074 = {
        "raw": "5f4ae6bb9c96f4e0dcb32e21e5a1593d60f6b207c044e86bd6e0dbb8c1b66157",
        "candidate": "656b255852093be5d28a7f4b16aac170a6e0cb1916305ad83568a276af5d7fd5",
        "messagesCanonical": "6e1909b522b3c777269023d1c71ba794343c326b7d3acec84718f500e9231244",
        "minimizedCandidate": "7dbe005a4df2930f7e98e7612d395948a90bbf5b27bec4cf1095258fd66fb28b",
        "minimizedMessagesCanonical": "f3c0bce857ba366d0b13a83441837fcc7334ec26117f1a7d8fa4010f9c26cdd3",
        "incident": "bd5811a371bdbefc0ca4fabd36ddacdeb8c5a32322927f96376e8476158c918f",
        "traceValidation": "41b9a2c685ddbaf51c6e3154878601432159698ae4e0b208cdc09b2eff9c0a9b",
        "verification": "b05589f95dbb6c7a9a2bfba1bc66806e68cbf9f0a76687eb330a711da4c966fb",
        "patch": "4f54bcabe0830c2c89c7dacc98fed702a159ae78e42ba6826c05ac9daa80e7a0",
        "review": "d66fd460bea117f3786a0690482cbb1e1c1934520657867f2aafe03758af8b79",
        "freshReview": "4090bbc892fa09e81b278b386ba1213b1811f6d55bb01621475b43862f164b1b",
        "rejectionOverlay": "c4be39d3779be13b0979bebe6d7266ff02a4fc187611fd3544145ebee9bc5200",
        "promotion": "7c95e6c66ee590fd4a06ba5e8485df6696bff82b42930fcb5cf3de5ae59a7f75",
    }
    require(digest(raw_path_0074) == expected_hashes_0074["raw"] and
            raw_path_0074.stat().st_size == 179675 and
            digest(candidate_path_0074) == expected_hashes_0074["candidate"] and
            candidate_path_0074.stat().st_size == 108825 and
            digest(minimized_candidate_path_0074) == expected_hashes_0074["minimizedCandidate"] and
            minimized_candidate_path_0074.stat().st_size == 97764 and
            digest(incident_path_0007) == expected_hashes_0074["incident"] and
            incident_path_0007.stat().st_size == 8229 and
            digest(trace_validation_path_0074) == expected_hashes_0074["traceValidation"] and
            digest(verification_path_0074) == expected_hashes_0074["verification"] and
            digest(patch_path_0074) == expected_hashes_0074["patch"] and
            digest(review_path_0074) == expected_hashes_0074["review"] and
            review_path_0074.stat().st_size == 11109 and
            digest(fresh_review_path_0074) == expected_hashes_0074["freshReview"] and
            fresh_review_path_0074.stat().st_size == 19137 and
            digest(rejection_overlay_path_0074) == expected_hashes_0074["rejectionOverlay"] and
            rejection_overlay_path_0074.stat().st_size == 15655 and
            digest(promotion_path_0074) == expected_hashes_0074["promotion"] and
            promotion_path_0074.stat().st_size == 11670 and
            digest(promoted_path_0074) == expected_hashes_0074["minimizedCandidate"] and
            promoted_path_0074.read_bytes() == minimized_candidate_path_0074.read_bytes(),
            "episode 0074 immutable sources, corrected candidate, approval, promotion, or overlay hashes mismatch")
    candidate_0074 = load(candidate_path_0074)
    minimized_candidate_0074 = load(minimized_candidate_path_0074)
    review_0074 = load(review_path_0074)
    fresh_review_0074 = load(fresh_review_path_0074)
    rejection_overlay_0074 = load(rejection_overlay_path_0074)
    promotion_0074 = load(promotion_path_0074)
    minimized_messages_0074 = minimized_candidate_0074.get("messages", [])
    minimized_derivation_0074 = minimized_candidate_0074.get("derivation", {})
    minimized_canonical_0074 = hashlib.sha256(json.dumps(
        minimized_messages_0074, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    minimized_call_ids_0074 = [
        call.get("id")
        for message in minimized_messages_0074 if message.get("role") == "assistant"
        for call in message.get("tool_calls", [])
    ]
    minimized_observation_ids_0074 = [
        message.get("tool_call_id")
        for message in minimized_messages_0074 if message.get("role") == "tool"
    ]
    removed_call_fragments_0074 = ("GHf6", "WJI9", "Tzf")
    retained_patch_fragment_0074 = "mMGM"
    defect_retry_family_0074 = (
        "magnonce-authority-state-basename-nested-enum-record-component-defect-retry")
    defect_retry_members_0074 = [incident_id_0007, episode_id_0074]
    require(minimized_canonical_0074 == expected_hashes_0074["minimizedMessagesCanonical"] and
            minimized_derivation_0074.get("messagesCanonicalSha256") ==
            expected_hashes_0074["minimizedMessagesCanonical"] and
            minimized_derivation_0074.get("selectedToolCalls") == 31 and
            minimized_derivation_0074.get("structuredToolPairs") == 31 and
            minimized_derivation_0074.get("messageCount") == 60 and
            minimized_derivation_0074.get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 27, "tool": 31} and
            len(minimized_messages_0074) == 60 and
            has_sft_tool_structure(minimized_candidate_0074) and
            minimized_candidate_0074.get("curationStatus") == "QUARANTINED" and
            minimized_candidate_0074.get("quarantine", {}).get("promotionBlocked") is True and
            minimized_candidate_0074.get("quarantine", {}).get("disposition") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            minimized_candidate_0074.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            minimized_candidate_0074.get("coPartitionWith", [None])[0] == incident_id_0007 and
            minimized_candidate_0074.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0074 minimized candidate shape, status, outputs, or partition mismatch")
    require(set(minimized_call_ids_0074) == set(minimized_observation_ids_0074) and
            len(minimized_call_ids_0074) == len(minimized_observation_ids_0074) == 31 and
            not any(fragment in call_id for fragment in removed_call_fragments_0074
                    for call_id in minimized_call_ids_0074) and
            sum(retained_patch_fragment_0074 in call_id
                for call_id in minimized_call_ids_0074) == 1 and
            sum(retained_patch_fragment_0074 in call_id
                for call_id in minimized_observation_ids_0074) == 1,
            "episode 0074 grouped final-source removal or complete staged-patch retention mismatch")
    require(minimized_candidate_0074.get("defectRetryFamily") == {
                "familyId": defect_retry_family_0074,
                "partitionFamily": "kms-aes-gcm-vocabulary",
                "members": defect_retry_members_0074,
                "splitAcrossPartitionsAllowed": False,
            }, "episode 0074 corrected candidate defect/retry family mismatch")
    require(review_0074.get("decision") == "QUALITY_REJECTED" and
            review_0074.get("curatorProvenance", {}).get("decisionTraceId") ==
            "7ada7d02-990c-44a4-9fa6-a71d91ddc96d" and
            review_0074.get("curatorProvenance", {}).get("promotionAuthorized") is False and
            [finding.get("id") for finding in review_0074.get("blockingFindings", [])] == [
                "0074-REDUNDANT-FINAL-SOURCE-AND-PATCH",
                "0074-INCIDENT-RETRY-PARTITION-GAP"] and
            review_0074.get("correctedCandidate", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            review_0074.get("partitionCorrection", {}).get(
                "splitAcrossPartitionsAllowed") is False,
            "episode 0074 independent QUALITY_REJECTED review mismatch")
    for ref_0074 in review_0074.get("reviewedArtifacts", []):
        local_ref(ref_0074, "episode 0074 curator reviewed artifact")
    require(rejection_overlay_0074.get("status") ==
            "CORRECTED_PENDING_FRESH_INDEPENDENT_REREVIEW" and
            rejection_overlay_0074.get("curatorDecision", {}).get(
                "persistedReview", {}).get("sha256") == expected_hashes_0074["review"] and
            rejection_overlay_0074.get("immutableSources", {}).get(
                "rawEpisode", {}).get("sha256") == expected_hashes_0074["raw"] and
            rejection_overlay_0074.get("immutableSources", {}).get(
                "reviewedQuarantinedSft", {}).get("sha256") ==
            expected_hashes_0074["candidate"] and
            rejection_overlay_0074.get("immutableSources", {}).get(
                "incidentRecord", {}).get("sha256") == expected_hashes_0074["incident"] and
            rejection_overlay_0074.get("correctedDerivedCandidate", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            rejection_overlay_0074.get("defectRetryFamily", {}).get("familyId") ==
            defect_retry_family_0074 and
            [member.get("id") for member in rejection_overlay_0074.get(
                "defectRetryFamily", {}).get("members", [])] == defect_retry_members_0074 and
            rejection_overlay_0074.get("defectRetryFamily", {}).get(
                "splitAcrossPartitionsAllowed") is False and
            rejection_overlay_0074.get("effectiveStatus", {}).get("promotionBlocked") is True and
            rejection_overlay_0074.get("freshRereviewHandoff", {}).get("status") ==
            "PENDING_FRESH_INDEPENDENT_REVIEW" and
            rejection_overlay_0074.get("freshRereviewHandoff", {}).get("prohibitedOutputs") ==
            ["PROMOTION", "RL", "PREFERENCE", "EVALUATION"],
            "episode 0074 rejection overlay, partition family, or blocked handoff mismatch")
    for ref_name_0074 in ("rawEpisode", "reviewedQuarantinedSft", "incidentRecord",
                          "traceValidation", "verificationEvidence", "implementationPatch"):
        local_ref(rejection_overlay_0074.get("immutableSources", {}).get(ref_name_0074, {}),
                  f"episode 0074 rejection overlay {ref_name_0074}")

    require(fresh_review_0074.get("decision") == "CURATED_SFT" and
            fresh_review_0074.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            fresh_review_0074.get("curatorProvenance", {}).get("curatorStatus") == "APPROVED" and
            fresh_review_0074.get("curatorProvenance", {}).get("decisionTraceId") ==
            "d5c70196-2597-470b-9f6f-1a3e0e8e77c3" and
            fresh_review_0074.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            fresh_review_0074.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            fresh_review_0074.get("approvedExport", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            fresh_review_0074.get("approvedExport", {}).get(
                "byteIdenticalToReviewedArtifact") is True and
            fresh_review_0074.get("priorDecisionAndCorrectionChain", {}).get(
                "qualityRejection", {}).get("reviewSha256") == expected_hashes_0074["review"] and
            fresh_review_0074.get("priorDecisionAndCorrectionChain", {}).get(
                "correction", {}).get("overlaySha256") == expected_hashes_0074["rejectionOverlay"] and
            fresh_review_0074.get("defectRetryFamily", {}).get("familyId") ==
            defect_retry_family_0074 and
            fresh_review_0074.get("defectRetryFamily", {}).get(
                "splitAcrossPartitionsAllowed") is False and
            fresh_review_0074.get("blockingFindings") == [] and
            fresh_review_0074.get("persistenceRequest", {}).get("synchronizeRawCount") == 74 and
            fresh_review_0074.get("persistenceRequest", {}).get("synchronizePromotedCount") == 55 and
            fresh_review_0074.get("persistenceRequest", {}).get(
                "synchronizeTotalQuarantineArtifactCount") == 79,
            "episode 0074 fresh independent approval, history, partition, or counts mismatch")
    for ref_0074 in fresh_review_0074.get("reviewedArtifacts", []):
        local_ref(ref_0074, "episode 0074 fresh curator reviewed artifact")
    local_ref(fresh_review_0074.get("approvedExport", {}),
              "episode 0074 fresh curator approved export")
    require(promotion_0074.get("status") == "CURATED_SFT" and
            promotion_0074.get("correctionStatus") ==
            "APPROVED_BY_FRESH_INDEPENDENT_REREVIEW" and
            promotion_0074.get("rawEpisode", {}).get("sha256") == expected_hashes_0074["raw"] and
            promotion_0074.get("originalReviewedArtifact", {}).get("sha256") ==
            expected_hashes_0074["candidate"] and
            promotion_0074.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            promotion_0074.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            promotion_0074.get("promotedArtifact", {}).get(
                "byteIdenticalToReviewedArtifact") is True and
            promotion_0074.get("independentCuration", {}).get("decisionTraceId") ==
            "d5c70196-2597-470b-9f6f-1a3e0e8e77c3" and
            promotion_0074.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0074["freshReview"] and
            promotion_0074.get("correctionBinding", {}).get("priorRejectionReviewSha256") ==
            expected_hashes_0074["review"] and
            promotion_0074.get("correctionBinding", {}).get("rejectionOverlaySha256") ==
            expected_hashes_0074["rejectionOverlay"] and
            promotion_0074.get("defectRetryFamily", {}).get("familyId") ==
            defect_retry_family_0074 and
            promotion_0074.get("promotionBlocked") is False and
            promotion_0074.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0074 promotion, approval binding, history, or partition mismatch")
    for ref_name_0074 in ("rawEpisode", "incidentRecord", "originalReviewedArtifact",
                          "reviewedArtifact", "promotedArtifact"):
        local_ref(promotion_0074.get(ref_name_0074, {}),
                  f"episode 0074 promotion {ref_name_0074}")

    rejection_manifest_overlay_0074 = next((entry for entry in entries if entry.get("overlayId") ==
        "0074-quality-rejection-and-defect-retry-partition-correction-7ada7d02"), {})
    approval_manifest_overlay_0074 = next((entry for entry in entries if entry.get("overlayId") ==
        "0074-fresh-independent-rereview-approval-d5c70196"), {})
    manifest_bytes_0074 = (DATASET / "manifest.jsonl").read_bytes()
    manifest_lines_0074 = manifest_bytes_0074.splitlines(keepends=True)
    manifest_prefix_before_rejection_0074 = b"".join(manifest_lines_0074[:81])
    manifest_prefix_before_approval_0074 = b"".join(manifest_lines_0074[:82])
    require(len(entries) >= 83 and entries[81] == rejection_manifest_overlay_0074 and
            rejection_manifest_overlay_0074.get("appendOnly") is True and
            rejection_manifest_overlay_0074.get("curatorDecision", {}).get("status") ==
            "QUALITY_REJECTED" and
            rejection_manifest_overlay_0074.get("correctionOverlay", {}).get("sha256") ==
            expected_hashes_0074["rejectionOverlay"] and
            rejection_manifest_overlay_0074.get("correctedCandidate", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            rejection_manifest_overlay_0074.get("partitionCorrection", {}).get(
                "defectRetryFamilyId") == defect_retry_family_0074 and
            rejection_manifest_overlay_0074.get("partitionCorrection", {}).get("members") ==
            defect_retry_members_0074 and
            rejection_manifest_overlay_0074.get("partitionCorrection", {}).get(
                "splitAcrossPartitionsAllowed") is False and
            rejection_manifest_overlay_0074.get("priorManifestPrefix") == {
                "byteSize": 659535,
                "lineCount": 81,
                "sha256": "b0d88368e976e99a87868e8e2b295443041f3cb9756c57da202a6307c70cde22",
            } and len(manifest_prefix_before_rejection_0074) == 659535 and
            hashlib.sha256(manifest_prefix_before_rejection_0074).hexdigest() ==
            "b0d88368e976e99a87868e8e2b295443041f3cb9756c57da202a6307c70cde22",
            "episode 0074 append-only rejection manifest overlay or prior-prefix binding mismatch")
    require(entries[82] == approval_manifest_overlay_0074 and
            approval_manifest_overlay_0074.get("appendOnly") is True and
            approval_manifest_overlay_0074.get("curatorDecision", {}).get("status") == "APPROVED" and
            approval_manifest_overlay_0074.get("curatorDecision", {}).get(
                "promotionAuthorized") is True and
            approval_manifest_overlay_0074.get("curatorDecision", {}).get("traceId") ==
            "d5c70196-2597-470b-9f6f-1a3e0e8e77c3" and
            approval_manifest_overlay_0074.get("approvalOverlay", {}).get("sha256") ==
            expected_hashes_0074["freshReview"] and
            approval_manifest_overlay_0074.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0074["minimizedCandidate"] and
            approval_manifest_overlay_0074.get("promotionEvidence", {}).get("sha256") ==
            expected_hashes_0074["promotion"] and
            approval_manifest_overlay_0074.get("effectiveStatus", {}).get(
                "effectiveCurationStatus") == "CURATED_SFT" and
            approval_manifest_overlay_0074.get("effectiveStatus", {}).get(
                "promotionBlocked") is False and
            approval_manifest_overlay_0074.get("partitionPreservation", {}).get(
                "defectRetryFamilyId") == defect_retry_family_0074 and
            approval_manifest_overlay_0074.get("priorManifestPrefix") == {
                "byteSize": 662706,
                "lineCount": 82,
                "sha256": "75dea785a6861c9c43e5b9bc2a493fdd98fecb120752ff6acdfa775858ad590c",
            } and len(manifest_prefix_before_approval_0074) == 662706 and
            hashlib.sha256(manifest_prefix_before_approval_0074).hexdigest() ==
            "75dea785a6861c9c43e5b9bc2a493fdd98fecb120752ff6acdfa775858ad590c",
            "episode 0074 latest append-only approval manifest overlay or prior-prefix binding mismatch")
    require(not (DATASET / f"rl/v1/sidecars/{episode_id_0074}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0074}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0074}.json").exists(),
            "episode 0074 emitted an unauthorized RL, preference, or evaluation artifact")
    curator_trace_0074 = review_0074.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0074 = {
        name: trace_ref(curator_trace_0074.get(name, {}),
                        "episode 0074 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0074.values()):
        curator_seal_0074 = load(resolved_curator_0074["seal"])
        curator_metadata_0074 = load(resolved_curator_0074["metadata"])
        require(curator_seal_0074.get("complete") is True and
                curator_seal_0074.get("exitCode") == 0 and
                curator_seal_0074.get("eventCount") == 279 and
                curator_seal_0074.get("eventsSha256") ==
                curator_trace_0074.get("events", {}).get("sha256") and
                curator_seal_0074.get("metadataSha256") ==
                curator_trace_0074.get("metadata", {}).get("sha256") and
                curator_seal_0074.get("initialGit", {}).get("head") ==
                "6063baf2ce3dc7a64802a053b1775f62f5ab101f" and
                curator_seal_0074.get("finalGit", {}).get("head") ==
                "6063baf2ce3dc7a64802a053b1775f62f5ab101f" and
                curator_metadata_0074.get("agent") == "dataset-curator" and
                curator_metadata_0074.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0074.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0074 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0074["events"], curator_seal_0074,
                          "episode 0074 curator")
        require(audit_event_pairs(resolved_curator_0074["events"],
                                  "episode 0074 curator") == (65, 65, 65),
                "episode 0074 curator tool proof is not 65/65/65")
        curator_events_text_0074 = resolved_curator_0074["events"].read_text(
            encoding="utf-8")
        for expected_decision_text_0074 in (
            "QUALITY_REJECTED", "0074-REDUNDANT-FINAL-SOURCE-AND-PATCH",
            "0074-INCIDENT-RETRY-PARTITION-GAP", expected_hashes_0074["raw"],
            expected_hashes_0074["candidate"], expected_hashes_0074["incident"],
            defect_retry_family_0074, "call_GHf6", "call_WJI9", "call_Tzf", "call_mMGM",
        ):
            require(expected_decision_text_0074 in curator_events_text_0074,
                    f"episode 0074 curator trace lacks rejection binding {expected_decision_text_0074}")

    fresh_curator_trace_0074 = fresh_review_0074.get("curatorProvenance", {}).get(
        "sealedTrace", {})
    resolved_fresh_curator_0074 = {
        name: trace_ref(fresh_curator_trace_0074.get(name, {}),
                        "episode 0074 fresh curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_fresh_curator_0074.values()):
        fresh_curator_seal_0074 = load(resolved_fresh_curator_0074["seal"])
        fresh_curator_metadata_0074 = load(resolved_fresh_curator_0074["metadata"])
        require(fresh_curator_seal_0074.get("complete") is True and
                fresh_curator_seal_0074.get("exitCode") == 0 and
                fresh_curator_seal_0074.get("eventCount") == 193 and
                fresh_curator_seal_0074.get("eventsSha256") ==
                fresh_curator_trace_0074.get("events", {}).get("sha256") and
                fresh_curator_seal_0074.get("metadataSha256") ==
                fresh_curator_trace_0074.get("metadata", {}).get("sha256") and
                fresh_curator_seal_0074.get("initialGit", {}).get("head") ==
                "ae9ac87f47a2156ca87123e8fce87bb1ba3cf102" and
                fresh_curator_seal_0074.get("finalGit", {}).get("head") ==
                "ae9ac87f47a2156ca87123e8fce87bb1ba3cf102" and
                fresh_curator_metadata_0074.get("agent") == "dataset-curator" and
                fresh_curator_metadata_0074.get("promptVersion") ==
                "bdd-java-dataset-curator-v2" and
                fresh_curator_metadata_0074.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0074 fresh curator sealed trace provenance mismatch")
        audit_event_chain(resolved_fresh_curator_0074["events"], fresh_curator_seal_0074,
                          "episode 0074 fresh curator")
        require(audit_event_pairs(resolved_fresh_curator_0074["events"],
                                  "episode 0074 fresh curator") == (45, 45, 45),
                "episode 0074 fresh curator tool proof is not 45/45/45")
        fresh_curator_events_text_0074 = resolved_fresh_curator_0074["events"].read_text(
            encoding="utf-8")
        for expected_approval_text_0074 in (
            "APPROVED", "CURATED_SFT_STATUS_ONLY_PROMOTION",
            expected_hashes_0074["raw"], expected_hashes_0074["candidate"],
            expected_hashes_0074["minimizedCandidate"], expected_hashes_0074["incident"],
            expected_hashes_0074["review"], expected_hashes_0074["rejectionOverlay"],
            defect_retry_family_0074,
        ):
            require(expected_approval_text_0074 in fresh_curator_events_text_0074,
                    f"episode 0074 fresh curator trace lacks approval binding {expected_approval_text_0074}")

    # Episode 0075: require the exact independently approved candidate, byte-identical
    # export, sealed curator decision, warning/partial-scope preservation, and latest
    # append-only co-partition overlay.
    episode_id_0075 = "0075-magnonce-open-reservation-transition"
    raw_path_0075 = DATASET / f"raw/v2/{episode_id_0075}.json"
    candidate_path_0075 = DATASET / f"curated/quarantine/{episode_id_0075}.messages.json"
    promoted_path_0075 = DATASET / f"curated/sft/{episode_id_0075}.messages.json"
    trace_validation_path_0075 = DATASET / f"artifacts/{episode_id_0075}/trace-validation.json"
    verification_path_0075 = DATASET / f"artifacts/{episode_id_0075}/verification-evidence.json"
    patch_path_0075 = DATASET / f"artifacts/{episode_id_0075}/worktree.patch"
    review_path_0075 = DATASET / "artifacts/final-curation/0075-independent-review.json"
    promotion_path_0075 = DATASET / f"artifacts/{episode_id_0075}/sft-promotion.json"
    expected_hashes_0075 = {
        "raw": "14017749dd2a9bf71ef74668d0842b157223701ac1aa2a97eb345c57613f823e",
        "candidate": "931ed97584948b16c3ad223b830d8b50a9299a5bbd18ed0f92d6db43a3363110",
        "messagesCanonical": "79896ea2079bd738268ca52cd74bc3c4608b11ef52b0ee9e8f3e91d42e778316",
        "traceValidation": "c456ccc39710926a08cfe6f50bbfc560c5ccf53bd5de3a8fb22eaa7f4faa71fd",
        "verification": "772da2ee0d2db1edd0adf145c0c9611cc31a5799ee7404f0ff1e60787de47c32",
        "patch": "87730beb831d4e3339572a32310c77105de2695091c416660e79daf3c4baf7ee",
        "review": "05328671300880c5f3171b35de839fe24bfd8c80f806af6dfa6395a5faa7946c",
        "promotion": "8d663621e82854ca69ff08e4f48f51094017efc541e671ce3de8d0b0b2053035",
        "manifestPrefix": "2e46e1460ce000d2700dcabb4074cced0ab91343005a240851184960d298750b",
        "manifestOverlayLine": "fc80a46d5b2404c5abda6843b8e5805f399fe726815ae2208156622efa9f2ec2",
    }
    require(digest(raw_path_0075) == expected_hashes_0075["raw"] and
            raw_path_0075.stat().st_size == 112313 and
            digest(candidate_path_0075) == expected_hashes_0075["candidate"] and
            candidate_path_0075.stat().st_size == 45921 and
            digest(promoted_path_0075) == expected_hashes_0075["candidate"] and
            promoted_path_0075.read_bytes() == candidate_path_0075.read_bytes() and
            digest(trace_validation_path_0075) == expected_hashes_0075["traceValidation"] and
            trace_validation_path_0075.stat().st_size == 29787 and
            digest(verification_path_0075) == expected_hashes_0075["verification"] and
            verification_path_0075.stat().st_size == 8655 and
            digest(patch_path_0075) == expected_hashes_0075["patch"] and
            patch_path_0075.stat().st_size == 9298 and
            digest(review_path_0075) == expected_hashes_0075["review"] and
            review_path_0075.stat().st_size == 13496 and
            digest(promotion_path_0075) == expected_hashes_0075["promotion"] and
            promotion_path_0075.stat().st_size == 8201,
            "episode 0075 raw, candidate, export, evidence, review, or promotion hashes mismatch")
    candidate_0075 = load(candidate_path_0075)
    messages_0075 = candidate_0075.get("messages", [])
    derivation_0075 = candidate_0075.get("derivation", {})
    canonical_messages_0075 = hashlib.sha256(json.dumps(
        messages_0075, sort_keys=True, separators=(",", ":"),
        ensure_ascii=False).encode("utf-8")).hexdigest()
    expected_candidate_co_partition_0075 = [
        "0063-closed-adr0013-aes-vocabulary",
        "0064-keymetadata-aes-compatibility-eligibility",
        "0065-nonce-fixed-field-immutable-eight-byte",
        "0066-nonce-high-water-reservation",
        "0067-magraead-v1-envelope",
        "0068-aes-key-use-audit-event",
        "0069-aes-operation-failure-code-vocabulary",
        "0070-keymetadata-empty-usages-least-capability",
        "0071-magnonce-authority-canonical-encoding",
        "0072-magnonce-authority-strict-parsing",
        "0073-magnonce-directory-basename",
        "0074-magnonce-authority-state-basename",
    ]
    expected_partition_members_0075 = [incident_id_0007] + expected_candidate_co_partition_0075 + [
        episode_id_0075]
    require(canonical_messages_0075 == expected_hashes_0075["messagesCanonical"] and
            derivation_0075.get("messagesCanonicalSha256") ==
            expected_hashes_0075["messagesCanonical"] and
            derivation_0075.get("selectedToolCalls") == 18 and
            derivation_0075.get("structuredToolPairs") == 18 and
            derivation_0075.get("messageCount") == 38 and
            derivation_0075.get("roleCounts") == {
                "system": 1, "user": 1, "assistant": 18, "tool": 18} and
            len(messages_0075) == 38 and has_sft_tool_structure(candidate_0075) and
            candidate_0075.get("curationStatus") == "QUARANTINED" and
            candidate_0075.get("independentApprovalRequired") is True and
            candidate_0075.get("quarantine", {}).get("promotionBlocked") is True and
            candidate_0075.get("quarantine", {}).get("disposition") ==
            "NEEDS_INDEPENDENT_CURATOR_REVIEW" and
            candidate_0075.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            candidate_0075.get("coPartitionWith") == expected_candidate_co_partition_0075 and
            candidate_0075.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0075 candidate shape, status, outputs, or partition mismatch")
    raw_0075 = raw.get(episode_id_0075, {})
    trace_validation_0075 = load(trace_validation_path_0075)
    verification_0075 = load(verification_path_0075)
    review_0075 = load(review_path_0075)
    promotion_0075 = load(promotion_path_0075)
    entry_0075 = by_id.get(episode_id_0075, {})
    checks_0075 = trace_validation_0075.get("checks", {})
    require(raw_0075.get("provenance", {}).get("captureMode") == "RAW_EVENT_STREAM" and
            raw_0075.get("provenance", {}).get("agent") == "spec-driven" and
            raw_0075.get("provenance", {}).get("initialCommit") ==
            "cc3621f022ad77806c0e1bdc8c3dcb2ce527f196" and
            raw_0075.get("provenance", {}).get("finalCommit") ==
            "a64c51f8bdaec7f0913d854d894da9f130ff5af1" and
            raw_0075.get("termination", {}).get("type") == "VERIFIED_SUCCESS" and
            raw_0075.get("curation", {}).get("status") == "BEHAVIOR_VERIFIED" and
            raw_0075.get("curation", {}).get("sftEligibility", {}).get("status") ==
            "NEEDS_HUMAN_REVIEW",
            "episode 0075 immutable raw provenance, termination, or curation mismatch")
    require(checks_0075.get("hashChainValid") is True and
            checks_0075.get("eventCount") == 301 and
            checks_0075.get("assistantToolCalls") == 54 and
            checks_0075.get("toolExecutionStarts") == 53 and
            checks_0075.get("toolExecutionEnds") == 53 and
            checks_0075.get("unexecutedAssistantToolCalls") == 1 and
            checks_0075.get("unexecutedToolCallClassification") ==
            "PROVIDER_TRANSPORT_FAILURE_ZERO_USAGE_NO_START_NO_OBSERVATION" and
            checks_0075.get("launcherVersion") == "1.0.0-RC4" and
            checks_0075.get("launcherJarSha256") ==
            "75e5b015db69b5749515cfbea0cd97adae58784711eaa934159cc9bd6057ab3f" and
            checks_0075.get("existingSubjectAtBase") is True and
            checks_0075.get("describeGenerationBoundaryApplicable") is False and
            checks_0075.get("freshFullBaselineSixtyOne") is True and
            checks_0075.get("meaningfulCompilationRedSequence") == 171 and
            checks_0075.get("productionEditSequence") == 177 and
            checks_0075.get("selectedGreenOne") is True and
            checks_0075.get("completeSubjectGreenTwo") is True and
            checks_0075.get("fullDomainGreenSixtyTwo") is True and
            checks_0075.get("mavenModuleSixtyTwo") is True and
            checks_0075.get("zeroPendingGenerationAndStubs") is True and
            checks_0075.get("exactTwoPaths") is True and
            checks_0075.get("runtimeMetadataAndHandoffAgree") is False,
            "episode 0075 sealed transport, fingerprint, RED/GREEN, scope, or warning checks mismatch")
    require(verification_0075.get("singleBehaviorAnalysis", {}).get("status") == "PASS" and
            verification_0075.get("reservationContract", {}).get("ordinarySuccessor") ==
            "OPEN(n+1)" and
            verification_0075.get("reservationContract", {}).get("terminalSuccessor") ==
            "CLOSED(4294967296)" and
            verification_0075.get("reservationContract", {}).get("nonceDefensiveCopy") is True and
            verification_0075.get("reservationContract", {}).get(
                "resultValueEqualityAndHash") is True and
            len(verification_0075.get("scope", {}).get("exactChangedPaths", [])) == 2 and
            verification_0075.get("requirementCoverage", {}).get("coverage") ==
            "PARTIAL_DOMAIN_EVIDENCE" and
            verification_0075.get("requirementCoverage", {}).get("scenarioCompletion") ==
            "NOT_CLAIMED" and
            verification_0075.get("partitionFamily") == "kms-aes-gcm-vocabulary",
            "episode 0075 reservation semantics, immutability, scope, coverage, or partition mismatch")
    require(entry_0075.get("sha256") == expected_hashes_0075["raw"] and
            entry_0075.get("recordedCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0075.get("effectiveCurationStatus") == "BEHAVIOR_VERIFIED" and
            entry_0075.get("promotionBlocked") is True and
            entry_0075.get("independentCuratorReviewRequested") is True and
            entry_0075.get("toolRegistryProvenance", {}).get("valuesAgree") is False and
            entry_0075.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            entry_0075.get("coPartitionWith") == expected_candidate_co_partition_0075 and
            sum(1 for entry in entries if entry.get("episodeId") == episode_id_0075) == 1,
            "episode 0075 immutable manifest base status, warning, or partition mismatch")
    require(review_0075.get("decision") == "CURATED_SFT" and
            review_0075.get("curatorProvenance", {}).get("curatorStatus") == "APPROVED" and
            review_0075.get("curatorProvenance", {}).get("decision") ==
            "CURATED_SFT_STATUS_ONLY_PROMOTION" and
            review_0075.get("curatorProvenance", {}).get("promotionAuthorized") is True and
            review_0075.get("curatorProvenance", {}).get("decisionTraceId") ==
            "89524921-bb96-484b-b274-628be05c9433" and
            review_0075.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0075["candidate"] and
            review_0075.get("approvedExport", {}).get("sha256") ==
            expected_hashes_0075["candidate"] and
            review_0075.get("approvedExport", {}).get("byteIdenticalToReviewedArtifact") is True and
            review_0075.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            review_0075.get("coPartitionWith") == expected_partition_members_0075[:-1] and
            review_0075.get("blockingFindings") == [] and
            review_0075.get("exclusions") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0075 independent approval, exact hash, warnings, or partition mismatch")
    for ref_0075 in review_0075.get("reviewedArtifacts", []):
        local_ref(ref_0075, "episode 0075 curator reviewed artifact")
    local_ref(review_0075.get("approvedExport", {}), "episode 0075 approved export")
    require(promotion_0075.get("status") == "CURATED_SFT" and
            promotion_0075.get("rawEpisode", {}).get("sha256") == expected_hashes_0075["raw"] and
            promotion_0075.get("reviewedArtifact", {}).get("sha256") ==
            expected_hashes_0075["candidate"] and
            promotion_0075.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0075["candidate"] and
            promotion_0075.get("promotedArtifact", {}).get(
                "byteIdenticalToReviewedArtifact") is True and
            promotion_0075.get("independentCuration", {}).get("decisionTraceId") ==
            "89524921-bb96-484b-b274-628be05c9433" and
            promotion_0075.get("independentCuration", {}).get("reviewSha256") ==
            expected_hashes_0075["review"] and
            promotion_0075.get("partitionFamily") == "kms-aes-gcm-vocabulary" and
            promotion_0075.get("coPartitionWith") == expected_partition_members_0075[:-1] and
            promotion_0075.get("outputs") == {
                "rl": "NOT_EMITTED", "preference": "NOT_EMITTED", "evaluation": "NOT_EMITTED"},
            "episode 0075 promotion, approval binding, export, or partition mismatch")
    for ref_name_0075 in ("rawEpisode", "reviewedArtifact", "promotedArtifact"):
        local_ref(promotion_0075.get(ref_name_0075, {}),
                  f"episode 0075 promotion {ref_name_0075}")
    approval_manifest_overlay_0075 = next((entry for entry in entries if entry.get("overlayId") ==
        "0075-independent-approval-89524921"), {})
    manifest_lines_0075 = (DATASET / "manifest.jsonl").read_bytes().splitlines(keepends=True)
    manifest_prefix_0075 = b"".join(manifest_lines_0075[:84])
    manifest_overlay_line_0075 = manifest_lines_0075[84] if len(manifest_lines_0075) > 84 else b""
    require(len(entries) == 85 and entries[84] == approval_manifest_overlay_0075 and
            approval_manifest_overlay_0075.get("appendOnly") is True and
            approval_manifest_overlay_0075.get("curatorDecision", {}).get("status") == "APPROVED" and
            approval_manifest_overlay_0075.get("curatorDecision", {}).get(
                "promotionAuthorized") is True and
            approval_manifest_overlay_0075.get("curatorDecision", {}).get("traceId") ==
            "89524921-bb96-484b-b274-628be05c9433" and
            approval_manifest_overlay_0075.get("approvalOverlay", {}).get("sha256") ==
            expected_hashes_0075["review"] and
            approval_manifest_overlay_0075.get("promotionEvidence", {}).get("sha256") ==
            expected_hashes_0075["promotion"] and
            approval_manifest_overlay_0075.get("promotedArtifact", {}).get("sha256") ==
            expected_hashes_0075["candidate"] and
            approval_manifest_overlay_0075.get("effectiveStatus", {}).get(
                "effectiveCurationStatus") == "CURATED_SFT" and
            approval_manifest_overlay_0075.get("partitionPreservation", {}).get("members") ==
            expected_partition_members_0075 and
            approval_manifest_overlay_0075.get("partitionPreservation", {}).get(
                "splitAcrossPartitionsAllowed") is False and
            approval_manifest_overlay_0075.get("priorManifestPrefix") == {
                "byteSize": 676672,
                "lineCount": 84,
                "sha256": expected_hashes_0075["manifestPrefix"],
            } and len(manifest_prefix_0075) == 676672 and
            hashlib.sha256(manifest_prefix_0075).hexdigest() ==
            expected_hashes_0075["manifestPrefix"] and
            hashlib.sha256(manifest_overlay_line_0075).hexdigest() ==
            expected_hashes_0075["manifestOverlayLine"] and
            approval_manifest_overlay_0075.get("corpusCountsAfterOverlay") == {
                "raw": 75, "promoted": 56, "originalQuarantineViews": 75,
                "correctionCandidates": 5, "totalQuarantineArtifacts": 80,
                "incidents": 7, "manifestEntries": 85,
            },
            "episode 0075 latest approval/partition overlay, prefix, line hash, or counts mismatch")
    require(not (DATASET / f"rl/v1/sidecars/{episode_id_0075}.json").exists() and
            not (DATASET / f"rl/v1/preferences/{episode_id_0075}.json").exists() and
            not (DATASET / f"evaluation/{episode_id_0075}.json").exists(),
            "episode 0075 emitted an unauthorized RL, preference, or evaluation artifact")
    curator_trace_0075 = review_0075.get("curatorProvenance", {}).get("sealedTrace", {})
    resolved_curator_0075 = {
        name: trace_ref(curator_trace_0075.get(name, {}),
                        "episode 0075 curator", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_curator_0075.values()):
        curator_seal_0075 = load(resolved_curator_0075["seal"])
        curator_metadata_0075 = load(resolved_curator_0075["metadata"])
        require(curator_seal_0075.get("complete") is True and
                curator_seal_0075.get("exitCode") == 0 and
                curator_seal_0075.get("eventCount") == 274 and
                curator_seal_0075.get("eventsSha256") ==
                curator_trace_0075.get("events", {}).get("sha256") and
                curator_seal_0075.get("metadataSha256") ==
                curator_trace_0075.get("metadata", {}).get("sha256") and
                curator_seal_0075.get("initialGit", {}).get("head") ==
                "369331ad4017ed3a70755f9e212877ef0e82a972" and
                curator_seal_0075.get("finalGit", {}).get("head") ==
                "369331ad4017ed3a70755f9e212877ef0e82a972" and
                curator_metadata_0075.get("agent") == "dataset-curator" and
                curator_metadata_0075.get("promptVersion") == "bdd-java-dataset-curator-v2" and
                curator_metadata_0075.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0075 curator sealed trace provenance mismatch")
        audit_event_chain(resolved_curator_0075["events"], curator_seal_0075,
                          "episode 0075 curator")
        require(audit_event_pairs(resolved_curator_0075["events"],
                                  "episode 0075 curator") == (63, 63, 63),
                "episode 0075 curator tool proof is not 63/63/63")
        curator_events_text_0075 = resolved_curator_0075["events"].read_text(
            encoding="utf-8")
        for expected_approval_text_0075 in (
            '\\"curatorStatus\\": \\"APPROVED\\"',
            '\\"decision\\": \\"CURATED_SFT_STATUS_ONLY_PROMOTION\\"',
            expected_hashes_0075["raw"], expected_hashes_0075["candidate"],
            expected_hashes_0075["messagesCanonical"],
            expected_hashes_0075["traceValidation"], expected_hashes_0075["verification"],
            expected_hashes_0075["patch"], "PASS_54_CALLS_53_EXECUTED_TRIPLES",
            "PASS_ORDINARY_OPEN_N_PLUS_1_FINAL_CLOSED_2_POW_32",
            "PASS_NONCE_COPIES_AND_VALUE_RESULT", "kms-aes-gcm-vocabulary",
        ):
            require(expected_approval_text_0075 in curator_events_text_0075,
                    f"episode 0075 curator trace lacks approval binding {expected_approval_text_0075}")
    source_trace_0075 = entry_0075.get("sealedTraceArtifacts", {})
    resolved_source_0075 = {
        name: trace_ref(source_trace_0075.get(name, {}),
                        "episode 0075 source", args.sealed_traces)
        for name in ("events", "metadata", "seal")
    }
    if args.sealed_traces and all(resolved_source_0075.values()):
        source_seal_0075 = load(resolved_source_0075["seal"])
        source_metadata_0075 = load(resolved_source_0075["metadata"])
        require(source_seal_0075.get("complete") is True and
                source_seal_0075.get("exitCode") == 0 and
                source_seal_0075.get("eventCount") == 301 and
                source_seal_0075.get("eventsSha256") ==
                source_trace_0075.get("events", {}).get("sha256") and
                source_seal_0075.get("metadataSha256") ==
                source_trace_0075.get("metadata", {}).get("sha256") and
                source_metadata_0075.get("agent") == "spec-driven" and
                source_metadata_0075.get("promptVersion") == "bdd-java-spec-driven-v9" and
                source_metadata_0075.get("captureMode") == "RAW_EVENT_STREAM",
                "episode 0075 source sealed trace provenance mismatch")
        audit_event_chain(resolved_source_0075["events"], source_seal_0075,
                          "episode 0075 source")
        require(audit_event_pairs(resolved_source_0075["events"],
                                  "episode 0075 source", 1) == (54, 53, 53),
                "episode 0075 source tool proof is not 54/53/53 with one allowed unstarted call")

    # Keep the dataset README synchronized with the mechanically validated live corpus.
    readme_text = (DATASET / "README.md").read_text(encoding="utf-8")
    require(len(raw) == 75 and len(promoted_views) == 56 and
            len(original_quarantined_views) == 75 and len(quarantined_views) == 80 and
            len(entries) == 85,
            "corpus-count prerequisites are not 75 raw / 56 promoted / "
            "75 original quarantine views plus five separately named correction candidates")
    require(all(by_id.get(episode_id, {}).get("behaviorVerification", {}).get("status") == "VERIFIED"
                for episode_id in raw),
            "README historical BEHAVIOR_VERIFIED count is not supported by manifest behavior verification")
    require("`raw/v2/` contains 75 immutable structured episode records" in readme_text and
            "All 75 raw behaviors remain historically `BEHAVIOR_VERIFIED`" in readme_text and
            "Episodes `0020` through `0075` provide 56 final `CURATED_SFT` exports" in readme_text and
            "Episode `0066` was promoted only after a fresh independent rereview approved its separately named chronology-corrected candidate" in readme_text and
            "Independent curator trace `0d967a4b-730b-426d-a4ad-0a5c9c9a113f` approved exact candidate SHA-256" in readme_text and
            "Independent curator trace `ea06d80b-8e55-45d3-8a84-0d5d36b0a1fc` approved exact candidate SHA-256" in readme_text and
            "Independent curator trace `f13524e7-fb5d-45ed-8cc5-ab39087c26bd` approved exact candidate SHA-256" in readme_text and
            "Episode `0058-policy-evaluator-deterministic-composition` records one pure stateless deterministic evaluator behavior" in readme_text and
            "Episode `0059-key-handle-utf8-byte-bound` records the existing-subject finite audit-field invariant" in readme_text and
            "Episode `0060-policy-denial-event-canonical-secret-minimized` records the canonical immutable pure-domain `PolicyDenialEvent` retry" in readme_text and
            "Episode `0061-policy-denial-event-strict-malformed-utf16-rejection` records one existing-subject admission invariant" in readme_text and
            "Episode `0062-key-handle-strict-malformed-utf16-rejection` records one existing-subject `KeyHandle` admission invariant" in readme_text and
            "Episode `0063-closed-adr0013-aes-vocabulary` records one coordinated closed AES vocabulary behavior" in readme_text and
            "Episode `0064-keymetadata-aes-compatibility-eligibility` records one existing-subject metadata admission/eligibility behavior" in readme_text and
            "Episode `0065-nonce-fixed-field-immutable-eight-byte` records one new-subject immutable array-value behavior" in readme_text and
            "Episode `0066-nonce-high-water-reservation` records one atomic new-subject reservation behavior" in readme_text and
            "Episode `0067-magraead-v1-envelope` records one strict new-subject envelope-model behavior" in readme_text and
            "Episode `0068-aes-key-use-audit-event` records one atomic coordinated terminal audit-event behavior" in readme_text and
            "Episode `0069-aes-operation-failure-code-vocabulary` records one closed provider-neutral ADR0013 failure-code representation behavior" in readme_text and
            "Episode `0070-keymetadata-empty-usages-least-capability` records one existing-subject least-capability repair" in readme_text and
            "Episode `0071-magnonce-authority-canonical-encoding` records one new-subject immutable canonical MAGNONCE v1 authority value" in readme_text and
            "Episode `0072-magnonce-authority-strict-parsing` records one existing-subject strict canonical MAGNONCE v1 authority parser" in readme_text and
            "Episode `0073-magnonce-directory-basename` records one new-subject immutable canonical MAGNONCE v1 per-key basename" in readme_text and
            "Independent curator trace `2c805e91-ee1b-45a0-b74f-e3effbab39c3` approved exact candidate SHA-256 `4e677ea0865122c1f1cb92c7e4c32e7f6004b30bcaa20b03f1d82db8100ef3b3`" in readme_text and
            "Independent curator trace `d109d4c4-7fd3-489b-bcb1-21830a3776fb` approved exact candidate SHA-256 `0169bd6dcd8a81c953bd6e6f93cecb970a1a82e5de5aa7245255c4c4ac5c86b1`" in readme_text and
            "Independent curator trace `85ebf1f9-b459-4709-800f-497eb157bdcb` approved exact candidate SHA-256 `088c4687ffd028241e2d5333fef87dde9dadb198e01e85e77614647b9da117bc`" in readme_text and
            "Independent curator trace `0dddd053-ce08-4b54-9e46-81a661c2a9d7` approved exact candidate SHA-256 `7651485879ac8996bc584969ac7957b57d1ee925b6f63c569607df011954cfa3`" in readme_text and
            "Fresh independent curator trace `c5d81bae-f55b-4728-9045-7c50cc5601f0` approved episode `0066`'s exact chronology-corrected 24-pair/49-message candidate SHA-256 `761e97db29b94fb91a3c4e177a2f1a79ef0ceda60688aa54d9fe36f2ce91dbab`" in readme_text and
            "Independent curator trace `94b20174-28a8-4aa5-ba72-63aaa8c1f948` approved episode `0067`'s exact 38-pair/78-message candidate SHA-256 `f0d714e19bee2855a49f4bebe2ea9e96b5b6fec0422d738ba94d7633e012ffab`" in readme_text and
            "Independent curator trace `183bc7db-a492-41fd-91e0-3d219131a3d9` approved episode `0068`'s exact 33-pair/68-message candidate SHA-256 `559dde9e54613038c3f8f5f084351ab2f4a90b7647dbdcadcaec5fab49695f85`" in readme_text and
            "Independent curator trace `9b90b433-5f15-4668-a2b8-8bf91298f3f8` approved episode `0069`'s exact 26-pair/54-message candidate SHA-256 `661eb8d05318dcd5eabaafd79fcb4d556af930257b3c05a2a1e0b26d841a7057`" in readme_text and
            "Independent curator trace `9a8bf4d2-1295-45c7-8e36-d04bbd4a35ab` approved episode `0070`'s exact 24-pair/50-message candidate SHA-256 `77feeeca3fbf0b09dfa1e192950ef8b95e3024e2f8e2a6314d8d94d61fcdbe2c`" in readme_text and
            "Independent curator trace `022378e5-252d-43db-8c32-dd93ab994338` approved episode `0071`'s exact 23-pair/48-message candidate SHA-256 `3da48e03de990b5988e2b7fc4b5b16c3fa68cc48359bf9d65699b78c8eac0b6b`" in readme_text and
            "disposition `NEEDS_INDEPENDENT_CURATOR_REVIEW`" in readme_text and
            "All 75 original per-episode quarantine views remain preserved" in readme_text and
            "80 quarantine artifacts total" in readme_text and
            "`curated/quarantine/` — 80 retained artifacts: 75 original per-episode views" in readme_text and
            "Episode `0072` preserves the unchanged original candidate after curator trace `29d16026-6d88-47c9-85c6-c3489c90203e` `QUALITY_REJECTED`" in readme_text and
            "fresh independent curator trace `efe70613-f3a2-4102-a7d1-a8b70d609373` approved exact minimized candidate SHA-256 `c978b9d40e2ecf04afc8d7a97643a6d309b0fd6fb1ef03fc79c37fadf8a397f8`" in readme_text and
            "Separately named candidate SHA-256 `c978b9d40e2ecf04afc8d7a97643a6d309b0fd6fb1ef03fc79c37fadf8a397f8`" in readme_text and
            "Independent curator trace `6fac788a-0526-41ab-8172-e3b7c79633c0` `QUALITY_REJECTED`" in readme_text and
            "Append-only overlay SHA-256 `ce7f123e6c9774432c965a2c225746c90c39d8da028dc4c924ebf7d3df52b219`" in readme_text and
            "Separately named candidate SHA-256 `dead59a0cf40d6f5b7f2fbe9f05621365c8f3166e66890c48b9ca8611c55b7cc`" in readme_text and
            "Fresh independent curator trace `f3642f9e-9f25-4f47-80ab-d48d0e33ea21` approved only exact corrected candidate SHA-256 `dead59a0cf40d6f5b7f2fbe9f05621365c8f3166e66890c48b9ca8611c55b7cc`" in readme_text and
            "Hash-bound rejection overlay SHA-256 `1b43ee77f7309dc8bd6dd58b140d9c03c3264b0c650ea1b5514770c1f55341e2`" in readme_text and
            "Independent curator trace `a3b043d7-048c-4599-9402-665c9dca440e` withheld promotion" in readme_text and
            "corrected candidate SHA-256 `761e97db29b94fb91a3c4e177a2f1a79ef0ceda60688aa54d9fe36f2ce91dbab`" in readme_text and
            "role counts system 1, user 1, assistant 23, tool 24 and 49 messages" in readme_text and
            "Fresh independent rereview trace `643aa776-1102-44ef-8313-c0dd2842816f`" in readme_text and
            "Third fresh independent curator trace `f28b2277-8b10-4934-a747-ed7d7d40860c` approved exact reduced candidate SHA-256" in readme_text and
            "Fresh independent curator trace `785705ac-b954-4546-8d94-ad9f31fbd374` approved exact candidate SHA-256" in readme_text and
            "Independent curator trace `6bf2e8de-b278-478e-9757-978a403387c8` rejected promotion" in readme_text and
            "episodes 0035–0049 are co-partitioned in `kms-signing-operation-identity`" in readme_text and
            "episodes 0050–0062 and incident `incident-0006-javaspec-nested-enum-return-type-support` are co-partitioned in `kms-key-policy-identity`" in readme_text and
            "Episode `0074-magnonce-authority-state-basename` records one immutable canonical authority-state basename value and strict parser" in readme_text and
            "Fresh independent curator trace `d5c70196-2597-470b-9f6f-1a3e0e8e77c3` approved only the exact 31-pair/60-message minimized candidate SHA-256 `7dbe005a4df2930f7e98e7612d395948a90bbf5b27bec4cf1095258fd66fb28b`" in readme_text and
            "Episode `0075-magnonce-open-reservation-transition` records the pure-domain transition from an open MAGNONCE authority state" in readme_text and
            "Independent curator trace `89524921-bb96-484b-b274-628be05c9433` approved the exact 18-pair/38-message candidate SHA-256 `931ed97584948b16c3ad223b830d8b50a9299a5bbd18ed0f92d6db43a3363110`" in readme_text and
            "Episode 0063 starts `kms-aes-gcm-vocabulary`; episodes 0064 through 0075 and incident `incident-0007-javaspec-nested-enum-record-component-support` are co-partitioned with it" in readme_text and
            "policy-denial-event-nested-return-type-defect-retry" in readme_text and
            "magnonce-authority-state-basename-nested-enum-record-component-defect-retry" in readme_text and
            "`manifest.jsonl` — 85 append-only entries: 75 raw episodes, seven incidents, two episode 0074 curation/partition overlays, and one episode 0075 approval/partition overlay" in readme_text and
            "contains episodes 0020 through 0075" in readme_text,
            "README corpus counts, curation range, or partition range are stale")

    if failures:
        print("validate-audit-corrections: FAIL")
        for failure in sorted(set(failures)):
            print(f"- {failure}")
        return 1
    print("validate-audit-corrections: PASS")
    print(f"raw={len(raw)} sft_quarantined_original={len(original_quarantined_views)} "
          f"sft_quarantined_corrections={len(quarantined_views) - len(original_quarantined_views)} "
          f"rl_quarantined={len(rl_quarantine)} sealed_trace_audit={args.sealed_traces}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
