package com.magrathea.trustengine.nonceallocation;

import java.util.List;

/** Exact canonical substituted outcomes for the REQ-KMS-ENCRYPTION-005 matrix. */
final class CanonicalMagnonceOutcomeExpectations {
    private CanonicalMagnonceOutcomeExpectations() {
    }

    static List<String> forCase(int matrixCase) {
        return switch (matrixCase) {
            case 1 -> List.of(
                    "no key-publication response is released until allocator initialization, KEY_CREATED, and ENABLED are durable in that order",
                    "exactly one forced immutable authority is published at canonical OPEN(0000000000) with a fresh UUIDv4 and valid stateChecksum and both required directory fsyncs are acknowledged",
                    "KEY_CREATED and ENABLED occur only after allocator durability"
            );
            case 2 -> List.of(
                    "no key-publication response is released and initialization fails closed",
                    "no incomplete or uncertain state is treated as OPEN(0000000000) and existing evidence is not replaced",
                    "KEY_CREATED and ENABLED are not durably committed for the failed publication"
            );
            case 3 -> List.of(
                    "no authority, counter, or UUID is synthesized and no rename occurs",
                    "no envelope is released"
            );
            case 4 -> List.of(
                    "allocation succeeds with nonce fixedField followed by 00000000",
                    "the exact observed source is renamed to fresh-token OPEN(0000000001) and the directory fsync is acknowledged",
                    "counter 0 is burned before provider entry"
            );
            case 5 -> List.of(
                    "allocation succeeds with nonce fixedField followed by bytes 01 02 03 04",
                    "the exact observed source becomes fresh-token OPEN(0016909061), representing decimal nextCounter 16909061",
                    "selected counter 16909060 is burned before provider entry"
            );
            case 6 -> List.of(
                    "both allocations succeed with distinct counters 0 and 1 after the loser discards stale counter 0 and reloads",
                    "one exact-source rename reaches OPEN(0000000001) and the stale-source retry reaches OPEN(0000000002) with fresh UUIDs",
                    "neither thread supplies duplicate nonce bytes"
            );
            case 7 -> List.of(
                    "all successful allocations receive the contiguous distinct counters n through n + M - 1 with stale retries bounded to current-state reloads",
                    "the sole authority ends at the valid successor counter n + M without any history file or scan",
                    "no selected counter is reused or returned to more than one provider call"
            );
            case 8 -> List.of(
                    "the stale attempt exposes no provider call and the retry reserves only from the fully revalidated current OPEN counter",
                    "the stale candidate UUID and counter are discarded and one fresh valid successor becomes sole",
                    "no nonce from the missing source attempt is constructed or released"
            );
            case 9 -> List.of(
                    "no rename occurs and the checksum-valid observed authority remains sole",
                    "no counter, envelope, disablement, or destruction completion is released"
            );
            case 10 -> List.of(
                    "no candidate state is selected, deleted, replaced, or repaired"
            );
            case 11 -> List.of(
                    "the observed OPEN authority remains unchanged and its counter remains available after full recovery",
                    "no nonce or envelope is released"
            );
            case 12 -> List.of(
                    "the allocator becomes unavailable until recovery validates the sole successor and acknowledges directory fsync, after which its selected counter remains burned",
                    "the failed invocation releases no nonce or envelope"
            );
            case 13 -> List.of(
                    "recovery accepts only the sole old fixture as not advanced and only the sole successor fixture as advanced after directory fsync",
                    "old preserves its counter for a later reservation while successor preserves its incremented counter as authoritative",
                    "recovery releases no envelope and never guesses between states"
            );
            case 14 -> List.of(
                    "allocation selects counter n + 1 rather than n",
                    "a fresh exact-source rename advances the sole authority to counter n + 2",
                    "prior counter n remains burned"
            );
            case 15 -> List.of(
                    "the encryption operation fails without making counter 7 available again",
                    "restart recovers OPEN counter 8 and every later reservation selects 8 or greater",
                    "no failed-provider path rolls authority back or releases an envelope"
            );
            case 16 -> List.of(
                    "KMS returns exactly ENCRYPTION_AUDIT_COMMIT_FAILURE",
                    "the successor counter 9 remains authoritative across restart",
                    "the envelope is withheld and counter 8 remains burned"
            );
            case 17 -> List.of(
                    "the retry is freshly admitted and may return a different valid envelope",
                    "the retry advances from counter 10 to 11 with a fresh UUID rather than replaying counter 9 or its result",
                    "no exact-result or response-loss replay is provided"
            );
            case 18 -> List.of(
                    "allocation succeeds with fixedField followed by ff ff ff ff",
                    "the exact observed source becomes fresh-token CLOSED(4294967296)",
                    "counter 2^32 - 1 is burned and every later ENCRYPT is exhausted"
            );
            case 19 -> List.of(
                    "KMS returns exactly ENCRYPTION_NONCE_EXHAUSTED",
                    "recovery reads one filename and at most 314 immutable bytes, fsyncs the directory, and performs no counter-proportional work",
                    "no history scan, wrap, reset, or provider entry occurs"
            );
            case 20 -> List.of(
                    "allocator exhaustion does not change the independently admitted DECRYPT result",
                    "the CLOSED authority remains unchanged",
                    "eligible authenticated decryption remains possible and no allocator reopen occurs"
            );
            case 21 -> List.of(
                    "the substituted directory and authority are preserved without use",
                    "no counter, output, disablement, or destruction completion is released"
            );
            case 22 -> List.of(
                    "the entry is preserved without normalization, alternate parsing, rename, or state selection"
            );
            case 23 -> List.of(
                    "no candidate state, counter, or successor is selected or repaired"
            );
            case 24 -> List.of(
                    "the invalid immutable file is preserved without scanning past, rewriting, or reinterpretation"
            );
            case 25 -> List.of(
                    "neither filename checksum nor otherwise valid authority bytes override custody"
            );
            case 26 -> List.of(
                    "OPEN counter 0 is never inferred, recreated, imported, or reset"
            );
            case 27 -> List.of(
                    "no candidate is selected and no evidence is deleted, replaced, quarantined, or repaired"
            );
            case 28 -> List.of();
            case 29 -> List.of();
            case 30 -> List.of(
                    "disablement completes only after the winner is resolved, a sole valid CLOSED state is directory-fsynced, and all earlier admitted work terminates",
                    "if reservation wins its n is burned before closure retries from the successor; if closure wins counter n is not consumed",
                    "no operation admitted after closure attempts reservation and the key becomes DISABLED only after drain"
            );
            case 31 -> List.of(
                    "destruction does not pass the ADR 0010 drain or destroy custody before a valid CLOSED authority and acknowledged directory fsync",
                    "exact-source closure consumes no counter and remains CLOSED through the drain",
                    "custody destruction and DESTROYED occur only after allocator closure and drain complete"
            );
            case 32 -> List.of(
                    "sole OPEN is retried to a fresh CLOSED successor and sole CLOSED is accepted only after directory fsync",
                    "recovery never reopens admission and ends with one checksum-valid CLOSED authority",
                    "disablement or destruction may resume only after closure durability is acknowledged"
            );
            case 33 -> List.of(
                    "CLOSED remains unchanged and has no successor",
                    "no nonce or envelope is released"
            );
            case 34 -> List.of(
                    "recovery returns the same closed or exhausted classification without mutation",
                    "filename, UUID, stateChecksum, immutable bytes, state, and decimalCounter remain byte-for-byte unchanged",
                    "CLOSED never transitions to OPEN and no counter is consumed"
            );
            case 35 -> List.of(
                    "old bytes are preserved and no directory, authority, state, history, or counter is imported or inferred",
                    "no provider entry, migration, fallback, repair, or key-publication response occurs"
            );
            case 36 -> List.of(
                    "the sole caller-visible allocator result is exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE without category or diagnostic",
                    "invalid or uncertain evidence remains fail closed and a prior durable successor remains burned",
                    "no allocator failure is exposed as exhaustion and no unauthorized output is released"
            );
            case 37 -> List.of(
                    "KMS reports only the bounded one-process owner-only host-local rename-authority guarantee",
                    "no unsupported history, migration, replica, rollback detector, replay record, or assurance evidence is created",
                    "no UUID nonce meaning, history, migration, multi-node, NFS, rollback, replay, HSM, FIPS, assurance, or compliance claim is made"
            );
            default -> throw new AssertionError("Unhandled matrix case " + matrixCase);
        };
    }
}
