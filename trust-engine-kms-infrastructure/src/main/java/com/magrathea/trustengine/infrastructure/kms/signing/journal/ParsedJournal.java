package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import java.util.List;
import java.util.Set;
/**
 * Parsed state of the signing-result journal main file.
 */
public record ParsedJournal(
        List<CommittedResult> records,
        Set<String> nonces,
        long nextMainSequence) {
}
