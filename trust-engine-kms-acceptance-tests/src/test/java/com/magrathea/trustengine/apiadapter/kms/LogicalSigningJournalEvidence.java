package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.magrathea.trustengine.infrastructure.kms.journal.EventSourcingSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;

/** Acceptance evidence helpers for every physical file in one logical signing-result journal. */
final class LogicalSigningJournalEvidence {
    private LogicalSigningJournalEvidence() {
    }

    static Map<String, byte[]> snapshot(EventSourcingSigningResultJournalAdapter journal)
            throws IOException {
        return snapshot(journal.logicalJournalPaths());
    }

    static Map<String, byte[]> snapshot(RestrictedLocalSigningResultJournalAdapter journal)
            throws IOException {
        return snapshot(journal.logicalJournalPaths());
    }

    static byte[] allBytes(EventSourcingSigningResultJournalAdapter journal)
            throws IOException {
        return allBytes(snapshot(journal));
    }

    static byte[] allBytes(RestrictedLocalSigningResultJournalAdapter journal)
            throws IOException {
        return allBytes(snapshot(journal));
    }

    static void assertUnchanged(
            Map<String, byte[]> expected,
            EventSourcingSigningResultJournalAdapter actual) throws IOException {
        assertUnchanged(expected, snapshot(actual));
    }

    static void assertUnchanged(
            Map<String, byte[]> expected,
            RestrictedLocalSigningResultJournalAdapter actual) throws IOException {
        assertUnchanged(expected, snapshot(actual));
    }

    private static Map<String, byte[]> snapshot(java.util.List<Path> paths) throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (Path path : paths) {
            snapshot.put(path.getFileName().toString(), Files.readAllBytes(path));
        }
        return Map.copyOf(snapshot);
    }

    private static byte[] allBytes(Map<String, byte[]> snapshot) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (Map.Entry<String, byte[]> entry : snapshot.entrySet()) {
            bytes.write(entry.getKey().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            bytes.write(0);
            bytes.write(entry.getValue());
        }
        return bytes.toByteArray();
    }

    private static void assertUnchanged(
            Map<String, byte[]> expected,
            Map<String, byte[]> actual) {
        assertEquals(expected.keySet(), actual.keySet());
        expected.forEach((name, bytes) -> assertArrayEquals(bytes, actual.get(name), name));
    }
}
