package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

import com.magrathea.trustengine.infrastructure.kms.signing.RestrictedLocalSigningResultJournalAdapter;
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

    static Map<String, byte[]> snapshot(RestrictedLocalSigningResultJournalAdapter journal)
            throws IOException {
        Map<String, byte[]> snapshot = new LinkedHashMap<>();
        for (Path path : journal.logicalJournalPaths()) {
            snapshot.put(path.getFileName().toString(), Files.readAllBytes(path));
        }
        return Map.copyOf(snapshot);
    }

    static byte[] allBytes(RestrictedLocalSigningResultJournalAdapter journal)
            throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (Map.Entry<String, byte[]> entry : snapshot(journal).entrySet()) {
            bytes.write(entry.getKey().getBytes(java.nio.charset.StandardCharsets.US_ASCII));
            bytes.write(0);
            bytes.write(entry.getValue());
        }
        return bytes.toByteArray();
    }

    static void assertUnchanged(
            Map<String, byte[]> expected,
            RestrictedLocalSigningResultJournalAdapter actual) throws IOException {
        Map<String, byte[]> actualSnapshot = snapshot(actual);
        assertEquals(expected.keySet(), actualSnapshot.keySet());
        expected.forEach((name, bytes) -> assertArrayEquals(bytes, actualSnapshot.get(name), name));
    }
}
