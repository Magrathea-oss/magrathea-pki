package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalIntegrityVerifier;
import com.magrathea.trustengine.infrastructure.kms.signing.durability.SigningResultJournalFailure;
import java.io.IOException;
import java.nio.file.StandardOpenOption;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.OpenOption;
import java.nio.file.attribute.UserPrincipal;
/**
 * Low-level file operations for the signing-result journal.
 */
public final class JournalFileOps {
    private final JournalIntegrityVerifier integrityVerifier;
    public JournalFileOps(JournalIntegrityVerifier integrityVerifier) {
        this.integrityVerifier = integrityVerifier;
    }
    public FileChannel openJournal(StandardOpenOption... options) throws IOException {
        return integrityVerifier.openJournal(options);
    }
    public UserPrincipal resolveProcessOwner() {
        try {
            return integrityVerifier.resolveProcessOwner();
        } catch (IOException failure) {
            throw new SigningResultJournalFailure(
                    "Cannot resolve signing-result journal owner", failure);
        }
    }
    public static void writeFully(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }
    public static long operationCount(ParsedJournal parsed) {
        return parsed.records().stream()
                .map(CommittedResult::operationId)
                .distinct()
                .count();
    }
}
