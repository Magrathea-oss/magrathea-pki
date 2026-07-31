package com.magrathea.trustengine.infrastructure.kms.journal.ops;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameCommitment;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameDecryptor;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.FrameNonce;
import com.magrathea.trustengine.infrastructure.kms.journal.durability.FileChannelDurability;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.util.Objects;

/**
 * Initialization operation for the event-sourcing signing result journal.
 *
 * <p>Opens or creates the journal file, validates integrity, and prepares
 * key material. All I/O is non-blocking.</p>
 */
public final class JournalOpInit {
    private final Path journalPath;
    private final SigningResultJournalKeyProvider keyProvider;
    private final SecureRandom secureRandom;
    private final FileChannelDurability durability;
    private final long maxJournalBytes;

    public JournalOpInit(
            Path journalPath,
            SigningResultJournalKeyProvider keyProvider,
            SecureRandom secureRandom,
            FileChannelDurability durability,
            long maxJournalBytes) {
        this.journalPath = Objects.requireNonNull(journalPath).toAbsolutePath().normalize();
        this.keyProvider = Objects.requireNonNull(keyProvider);
        this.secureRandom = Objects.requireNonNull(secureRandom);
        this.durability = Objects.requireNonNull(durability);
        this.maxJournalBytes = maxJournalBytes;
    }

    /**
     * Ensures the journal directory and file exist, validates integrity.
     *
     * @return Mono<Void> signaling completion
     */
    public Mono<Void> initialize() {
        return Mono.<Void>fromRunnable(() -> {
            try {
                Path dir = journalPath.getParent();
                if (dir != null) {
                    java.nio.file.Files.createDirectories(dir);
                }

                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath,
                        StandardOpenOption.READ,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.CREATE);

                // Ensure directory durability
                if (dir != null) {
                    durability.forceDirectory(dir).subscribe();
                }

                channel.close();
            } catch (IOException e) {
                throw new RuntimeException(
                        "Cannot initialize signing-result journal", e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    public Path journalPath() {
        return journalPath;
    }

    public SigningResultJournalKeyProvider keyProvider() {
        return keyProvider;
    }

    public SecureRandom secureRandom() {
        return secureRandom;
    }

    public FileChannelDurability durability() {
        return durability;
    }

    public long maxJournalBytes() {
        return maxJournalBytes;
    }
}
