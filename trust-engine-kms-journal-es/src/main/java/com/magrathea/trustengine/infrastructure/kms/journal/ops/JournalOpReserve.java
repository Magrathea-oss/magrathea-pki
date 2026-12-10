package com.magrathea.trustengine.infrastructure.kms.journal.ops;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.*;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.ReservationPayloadCodec;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import reactor.core.publisher.Flux;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.Collections;
import java.util.concurrent.ExecutionException;

/**
 * Reserve operation for the event-sourcing signing result journal.
 *
 * <p>Appends an encrypted reservation frame to the journal file.
 * All I/O is non-blocking; crypto runs on {@code Schedulers.boundedElastic()}.</p>
 */
public final class JournalOpReserve {
    private final Path journalPath;
    private final SigningResultJournalKeyProvider keyProvider;
    private final java.security.SecureRandom secureRandom;
    private final SigningRequestFingerprintCodecPort fingerprintCodec;

    public JournalOpReserve(
            Path journalPath,
            SigningResultJournalKeyProvider keyProvider,
            java.security.SecureRandom secureRandom,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this.journalPath = journalPath;
        this.keyProvider = keyProvider;
        this.secureRandom = secureRandom;
        this.fingerprintCodec = fingerprintCodec;
    }

    public Flux<SigningJournalEvent> reserve(
            SigningRequestBinding binding, Instant initialRequestTime) {
        return Flux.<SigningJournalEvent>create(emitter -> {
            try {
                // 1. Get current keys
                SigningResultJournalKeys keys = keyProvider.currentKeys();

                // 2. Compute binding tag (crypto)
                byte[] tag;
                try {
                    tag = FrameBinding.requestBindingTag(
                            binding, keys.requestBindingKey(), fingerprintCodec);
                } catch (GeneralSecurityException e) {
                    emitter.error(new IOException("Cannot compute binding tag", e));
                    return;
                }

                // 3. Build and encrypt frame (crypto)
                byte[] frame;
                try {
                    FrameNonce nonce = new FrameNonce(secureRandom);
                    byte[] nonceBytes = nonce.uniqueNonce(Collections.emptySet());
                    byte[] payload = ReservationPayloadCodec.encode(initialRequestTime);
                    frame = FrameEncryptor.encryptFrame(
                            0,
                            FrameConstants.RESERVATION_FRAME,
                            binding.operationId(),
                            tag,
                            payload,
                            nonceBytes,
                            keys);
                } catch (GeneralSecurityException | IOException e) {
                    emitter.error(e);
                    return;
                }

                // 4. Append to journal file using Future-based API
                AsynchronousFileChannel writeChannel = AsynchronousFileChannel.open(
                        journalPath,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.CREATE);
                long writePos = writeChannel.size();
                try {
                    writeChannel.write(ByteBuffer.wrap(frame), writePos).get();
                } catch (ExecutionException | InterruptedException e) {
                    writeChannel.close();
                    if (e instanceof InterruptedException) {
                        Thread.currentThread().interrupt();
                    }
                    emitter.error(new IOException(e.getCause() != null ? e.getCause() : e));
                    return;
                }
                writeChannel.close();

                String commitment = FrameCommitment.frameCommitment(
                        FrameConstants.reservationCommitmentDomain(), frame);
                emitter.next(new SigningJournalEvent.SigningSlotReserved(
                        binding,
                        initialRequestTime != null
                                ? initialRequestTime : Instant.now(),
                        commitment));
                emitter.complete();
            } catch (IOException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }
}
