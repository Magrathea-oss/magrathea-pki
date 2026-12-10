package com.magrathea.trustengine.infrastructure.kms.journal.ops;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.*;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.TerminalPayloadEncoder;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import reactor.core.publisher.Flux;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Collections;
import java.util.concurrent.ExecutionException;

/**
 * Commit operation for the event-sourcing signing result journal.
 *
 * <p>Appends an encrypted terminal result frame to the journal file.
 * All I/O is non-blocking; crypto runs on {@code Schedulers.boundedElastic()}.</p>
 */
public final class JournalOpCommit {
    private final Path journalPath;
    private final SigningResultJournalKeyProvider keyProvider;
    private final java.security.SecureRandom secureRandom;
    private final SigningRequestFingerprintCodecPort fingerprintCodec;

    public JournalOpCommit(
            Path journalPath,
            SigningResultJournalKeyProvider keyProvider,
            java.security.SecureRandom secureRandom,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this.journalPath = journalPath;
        this.keyProvider = keyProvider;
        this.secureRandom = secureRandom;
        this.fingerprintCodec = fingerprintCodec;
    }

    public Flux<SigningJournalEvent> commit(
            SigningRequestBinding binding,
            SigningTerminalResult result,
            String intentCommitment,
            Instant initialRequestTime,
            Instant completionTime) {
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

                // 3. Encode terminal payload
                byte[] payload;
                try {
                    payload = TerminalPayloadEncoder.encode(
                            binding, result, intentCommitment,
                            initialRequestTime, completionTime, fingerprintCodec);
                } catch (IOException e) {
                    emitter.error(e);
                    return;
                }

                // 4. Build and encrypt frame (crypto)
                byte[] frame;
                try {
                    FrameNonce nonce = new FrameNonce(secureRandom);
                    byte[] nonceBytes = nonce.uniqueNonce(Collections.emptySet());
                    frame = FrameEncryptor.encryptFrame(
                            0,
                            FrameConstants.TERMINAL_RESULT_FRAME,
                            binding.operationId(),
                            tag,
                            payload,
                            nonceBytes,
                            keys);
                } catch (GeneralSecurityException | IOException e) {
                    emitter.error(e);
                    return;
                }

                // 5. Append to journal file using Future-based API
                AsynchronousFileChannel writeChannel = AsynchronousFileChannel.open(
                        journalPath,
                        StandardOpenOption.WRITE,
                        StandardOpenOption.CREATE);
                long writePos = writeChannel.size();
                try {
                    writeChannel.write(ByteBuffer.wrap(frame), writePos).get();
                } catch (ExecutionException e) {
                    writeChannel.close();
                    emitter.error(new IOException(e.getCause()));
                    return;
                }
                writeChannel.close();

                String terminalCommitment = FrameCommitment.frameCommitment(
                        FrameConstants.terminalCommitmentDomain(), frame);
                String reservationCommitment = terminalCommitment;
                emitter.next(new SigningJournalEvent.SigningCommitted(
                        binding,
                        result,
                        initialRequestTime != null
                                ? initialRequestTime : Instant.now(),
                        completionTime != null
                                ? completionTime : Instant.now(),
                        reservationCommitment,
                        intentCommitment != null
                                ? intentCommitment : terminalCommitment,
                        terminalCommitment));
                emitter.complete();
            } catch (IOException | InterruptedException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }
}
