package com.magrathea.trustengine.infrastructure.kms.journal.ops;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.signing.SigningRequestFingerprintCodecPort;
import com.magrathea.trustengine.infrastructure.kms.journal.cipher.*;
import com.magrathea.trustengine.infrastructure.kms.journal.codec.*;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningRequestBinding;
import com.magrathea.trustengine.kms.signing.SigningTerminalResult;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import reactor.core.publisher.Flux;
import reactor.core.scheduler.Schedulers;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.concurrent.ExecutionException;

/**
 * Query operation for the event-sourcing signing result journal.
 *
 * <p>Reads and decrypts frames from the journal file. All I/O is non-blocking;
 * crypto runs on {@code Schedulers.boundedElastic()}.</p>
 */
public final class JournalOpQuery {
    private final Path journalPath;
    private final SigningResultJournalKeyProvider keyProvider;
    private final SigningRequestFingerprintCodecPort fingerprintCodec;

    public JournalOpQuery(
            Path journalPath,
            SigningResultJournalKeyProvider keyProvider,
            SigningRequestFingerprintCodecPort fingerprintCodec) {
        this.journalPath = journalPath;
        this.keyProvider = keyProvider;
        this.fingerprintCodec = fingerprintCodec;
    }

    public Flux<SigningJournalEvent> findCommittedReservation(SigningRequestBinding binding) {
        return Flux.<SigningJournalEvent>create(emitter -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                long size = channel.size();
                ByteBuffer buf = ByteBuffer.allocate((int) size);
                try {
                    channel.read(buf, 0).get();
                } catch (ExecutionException e) {
                    channel.close();
                    emitter.error(new IOException(e.getCause()));
                    return;
                }
                channel.close();
                buf.flip();

                SigningResultJournalKeys keys = keyProvider.currentKeys();
                byte[] expectedTag = FrameBinding.requestBindingTag(
                        binding, keys.requestBindingKey(), fingerprintCodec);

                while (buf.hasRemaining()) {
                    try {
                        int frameLen = buf.getInt();
                        if (frameLen <= 0 || buf.remaining() < frameLen) break;
                        byte[] frame = new byte[frameLen];
                        buf.get(frame);

                        JournalDecryptedFrame decrypted = FrameDecryptor.decryptFrame(
                                prependLength(frameLen, frame), 0, keys);
                        if (decrypted.operationId().equals(binding.operationId())
                                && MessageDigest.isEqual(
                                        decrypted.requestBindingTag(), expectedTag)
                                && decrypted.frameType() == FrameConstants.RESERVATION_FRAME) {
                            Instant irt = ReservationPayloadCodec.decode(
                                    decrypted.plaintext());
                            String commitment = FrameCommitment.frameCommitment(
                                    FrameConstants.reservationCommitmentDomain(),
                                    prependLength(frameLen, frame));
                            emitter.next(new SigningJournalEvent.SigningSlotReserved(
                                    binding,
                                    irt != null ? irt : Instant.now(),
                                    commitment));
                            emitter.complete();
                            return;
                        }
                    } catch (Exception ignored) {
                        // Skip malformed frames
                    }
                }
                emitter.complete();
            } catch (IOException | GeneralSecurityException |
                     InterruptedException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    public Flux<SigningJournalEvent> findCommittedOperation(SigningOperationId operationId) {
        return Flux.<SigningJournalEvent>create(emitter -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                long size = channel.size();
                ByteBuffer buf = ByteBuffer.allocate((int) size);
                try {
                    channel.read(buf, 0).get();
                } catch (ExecutionException e) {
                    channel.close();
                    emitter.error(new IOException(e.getCause()));
                    return;
                }
                channel.close();
                buf.flip();

                SigningResultJournalKeys keys = keyProvider.currentKeys();
                SigningJournalEvent.SigningCommitted committed = null;
                SigningJournalEvent.SigningSlotReserved reserved = null;

                while (buf.hasRemaining()) {
                    try {
                        int frameLen = buf.getInt();
                        if (frameLen <= 0 || buf.remaining() < frameLen) break;
                        byte[] frame = new byte[frameLen];
                        buf.get(frame);

                        JournalDecryptedFrame decrypted = FrameDecryptor.decryptFrame(
                                prependLength(frameLen, frame), 0, keys);
                        if (!decrypted.operationId().equals(operationId)) continue;

                        if (decrypted.frameType() == FrameConstants.RESERVATION_FRAME) {
                            Instant irt = ReservationPayloadCodec.decode(
                                    decrypted.plaintext());
                            String commitment = FrameCommitment.frameCommitment(
                                    FrameConstants.reservationCommitmentDomain(),
                                    prependLength(frameLen, frame));
                            reserved = new SigningJournalEvent.SigningSlotReserved(
                                    null, irt != null ? irt : Instant.now(), commitment);
                        } else if (decrypted.frameType()
                                == FrameConstants.TERMINAL_RESULT_FRAME) {
                            JournalDecodedTerminal decoded = TerminalPayloadDecoder.decode(
                                    operationId, decrypted.plaintext(), fingerprintCodec);
                            String terminalCommitment = FrameCommitment.frameCommitment(
                                    FrameConstants.terminalCommitmentDomain(),
                                    prependLength(frameLen, frame));
                            String reservationCommitment = reserved != null
                                    ? reserved.reservationCommitment()
                                    : terminalCommitment;
                            committed = new SigningJournalEvent.SigningCommitted(
                                    decoded.binding(),
                                    decoded.result(),
                                    decoded.initialRequestTime() != null
                                            ? decoded.initialRequestTime() : Instant.now(),
                                    decoded.completionTime() != null
                                            ? decoded.completionTime() : Instant.now(),
                                    reservationCommitment,
                                    decoded.intentCommitment() != null
                                            ? decoded.intentCommitment() : terminalCommitment,
                                    terminalCommitment);
                        }
                    } catch (Exception ignored) {
                        // Skip malformed frames
                    }
                }
                if (committed != null) {
                    emitter.next(committed);
                }
                emitter.complete();
            } catch (IOException |
                     InterruptedException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    public Flux<SigningJournalEvent> committedResult(SigningRequestBinding binding) {
        return Flux.<SigningJournalEvent>create(emitter -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                long size = channel.size();
                ByteBuffer buf = ByteBuffer.allocate((int) size);
                try {
                    channel.read(buf, 0).get();
                } catch (ExecutionException e) {
                    channel.close();
                    emitter.error(new IOException(e.getCause()));
                    return;
                }
                channel.close();
                buf.flip();

                SigningResultJournalKeys keys = keyProvider.currentKeys();
                byte[] expectedTag = FrameBinding.requestBindingTag(
                        binding, keys.requestBindingKey(), fingerprintCodec);

                while (buf.hasRemaining()) {
                    try {
                        int frameLen = buf.getInt();
                        if (frameLen <= 0 || buf.remaining() < frameLen) break;
                        byte[] frame = new byte[frameLen];
                        buf.get(frame);

                        JournalDecryptedFrame decrypted = FrameDecryptor.decryptFrame(
                                prependLength(frameLen, frame), 0, keys);
                        if (decrypted.operationId().equals(binding.operationId())
                                && MessageDigest.isEqual(
                                        decrypted.requestBindingTag(), expectedTag)
                                && decrypted.frameType()
                                        == FrameConstants.TERMINAL_RESULT_FRAME) {
                            JournalDecodedTerminal decoded = TerminalPayloadDecoder.decode(
                                    binding.operationId(), decrypted.plaintext(), fingerprintCodec);
                            String commitment = FrameCommitment.frameCommitment(
                                    FrameConstants.terminalCommitmentDomain(),
                                    prependLength(frameLen, frame));
                            emitter.next(new SigningJournalEvent.SigningCommitted(
                                    decoded.binding(),
                                    decoded.result(),
                                    decoded.initialRequestTime() != null
                                            ? decoded.initialRequestTime() : Instant.now(),
                                    decoded.completionTime() != null
                                            ? decoded.completionTime() : Instant.now(),
                                    commitment,
                                    decoded.intentCommitment() != null
                                            ? decoded.intentCommitment() : commitment,
                                    commitment));
                            emitter.complete();
                            return;
                        }
                    } catch (Exception ignored) {
                        // Skip malformed frames
                    }
                }
                emitter.complete();
            } catch (IOException | GeneralSecurityException |
                     InterruptedException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    public Flux<SigningJournalEvent> replay() {
        return Flux.<SigningJournalEvent>create(emitter -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                long size = channel.size();
                ByteBuffer buf = ByteBuffer.allocate((int) size);
                try {
                    channel.read(buf, 0).get();
                } catch (ExecutionException e) {
                    channel.close();
                    emitter.error(new IOException(e.getCause()));
                    return;
                }
                channel.close();
                buf.flip();

                SigningResultJournalKeys keys = keyProvider.currentKeys();

                while (buf.hasRemaining()) {
                    try {
                        int frameLen = buf.getInt();
                        if (frameLen <= 0 || buf.remaining() < frameLen) break;
                        byte[] frame = new byte[frameLen];
                        buf.get(frame);

                        JournalDecryptedFrame decrypted = FrameDecryptor.decryptFrame(
                                prependLength(frameLen, frame), 0, keys);

                        if (decrypted.frameType() == FrameConstants.RESERVATION_FRAME) {
                            Instant irt = ReservationPayloadCodec.decode(
                                    decrypted.plaintext());
                            String commitment = FrameCommitment.frameCommitment(
                                    FrameConstants.reservationCommitmentDomain(),
                                    prependLength(frameLen, frame));
                            emitter.next(new SigningJournalEvent.SigningSlotReserved(
                                    null, irt != null ? irt : Instant.now(), commitment));
                        } else if (decrypted.frameType()
                                == FrameConstants.TERMINAL_RESULT_FRAME) {
                            JournalDecodedTerminal decoded = TerminalPayloadDecoder.decode(
                                    decrypted.operationId(), decrypted.plaintext(), fingerprintCodec);
                            String commitment = FrameCommitment.frameCommitment(
                                    FrameConstants.terminalCommitmentDomain(),
                                    prependLength(frameLen, frame));
                            emitter.next(new SigningJournalEvent.SigningCommitted(
                                    decoded.binding(),
                                    decoded.result(),
                                    decoded.initialRequestTime() != null
                                            ? decoded.initialRequestTime() : Instant.now(),
                                    decoded.completionTime() != null
                                            ? decoded.completionTime() : Instant.now(),
                                    commitment,
                                    decoded.intentCommitment() != null
                                            ? decoded.intentCommitment() : commitment,
                                    commitment));
                        }
                    } catch (Exception ignored) {
                        // Skip malformed frames
                    }
                }
                emitter.complete();
            } catch (IOException |
                     InterruptedException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    public Flux<SigningJournalEvent> retainedKeyIdentifier(SigningOperationId operationId) {
        return Flux.<SigningJournalEvent>create(emitter -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                long size = channel.size();
                ByteBuffer buf = ByteBuffer.allocate((int) size);
                try {
                    channel.read(buf, 0).get();
                } catch (ExecutionException e) {
                    channel.close();
                    emitter.error(new IOException(e.getCause()));
                    return;
                }
                channel.close();
                buf.flip();

                SigningResultJournalKeys keys = keyProvider.currentKeys();

                while (buf.hasRemaining()) {
                    try {
                        int frameLen = buf.getInt();
                        if (frameLen <= 0 || buf.remaining() < frameLen) break;
                        byte[] frame = new byte[frameLen];
                        buf.get(frame);

                        JournalDecryptedFrame decrypted = FrameDecryptor.decryptFrame(
                                prependLength(frameLen, frame), 0, keys);
                        if (decrypted.operationId().equals(operationId)) {
                            emitter.complete();
                            return;
                        }
                    } catch (Exception ignored) {
                        // Skip malformed frames
                    }
                }
                emitter.complete();
            } catch (IOException | InterruptedException e) {
                emitter.error(e);
            }
        }).subscribeOn(Schedulers.boundedElastic());
    }

    /**
     * Prepends the 4-byte frame length to a frame byte array for decryption.
     */
    private static byte[] prependLength(int frameLen, byte[] frame) {
        byte[] full = new byte[Integer.BYTES + frameLen];
        java.nio.ByteBuffer.wrap(full).putInt(frameLen).put(frame);
        return full;
    }
}

