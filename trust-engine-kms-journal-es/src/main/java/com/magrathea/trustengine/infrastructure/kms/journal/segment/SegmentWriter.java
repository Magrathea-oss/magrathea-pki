package com.magrathea.trustengine.infrastructure.kms.journal.segment;

import org.springframework.core.io.buffer.DataBuffer;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.CompletionHandler;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/**
 * Non-blocking segment writer using {@code AsynchronousFileChannel} and {@code DataBuffer}.
 *
 * <p>Writes frames to the journal file. Returns {@code Mono<Void>} signaling completion.
 * The only subscriber is Spring WebFlux.</p>
 */
public final class SegmentWriter {
    private final Path journalPath;

    public SegmentWriter(Path journalPath) {
        this.journalPath = journalPath;
    }

    /**
     * Appends a frame to the journal file.
     *
     * @param frame the encrypted frame bytes
     * @return Mono<Void> that completes when the write is done
     */
    public Mono<Void> append(byte[] frame) {
        return Mono.create(sink -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.WRITE, StandardOpenOption.CREATE);
                channel.write(java.nio.ByteBuffer.wrap(frame),
                        channel.size(), channel, new CompletionHandler<>() {
                            @Override
                            public void completed(Integer result,
                                                  AsynchronousFileChannel ch) {
                                try {
                                    ch.close();
                                } catch (IOException ignored) {
                                    // suppress
                                }
                                sink.success();
                            }

                            @Override
                            public void failed(Throwable exc,
                                               AsynchronousFileChannel ch) {
                                try {
                                    ch.close();
                                } catch (IOException ignored) {
                                    // suppress
                                }
                                sink.error(exc);
                            }
                        });
            } catch (IOException e) {
                sink.error(e);
            }
        });
    }

    /**
     * Writes a frame at a specific position (for segment slot writes).
     */
    public Mono<Void> writeAt(byte[] frame, long position) {
        return Mono.create(sink -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.WRITE);
                channel.write(java.nio.ByteBuffer.wrap(frame),
                        position, channel, new CompletionHandler<>() {
                            @Override
                            public void completed(Integer result,
                                                  AsynchronousFileChannel ch) {
                                try {
                                    ch.close();
                                } catch (IOException ignored) {
                                    // suppress
                                }
                                sink.success();
                            }

                            @Override
                            public void failed(Throwable exc,
                                               AsynchronousFileChannel ch) {
                                try {
                                    ch.close();
                                } catch (IOException ignored) {
                                    // suppress
                                }
                                sink.error(exc);
                            }
                        });
            } catch (IOException e) {
                sink.error(e);
            }
        });
    }
}
