package com.magrathea.trustengine.infrastructure.kms.journal.segment;

import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import reactor.core.publisher.Flux;
import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.CompletionHandler;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Non-blocking segment reader using {@code AsynchronousFileChannel} and {@code DataBuffer}.
 *
 * <p>Reads frames from the journal file as {@code Flux<DataBuffer>} — one buffer per frame.
 * The only subscriber is Spring WebFlux.</p>
 */
public final class SegmentReader {
    private final Path journalPath;
    private final int maxFrameBytes;

    public SegmentReader(Path journalPath, int maxFrameBytes) {
        this.journalPath = journalPath;
        this.maxFrameBytes = maxFrameBytes;
    }

    /**
     * Opens the journal file and reads all frames as a {@code Flux<DataBuffer>}.
     */
    public Flux<DataBuffer> readAll() {
        return Flux.<DataBuffer>create(emitter -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                emitter.onCancel(() -> closeQuietly(channel));
                readFrames(channel, emitter);
            } catch (IOException e) {
                emitter.error(e);
            }
        });
    }

    private void readFrames(AsynchronousFileChannel channel,
                            reactor.core.publisher.FluxSink<DataBuffer> emitter) {
        AtomicLong position = new AtomicLong(0);
        DefaultDataBufferFactory factory = new DefaultDataBufferFactory();

        readNextFrame(channel, position, factory, emitter);
    }

    private void readNextFrame(AsynchronousFileChannel channel,
                               AtomicLong position,
                               DefaultDataBufferFactory factory,
                               reactor.core.publisher.FluxSink<DataBuffer> emitter) {
        // Read frame length header (4 bytes)
        DataBuffer headerBuf = factory.allocateBuffer(Integer.BYTES);
        channel.read(headerBuf.asByteBuffer(), position.get(), headerBuf,
                new CompletionHandler<>() {
                    @Override
                    public void completed(Integer result, DataBuffer buffer) {
                        if (result == -1) {
                            emitter.complete();
                            closeQuietly(channel);
                            return;
                        }
                        if (result != Integer.BYTES) {
                            emitter.error(new IOException(
                                    "Incomplete frame header at position " + position.get()));
                            closeQuietly(channel);
                            return;
                        }
                        // Read frame length from buffer
                        int frameLen = buffer.asByteBuffer().getInt();
                        long currentPos = position.get();
                        long newPos = currentPos + Integer.BYTES + frameLen;

                        if (newPos <= currentPos) {
                            emitter.error(new IOException("Frame length overflow"));
                            closeQuietly(channel);
                            return;
                        }

                        DataBuffer frameBuf = factory.allocateBuffer(frameLen);
                        channel.read(frameBuf.asByteBuffer(), currentPos + Integer.BYTES,
                                frameBuf, new CompletionHandler<>() {
                                    @Override
                                    public void completed(Integer frameResult, DataBuffer fb) {
                                        if (frameResult != frameLen) {
                                            emitter.error(new IOException(
                                                    "Incomplete frame at position "
                                                            + (currentPos + Integer.BYTES)));
                                            closeQuietly(channel);
                                            return;
                                        }
                                        emitter.next(fb);
                                        position.set(newPos);
                                        readNextFrame(channel, position, factory, emitter);
                                    }

                                    @Override
                                    public void failed(Throwable exc, DataBuffer fb) {
                                        emitter.error(exc);
                                        closeQuietly(channel);
                                    }
                                });
                    }

                    @Override
                    public void failed(Throwable exc, DataBuffer buffer) {
                        emitter.error(exc);
                        closeQuietly(channel);
                    }
                });
    }

    /**
     * Reads a single frame at a given position.
     */
    public Mono<DataBuffer> readFrameAt(long position) {
        return Mono.create(sink -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(
                        journalPath, StandardOpenOption.READ);
                DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
                DataBuffer frameBuf = factory.allocateBuffer(maxFrameBytes);
                channel.read(frameBuf.asByteBuffer(), position, frameBuf,
                        new CompletionHandler<>() {
                            @Override
                            public void completed(Integer result, DataBuffer buffer) {
                                if (result == -1) {
                                    sink.success();
                                } else if (result > 0) {
                                    sink.success(buffer);
                                } else {
                                    sink.success();
                                }
                                closeQuietly(channel);
                            }

                            @Override
                            public void failed(Throwable exc, DataBuffer buffer) {
                                sink.error(exc);
                                closeQuietly(channel);
                            }
                        });
            } catch (IOException e) {
                sink.error(e);
            }
        });
    }

    private static void closeQuietly(AsynchronousFileChannel channel) {
        try {
            channel.close();
        } catch (IOException ignored) {
            // suppress
        }
    }
}
