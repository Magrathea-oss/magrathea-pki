package com.magrathea.trustengine.infrastructure.kms.journal.durability;

import reactor.core.publisher.Mono;

import java.io.IOException;
import java.nio.channels.AsynchronousFileChannel;
import java.nio.channels.CompletionHandler;
import java.nio.file.Path;

/**
 * Durability boundary using {@code AsynchronousFileChannel.force()}.
 *
 * <p>Provides {@code Mono<Void>} wrappers around file sync operations.
 * The only subscriber is Spring WebFlux.</p>
 */
public final class FileChannelDurability {

    /**
     * Forces a file sync (fsync) on the given channel.
     */
    public Mono<Void> force(AsynchronousFileChannel channel) {
        return Mono.create(sink -> {
            try {
                channel.force(true);
                sink.success();
            } catch (IOException e) {
                sink.error(e);
            }
        });
    }

    /**
     * Forces directory metadata sync (fsync on directory).
     */
    public Mono<Void> forceDirectory(Path directory) {
        return Mono.create(sink -> {
            try {
                AsynchronousFileChannel dirChannel = AsynchronousFileChannel.open(directory);
                try {
                    dirChannel.force(true);
                } finally {
                    dirChannel.close();
                }
                sink.success();
            } catch (IOException e) {
                sink.error(e);
            }
        });
    }

    /**
     * Opens a channel, forces sync, and closes it.
     */
    public Mono<Void> forceFile(Path filePath) {
        return Mono.create(sink -> {
            try {
                AsynchronousFileChannel channel = AsynchronousFileChannel.open(filePath);
                try {
                    channel.force(true);
                } finally {
                    channel.close();
                }
                sink.success();
            } catch (IOException e) {
                sink.error(e);
            }
        });
    }
}
