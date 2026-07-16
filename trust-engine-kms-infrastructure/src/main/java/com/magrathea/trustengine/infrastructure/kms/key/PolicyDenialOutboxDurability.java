package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;

/** Explicit filesystem durability seam for the restricted policy-denial outbox. */
public interface PolicyDenialOutboxDurability {
    default void writeAllocation(FileChannel channel, ByteBuffer source) throws IOException {
        writeFully(channel, source);
    }

    default void writeEvent(FileChannel channel, ByteBuffer source) throws IOException {
        writeFully(channel, source);
    }

    default void writeCommitMarker(FileChannel channel, ByteBuffer source) throws IOException {
        writeFully(channel, source);
    }

    void forceAllocation(FileChannel channel) throws IOException;

    void forceEvent(FileChannel channel) throws IOException;

    void forceCommitMarker(FileChannel channel) throws IOException;

    void forceDirectory(Path directory) throws IOException;

    private static void writeFully(FileChannel channel, ByteBuffer source) throws IOException {
        while (source.hasRemaining()) {
            channel.write(source);
        }
    }
}
