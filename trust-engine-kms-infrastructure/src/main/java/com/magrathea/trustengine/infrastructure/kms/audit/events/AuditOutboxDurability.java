package com.magrathea.trustengine.infrastructure.kms.audit.events;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;

/** Filesystem durability boundary used by the restricted local audit outbox. */
public interface AuditOutboxDurability {
    void forceFile(FileChannel channel) throws IOException;

    void forceDirectory(Path directory) throws IOException;

    /** Writes one immutable signing-audit segment; acceptance seams may model a torn write. */
    default void writeSigningEventBytes(FileChannel channel, ByteBuffer source) throws IOException {
        while (source.hasRemaining()) {
            channel.write(source);
        }
    }

    /** Writes allocation or commit metadata without replacing an existing byte range. */
    default void writeSigningMetadata(FileChannel channel, ByteBuffer source) throws IOException {
        while (source.hasRemaining()) {
            channel.write(source);
        }
    }

    /** Forces allocation or commit metadata independently from the event-data force seam. */
    default void forceSigningMetadata(FileChannel channel) throws IOException {
        channel.force(true);
    }
}
