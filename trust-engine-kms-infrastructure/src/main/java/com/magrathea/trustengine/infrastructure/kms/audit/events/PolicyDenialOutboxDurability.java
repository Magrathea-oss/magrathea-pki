package com.magrathea.trustengine.infrastructure.kms.audit.events;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.attribute.UserPrincipal;

/** Explicit filesystem durability seam for the restricted policy-denial outbox. */
public interface PolicyDenialOutboxDurability {
    default void writeAllocation(FileChannel channel, long offset, ByteBuffer source)
            throws IOException {
        writeFully(channel, offset, source);
    }

    default void writeEvent(FileChannel channel, long offset, ByteBuffer source)
            throws IOException {
        writeFully(channel, offset, source);
    }

    default void writeCommitMarker(FileChannel channel, long offset, ByteBuffer source)
            throws IOException {
        writeFully(channel, offset, source);
    }

    void forceAllocation(FileChannel channel, long offset) throws IOException;

    void forceEvent(FileChannel channel, long offset) throws IOException;

    void forceCommitMarker(FileChannel channel, long offset) throws IOException;

    void forceDirectory(Path directory) throws IOException;

    default void requirePosixInspection(Path path) throws IOException {
        // The real adapter performs the inspection; this seam exposes capability failure.
    }

    default void requireStableIdentityInspection(Path path) throws IOException {
        // The real adapter performs the inspection; this seam exposes capability failure.
    }

    default void requireHardlinkCountInspection(Path path) throws IOException {
        // The real adapter performs the inspection; this seam exposes capability failure.
    }

    default boolean ownerMatchesProcess(
            UserPrincipal observedOwner,
            UserPrincipal processOwner) {
        return observedOwner.equals(processOwner);
    }

    private static void writeFully(FileChannel channel, long offset, ByteBuffer source)
            throws IOException {
        channel.position(offset);
        while (source.hasRemaining()) {
            channel.write(source);
        }
    }
}
