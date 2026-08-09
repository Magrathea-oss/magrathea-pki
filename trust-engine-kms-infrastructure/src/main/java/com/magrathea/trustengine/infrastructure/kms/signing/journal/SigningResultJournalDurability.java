package com.magrathea.trustengine.infrastructure.kms.signing.journal;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Path;

/** Filesystem durability boundary used by the restricted signing-result journal. */
public interface SigningResultJournalDurability {
    void forceFile(FileChannel channel) throws IOException;

    default void forceReservedCapacity(FileChannel channel) throws IOException {
        forceFile(channel);
    }

    default void forceReservationCommit(FileChannel channel) throws IOException {
        forceFile(channel);
    }

    default void writeReservedReservation(
            FileChannel channel,
            ByteBuffer encryptedFrame,
            long trailerPosition,
            ByteBuffer commitTrailer) throws IOException {
        writeFixedSlot(channel, encryptedFrame, trailerPosition, commitTrailer);
    }

    default void forceTerminalCommit(FileChannel channel) throws IOException {
        forceFile(channel);
    }

    default void writeReservedTerminal(
            FileChannel channel,
            ByteBuffer encryptedFrame,
            long trailerPosition,
            ByteBuffer commitTrailer) throws IOException {
        writeFixedSlot(channel, encryptedFrame, trailerPosition, commitTrailer);
    }

    // @TODO: replace with proper FORMAT parser/encoder
    private static void writeFixedSlot(
            FileChannel channel,
            ByteBuffer encryptedFrame,
            long trailerPosition,
            ByteBuffer commitTrailer) throws IOException {
        while (encryptedFrame.hasRemaining()) {
            channel.write(encryptedFrame);
        }
        channel.position(trailerPosition);
        while (commitTrailer.hasRemaining()) {
            channel.write(commitTrailer);
        }
    }

    void forceDirectory(Path directory) throws IOException;
}
