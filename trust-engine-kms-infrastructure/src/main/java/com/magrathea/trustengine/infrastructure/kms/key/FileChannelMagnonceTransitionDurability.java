package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/**
 * Java NIO file-write and directory-force operations.
 *
 * <p>Java {@code Files.move(..., ATOMIC_MOVE)} is deliberately unavailable for MAGNONCE because
 * its provider may replace an existing target.</p>
 */
public final class FileChannelMagnonceTransitionDurability
        implements MagnonceTransitionDurability {
    @Override
    public void writeAndForce(
            Path path, byte[] bytes, Set<PosixFilePermission> permissions) throws IOException {
        try (FileChannel channel = FileChannel.open(
                path,
                Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                PosixFilePermissions.asFileAttribute(permissions))) {
            ByteBuffer source = ByteBuffer.wrap(bytes);
            while (source.hasRemaining()) {
                channel.write(source);
            }
            channel.force(true);
        }
    }

    @Override
    public void renameNoReplace(Path observedSource, Path absentTarget) throws IOException {
        throw new AtomicMoveNotSupportedException(
                observedSource.toString(),
                absentTarget.toString(),
                "Java ATOMIC_MOVE cannot guarantee MAGNONCE NOREPLACE semantics");
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }

    @Override
    public String boundaryIdentity() {
        return "JAVA_NIO_ATOMIC_MOVE_UNSAFE_FOR_MAGNONCE_NOREPLACE";
    }

    @Override
    public boolean providesRenameat2NoReplace() {
        return false;
    }
}
