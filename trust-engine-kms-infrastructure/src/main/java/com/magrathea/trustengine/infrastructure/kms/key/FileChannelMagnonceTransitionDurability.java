package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/** Java NIO durability operations for a previously qualified restricted-local POSIX store. */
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
        if (Files.exists(absentTarget, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(absentTarget.toString());
        }
        Files.move(observedSource, absentTarget, StandardCopyOption.ATOMIC_MOVE);
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }
}
