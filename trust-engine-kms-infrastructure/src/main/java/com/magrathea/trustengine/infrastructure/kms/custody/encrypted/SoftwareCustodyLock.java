package com.magrathea.trustengine.infrastructure.kms.custody.encrypted;

import static java.nio.file.LinkOption.NOFOLLOW_LINKS;
import static java.nio.file.StandardOpenOption.CREATE;
import static java.nio.file.StandardOpenOption.WRITE;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/** Single active runtime or maintenance owner of the private software state volume. */
final class SoftwareCustodyLock implements AutoCloseable {
    private final FileChannel channel;

    private SoftwareCustodyLock(FileChannel channel) {
        this.channel = channel;
    }

    static SoftwareCustodyLock acquire(Path state) throws IOException {
        SoftwareCustodyFiles.stateDirectory(state);
        var path = state.resolve("software-custody.lock");
        var mode = PosixFilePermissions.fromString("rw-------");
        FileChannel channel = FileChannel.open(path, Set.of(CREATE, WRITE, NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(mode));
        try {
            if (!Files.isRegularFile(path, NOFOLLOW_LINKS) || !SoftwareCustodyFiles.ownedByProcess(path)
                    || !Files.getPosixFilePermissions(path, NOFOLLOW_LINKS).equals(mode)) {
                throw new IOException("Unsafe software custody lock");
            }
            if (channel.tryLock() == null) throw new IOException("Software custody is in use");
            return new SoftwareCustodyLock(channel);
        } catch (IOException | RuntimeException failure) {
            channel.close();
            throw failure;
        }
    }

    @Override public void close() throws IOException { channel.close(); }
}
