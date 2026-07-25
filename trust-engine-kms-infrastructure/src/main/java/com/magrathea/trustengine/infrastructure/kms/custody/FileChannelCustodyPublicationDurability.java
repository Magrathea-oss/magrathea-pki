package com.magrathea.trustengine.infrastructure.kms.custody;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** POSIX-coherent custody publication backed by file and directory {@link FileChannel#force}. */
public final class FileChannelCustodyPublicationDurability implements CustodyPublicationDurability {
    @Override
    public void writeAndForce(Path pending, byte[] completeContent) throws IOException {
        try (FileChannel channel = FileChannel.open(
                pending, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer content = ByteBuffer.wrap(completeContent);
            while (content.hasRemaining()) {
                channel.write(content);
            }
            channel.force(true);
        }
    }

    @Override
    public void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException {
        Files.createLink(destination, pending);
        Files.delete(pending);
    }

    @Override
    public void unlinkAfterClosingCapabilities(Path target) throws IOException {
        Files.delete(target);
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }
}
