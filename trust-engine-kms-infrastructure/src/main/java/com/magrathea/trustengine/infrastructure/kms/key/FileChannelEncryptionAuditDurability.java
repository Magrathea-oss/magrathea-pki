package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** File-and-directory force implementation for the local terminal AES-use audit outbox. */
public final class FileChannelEncryptionAuditDurability implements EncryptionAuditDurability {
    @Override
    public void forceFile(FileChannel channel) throws IOException {
        channel.force(true);
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }
}
