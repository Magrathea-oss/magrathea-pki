package com.magrathea.trustengine.infrastructure.kms.audit.events;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Local audit-outbox durability backed by file and directory {@link FileChannel#force}. */
public final class FileChannelAuditOutboxDurability implements AuditOutboxDurability {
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
