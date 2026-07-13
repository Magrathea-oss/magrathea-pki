package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;

/** Filesystem durability boundary used by the restricted local audit outbox. */
public interface AuditOutboxDurability {
    void forceFile(FileChannel channel) throws IOException;

    void forceDirectory(Path directory) throws IOException;
}
