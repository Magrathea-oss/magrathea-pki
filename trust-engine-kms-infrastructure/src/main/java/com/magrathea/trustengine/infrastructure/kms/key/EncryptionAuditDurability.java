package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;

/** Durability boundary for the restricted-local terminal AES-use audit outbox. */
public interface EncryptionAuditDurability {
    void forceFile(FileChannel channel) throws IOException;

    void forceDirectory(Path directory) throws IOException;
}
