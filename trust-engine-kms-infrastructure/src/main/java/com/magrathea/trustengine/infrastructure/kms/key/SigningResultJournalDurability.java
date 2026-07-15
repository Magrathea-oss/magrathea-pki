package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;

/** Filesystem durability boundary used by the restricted signing-result journal. */
public interface SigningResultJournalDurability {
    void forceFile(FileChannel channel) throws IOException;

    void forceDirectory(Path directory) throws IOException;
}
