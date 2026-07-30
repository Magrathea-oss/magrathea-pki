package com.magrathea.trustengine.infrastructure.kms.signing.durability;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Local signing-result durability backed by file and directory {@link FileChannel#force}. */
public final class FileChannelSigningResultJournalDurability
        implements SigningResultJournalDurability {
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
