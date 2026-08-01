package com.magrathea.trustengine.infrastructure.kms.audit;

import com.magrathea.trustengine.infrastructure.kms.audit.events.PolicyDenialOutboxDurability;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;

/** Policy-denial outbox durability backed by file and directory force operations. */
public final class FileChannelPolicyDenialOutboxDurability
        implements PolicyDenialOutboxDurability {
    @Override
    public void forceAllocation(FileChannel channel, long offset) throws IOException {
        channel.force(true);
    }

    @Override
    public void forceEvent(FileChannel channel, long offset) throws IOException {
        channel.force(true);
    }

    @Override
    public void forceCommitMarker(FileChannel channel, long offset) throws IOException {
        channel.force(true);
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }
}
