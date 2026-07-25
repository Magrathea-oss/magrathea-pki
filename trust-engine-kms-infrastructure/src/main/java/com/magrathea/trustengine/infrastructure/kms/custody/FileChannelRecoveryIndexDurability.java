package com.magrathea.trustengine.infrastructure.kms.custody;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;

/** Recovery-index durability backed by a complete write followed by {@link FileChannel#force}. */
public final class FileChannelRecoveryIndexDurability implements RecoveryIndexDurability {
    @Override
    public void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException {
        ByteBuffer content = ByteBuffer.wrap(completeFrame);
        while (content.hasRemaining()) {
            channel.write(content);
        }
        channel.force(true);
    }
}
