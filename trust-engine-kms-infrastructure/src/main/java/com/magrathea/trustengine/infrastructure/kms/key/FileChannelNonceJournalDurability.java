package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;

/** MAGNONCE durability using complete file-channel append and metadata force. */
public final class FileChannelNonceJournalDurability implements NonceJournalDurability {
    @Override
    public void append(FileChannel channel, ByteBuffer bytes) throws IOException {
        while (bytes.hasRemaining()) {
            channel.write(bytes);
        }
    }

    @Override
    public void force(FileChannel channel) throws IOException {
        channel.force(true);
    }
}
