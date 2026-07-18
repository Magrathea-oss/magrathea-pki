package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;

/** Append and force seam for the MAGNONCE journal. */
public interface NonceJournalDurability {
    void append(FileChannel channel, ByteBuffer bytes) throws IOException;

    void force(FileChannel channel) throws IOException;
}
