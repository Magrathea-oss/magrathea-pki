package com.magrathea.trustengine.infrastructure.kms.custody;

import java.io.IOException;
import java.nio.channels.FileChannel;

/** Durable append boundary for complete restricted-custody recovery-index frames. */
public interface RecoveryIndexDurability {
    void appendAndForce(FileChannel channel, byte[] completeFrame) throws IOException;
}
