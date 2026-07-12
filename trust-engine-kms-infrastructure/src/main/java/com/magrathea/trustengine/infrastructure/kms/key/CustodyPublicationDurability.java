package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Filesystem durability boundary for restricted plaintext custody publication.
 *
 * <p>Implementations must completely write and force pending content before atomically publishing
 * without replacement, then force the containing directory after publication.</p>
 */
public interface CustodyPublicationDurability {
    void writeAndForce(Path pending, byte[] completeContent) throws IOException;

    void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException;

    void forceDirectory(Path directory) throws IOException;
}
