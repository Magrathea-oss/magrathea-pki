package com.magrathea.trustengine.infrastructure.kms.custody;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Filesystem durability boundary for restricted plaintext custody publication.
 *
 * <p>Implementations must completely write and force pending content before atomically publishing
 * without replacement, then force the containing directory after publication. Destruction callers
 * must close every adapter-owned descriptor and private-key capability before invoking the unlink
 * boundary, then force the containing directory before reporting completion.</p>
 */
public interface CustodyPublicationDurability {
    void writeAndForce(Path pending, byte[] completeContent) throws IOException;

    void publishAtomicallyWithoutReplacement(Path pending, Path destination) throws IOException;

    /** Unlinks a verified target after the caller has closed all adapter-owned capabilities. */
    default void unlinkAfterClosingCapabilities(Path target) throws IOException {
        Files.delete(target);
    }

    void forceDirectory(Path directory) throws IOException;
}
