package com.magrathea.trustengine.infrastructure.kms.custody;

import java.io.IOException;
import java.nio.file.Path;

/**
 * Infrastructure boundary that reports whether a prospective custody location can enforce the
 * POSIX permissions and ownership required by restricted plaintext custody.
 */
@FunctionalInterface
public interface CustodyFilesystemCapabilityProbe {
    boolean supportsRequiredPosixAttributes(Path custodyDirectory) throws IOException;
}
