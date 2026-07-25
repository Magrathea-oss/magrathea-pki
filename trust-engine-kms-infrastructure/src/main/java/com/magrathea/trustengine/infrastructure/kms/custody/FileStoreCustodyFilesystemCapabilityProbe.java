package com.magrathea.trustengine.infrastructure.kms.custody;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;

/** Production capability probe backed by the target location's existing FileStore. */
public final class FileStoreCustodyFilesystemCapabilityProbe implements CustodyFilesystemCapabilityProbe {
    @Override
    public boolean supportsRequiredPosixAttributes(Path custodyDirectory) throws IOException {
        Path probePath = nearestExistingPath(custodyDirectory.toAbsolutePath().normalize());
        return Files.getFileStore(probePath).supportsFileAttributeView(PosixFileAttributeView.class)
                && Files.getFileAttributeView(
                                probePath, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS)
                        != null;
    }

    private static Path nearestExistingPath(Path path) throws IOException {
        Path candidate = path;
        while (candidate != null && !Files.exists(candidate, LinkOption.NOFOLLOW_LINKS)) {
            candidate = candidate.getParent();
        }
        if (candidate == null) {
            throw new IOException("Cannot locate an existing path for the custody filesystem probe");
        }
        return candidate;
    }
}
