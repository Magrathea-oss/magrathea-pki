package com.magrathea.trustengine.infrastructure.kms.key;

import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Map;
import java.util.Objects;

/** Deployment evidence bound to one exact MAGNONCE root and storage identity. */
public final class MagnonceStorageQualification {
    private final Path qualifiedRoot;
    private final FileStore qualifiedStore;
    private final Object qualifiedRootFileKey;
    private final long qualifiedDevice;
    private final String evidenceReference;

    private MagnonceStorageQualification(
            Path qualifiedRoot,
            FileStore qualifiedStore,
            Object qualifiedRootFileKey,
            long qualifiedDevice,
            String evidenceReference) {
        this.qualifiedRoot = qualifiedRoot;
        this.qualifiedStore = qualifiedStore;
        this.qualifiedRootFileKey = qualifiedRootFileKey;
        this.qualifiedDevice = qualifiedDevice;
        this.evidenceReference = evidenceReference;
    }

    /**
     * Binds externally established qualification evidence to the current exact storage boundary.
     * No filesystem name, POSIX capability, or Java provider property is treated as evidence.
     */
    public static MagnonceStorageQualification fromVerifiedDeploymentEvidence(
            Path existingNormalizedRoot, String evidenceReference) throws IOException {
        Path root = Objects.requireNonNull(existingNormalizedRoot, "existingNormalizedRoot")
                .toAbsolutePath();
        if (!root.equals(root.normalize())) {
            throw new IllegalArgumentException("Qualified MAGNONCE root must already be normalized");
        }
        String evidence = Objects.requireNonNull(evidenceReference, "evidenceReference").trim();
        if (evidence.isEmpty()) {
            throw new IllegalArgumentException("Deployment qualification evidence is required");
        }
        BasicFileAttributes attributes = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Map<String, Object> unix = Files.readAttributes(
                root, "unix:dev", LinkOption.NOFOLLOW_LINKS);
        return new MagnonceStorageQualification(
                root,
                Files.getFileStore(root),
                Objects.requireNonNull(attributes.fileKey(), "rootFileKey"),
                ((Number) unix.get("dev")).longValue(),
                evidence);
    }

    public String evidenceReference() {
        return evidenceReference;
    }

    boolean matches(Path actualRoot, FileStore actualStore, Object rootFileKey, long device) {
        return qualifiedRoot.equals(actualRoot)
                && qualifiedStore.equals(actualStore)
                && qualifiedRootFileKey.equals(rootFileKey)
                && qualifiedDevice == device;
    }

    boolean matchesStore(FileStore actualStore, long device) {
        return qualifiedStore.equals(actualStore) && qualifiedDevice == device;
    }
}
