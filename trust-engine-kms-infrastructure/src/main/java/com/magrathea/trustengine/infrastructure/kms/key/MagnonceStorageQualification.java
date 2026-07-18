package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.FileStoreIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.OperatingSystemIdentity;
import java.io.IOException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.Map;
import java.util.Objects;

/** Runtime binding of one external governed MAGNONCE deployment attestation. */
public final class MagnonceStorageQualification {
    private final Path qualifiedRoot;
    private final FileStore qualifiedStore;
    private final Object qualifiedRootFileKey;
    private final long qualifiedDevice;
    private final ExternallyGovernedMagnonceDeploymentAttestation attestation;

    private MagnonceStorageQualification(
            Path qualifiedRoot,
            FileStore qualifiedStore,
            Object qualifiedRootFileKey,
            long qualifiedDevice,
            ExternallyGovernedMagnonceDeploymentAttestation attestation) {
        this.qualifiedRoot = qualifiedRoot;
        this.qualifiedStore = qualifiedStore;
        this.qualifiedRootFileKey = qualifiedRootFileKey;
        this.qualifiedDevice = qualifiedDevice;
        this.attestation = attestation;
    }

    /**
     * Binds an explicitly operator-supplied external governed attestation to current runtime
     * identity. This method validates binding and freshness; it does not prove rename or crash
     * semantics and never promotes a store from POSIX support, name, or type.
     */
    public static MagnonceStorageQualification fromExternalGovernedAttestation(
            ExternallyGovernedMagnonceDeploymentAttestation suppliedAttestation,
            MagnonceTransitionDurability selectedBoundary) throws IOException {
        ExternallyGovernedMagnonceDeploymentAttestation attestation = Objects.requireNonNull(
                suppliedAttestation, "suppliedAttestation");
        MagnonceTransitionDurability boundary = Objects.requireNonNull(
                selectedBoundary, "selectedBoundary");
        Path root = attestation.exactNormalizedRoot();
        BasicFileAttributes attributes = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object fileKey = Objects.requireNonNull(attributes.fileKey(), "rootFileKey");
        FileStore store = Files.getFileStore(root);
        Map<String, Object> unix = Files.readAttributes(
                root, "unix:dev", LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) unix.get("dev")).longValue();
        Instant now = Instant.now();
        if (!attestation.exactFileStore().equals(currentFileStoreIdentity(store))
                || attestation.exactDevice() != device
                || !attestation.exactRootFileKey().equals(fileKey.toString())
                || !attestation.actualOperatingSystem().equals(currentOperatingSystemIdentity())
                || !attestation.actualNativeBoundaryIdentity().equals(boundary.boundaryIdentity())
                || !attestation.actualMountIdentity().equals(currentMountIdentity(store))
                || !attestation.actualStorageStackIdentity().equals(currentStorageStackIdentity(store))
                || attestation.deploymentScope() != DeploymentScope.HOST_LOCAL_ONE_PROCESS
                || !attestation.renameat2NoReplaceQualified()
                || !attestation.directoryFsyncCrashPersistenceQualified()
                || !boundary.providesRenameat2NoReplace()
                || attestation.attestedAt().isAfter(now)
                || !now.isBefore(attestation.validUntil())) {
            throw new IllegalArgumentException(
                    "External governed MAGNONCE deployment attestation does not match");
        }
        return new MagnonceStorageQualification(root, store, fileKey, device, attestation);
    }

    public String governanceReference() {
        return attestation.governanceReference();
    }

    private static FileStoreIdentity currentFileStoreIdentity(FileStore store) {
        FileStore actual = Objects.requireNonNull(store, "store");
        return new FileStoreIdentity(actual.name(), actual.type(), actual.toString());
    }

    private static OperatingSystemIdentity currentOperatingSystemIdentity() {
        return new OperatingSystemIdentity(
                System.getProperty("os.name"),
                System.getProperty("os.version"),
                System.getProperty("os.arch"));
    }

    private static String currentMountIdentity(FileStore store) {
        return Objects.requireNonNull(store, "store").toString();
    }

    private static String currentStorageStackIdentity(FileStore store) {
        FileStore actual = Objects.requireNonNull(store, "store");
        return actual.name() + ":" + actual.type();
    }

    boolean matches(
            Path actualRoot,
            FileStore actualStore,
            Object rootFileKey,
            long device,
            MagnonceTransitionDurability selectedBoundary) {
        Instant now = Instant.now();
        return qualifiedRoot.equals(actualRoot)
                && qualifiedStore.equals(actualStore)
                && qualifiedRootFileKey.equals(rootFileKey)
                && qualifiedDevice == device
                && attestation.actualOperatingSystem().equals(currentOperatingSystemIdentity())
                && attestation.actualNativeBoundaryIdentity()
                        .equals(selectedBoundary.boundaryIdentity())
                && selectedBoundary.providesRenameat2NoReplace()
                && !attestation.attestedAt().isAfter(now)
                && now.isBefore(attestation.validUntil());
    }

    boolean matchesStore(FileStore actualStore, long device) {
        return qualifiedStore.equals(actualStore)
                && qualifiedDevice == device
                && Instant.now().isBefore(attestation.validUntil());
    }
}
