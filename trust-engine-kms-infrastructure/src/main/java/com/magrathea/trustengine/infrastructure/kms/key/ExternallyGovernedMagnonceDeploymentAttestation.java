package com.magrathea.trustengine.infrastructure.kms.key;

import java.nio.file.Path;
import java.time.Instant;
import java.util.Objects;

/**
 * Explicit operator-supplied, externally governed attestation for one MAGNONCE deployment.
 *
 * <p>This record carries governed qualification claims; constructing it does not prove native
 * rename or crash-persistence semantics.</p>
 */
public record ExternallyGovernedMagnonceDeploymentAttestation(
        String governanceReference,
        Path exactNormalizedRoot,
        FileStoreIdentity exactFileStore,
        long exactDevice,
        String exactRootFileKey,
        OperatingSystemIdentity actualOperatingSystem,
        String actualNativeBoundaryIdentity,
        String actualMountIdentity,
        String actualStorageStackIdentity,
        DeploymentScope deploymentScope,
        boolean renameat2NoReplaceQualified,
        boolean directoryFsyncCrashPersistenceQualified,
        Instant attestedAt,
        Instant validUntil) {

    public ExternallyGovernedMagnonceDeploymentAttestation {
        governanceReference = required(governanceReference, "governanceReference");
        exactNormalizedRoot = Objects.requireNonNull(exactNormalizedRoot, "exactNormalizedRoot")
                .toAbsolutePath();
        if (!exactNormalizedRoot.equals(exactNormalizedRoot.normalize())) {
            throw new IllegalArgumentException("Attested MAGNONCE root must already be normalized");
        }
        exactFileStore = Objects.requireNonNull(exactFileStore, "exactFileStore");
        exactRootFileKey = required(exactRootFileKey, "exactRootFileKey");
        actualOperatingSystem = Objects.requireNonNull(
                actualOperatingSystem, "actualOperatingSystem");
        actualNativeBoundaryIdentity = required(
                actualNativeBoundaryIdentity, "actualNativeBoundaryIdentity");
        actualMountIdentity = required(actualMountIdentity, "actualMountIdentity");
        actualStorageStackIdentity = required(
                actualStorageStackIdentity, "actualStorageStackIdentity");
        deploymentScope = Objects.requireNonNull(deploymentScope, "deploymentScope");
        attestedAt = Objects.requireNonNull(attestedAt, "attestedAt");
        validUntil = Objects.requireNonNull(validUntil, "validUntil");
        if (!attestedAt.isBefore(validUntil)) {
            throw new IllegalArgumentException("Deployment attestation validity interval is invalid");
        }
    }

    private static String required(String value, String field) {
        String present = Objects.requireNonNull(value, field).trim();
        if (present.isEmpty()) {
            throw new IllegalArgumentException(field + " is required");
        }
        return present;
    }

    /** Exact runtime file-store identity stated by the external attestation. */
    public record FileStoreIdentity(String name, String type, String description) {
        public FileStoreIdentity {
            name = required(name, "fileStore.name");
            type = required(type, "fileStore.type");
            description = required(description, "fileStore.description");
        }
    }

    /** Exact runtime operating-system identity stated by the external attestation. */
    public record OperatingSystemIdentity(String name, String version, String architecture) {
        public OperatingSystemIdentity {
            name = required(name, "operatingSystem.name");
            version = required(version, "operatingSystem.version");
            architecture = required(architecture, "operatingSystem.architecture");
        }
    }

    /** Scope supported by this bounded adapter; this is not a distributed ownership proof. */
    public enum DeploymentScope {
        HOST_LOCAL_ONE_PROCESS
    }
}
