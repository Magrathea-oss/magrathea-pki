package com.magrathea.trustengine.infrastructure.kms.nonce;

import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Objects;

/**
 * Explicit operator-supplied attestation for one externally governed Nonce Authority deployment.
 *
 * <p>This record carries governed qualification claims; constructing it does not prove native
 * rename or crash-persistence semantics.</p>
 */
public record ExternallyGovernedNonceDeploymentAttestation(
        String governanceReference,
        Path exactNormalizedRoot,
        long exactDevice,
        String exactRootFileKey,
        OperatingSystemIdentity actualOperatingSystem,
        String actualNativeBoundaryIdentity,
        LinuxMountIdentity actualMountIdentity,
        StorageStackIdentity actualStorageStackIdentity,
        DeploymentScope deploymentScope,
        boolean renameat2NoReplaceQualified,
        boolean directoryFsyncCrashPersistenceQualified,
        Instant attestedAt,
        Instant validUntil) {

    public ExternallyGovernedNonceDeploymentAttestation {
        governanceReference = required(governanceReference, "governanceReference");
        exactNormalizedRoot = Objects.requireNonNull(exactNormalizedRoot, "exactNormalizedRoot")
                .toAbsolutePath();
        if (!exactNormalizedRoot.equals(exactNormalizedRoot.normalize())) {
            throw new IllegalArgumentException(
                    "Attested Nonce Authority root must already be normalized");
        }
        exactRootFileKey = required(exactRootFileKey, "exactRootFileKey");
        actualOperatingSystem = Objects.requireNonNull(
                actualOperatingSystem, "actualOperatingSystem");
        actualNativeBoundaryIdentity = required(
                actualNativeBoundaryIdentity, "actualNativeBoundaryIdentity");
        actualMountIdentity = Objects.requireNonNull(
                actualMountIdentity, "actualMountIdentity");
        actualStorageStackIdentity = Objects.requireNonNull(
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

    /** Exact decoded Linux mountinfo entry stated by the external attestation. */
    public record LinuxMountIdentity(
            int mountId,
            int parentMountId,
            String majorMinor,
            String mountRoot,
            String mountPoint,
            String mountOptions,
            List<String> optionalFields,
            String fileSystemType,
            String mountSource,
            String superOptions) {
        public LinuxMountIdentity {
            if (mountId <= 0 || parentMountId < 0) {
                throw new IllegalArgumentException("mount IDs are invalid");
            }
            majorMinor = required(majorMinor, "mount.majorMinor");
            mountRoot = required(mountRoot, "mount.mountRoot");
            mountPoint = required(mountPoint, "mount.mountPoint");
            mountOptions = required(mountOptions, "mount.mountOptions");
            optionalFields = List.copyOf(Objects.requireNonNull(
                    optionalFields, "mount.optionalFields"));
            fileSystemType = required(fileSystemType, "mount.fileSystemType");
            mountSource = required(mountSource, "mount.mountSource");
            superOptions = required(superOptions, "mount.superOptions");
        }
    }

    /** Exact root and mount facts stated as the governed host-local storage-stack identity. */
    public record StorageStackIdentity(
            long rootDevice,
            String rootFileKey,
            LinuxMountIdentity exactMount) {
        public StorageStackIdentity {
            rootFileKey = required(rootFileKey, "storageStack.rootFileKey");
            exactMount = Objects.requireNonNull(exactMount, "storageStack.exactMount");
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
