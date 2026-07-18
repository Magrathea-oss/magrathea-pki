package com.magrathea.trustengine.infrastructure.kms.key;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.LinuxMountIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.StorageStackIdentity;
import com.sun.jna.LastErrorException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

/** Test-only Cucumber probe access for package-local MAGNONCE infrastructure seams. */
public final class MagnonceInfrastructureAcceptanceProbe {
    private MagnonceInfrastructureAcceptanceProbe() {
    }

    public static List<String> exerciseNativeBoundary(Path root) throws Exception {
        List<String> evidence = new ArrayList<>();
        LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity identity =
                identity(root, 0x1000L, 0x1010L);

        assertThrows(IllegalStateException.class, () -> boundary(
                false, () -> new ScriptedNativeAccess(identity), StandardCharsets.UTF_8));
        evidence.add("native-non-linux-unavailable");

        assertThrows(IllegalStateException.class, () -> boundary(
                true, unavailable(new UnsatisfiedLinkError("injected libc unavailable")),
                StandardCharsets.UTF_8));
        evidence.add("native-library-unavailable-injected");

        assertThrows(IllegalStateException.class, () -> boundary(
                true, unavailable(new IllegalArgumentException("injected renameat2 symbol unavailable")),
                StandardCharsets.UTF_8));
        evidence.add("native-symbol-unavailable-injected");

        assertThrows(IllegalStateException.class, () -> boundary(
                true,
                () -> new ScriptedNativeAccess(new IOException("injected dladdr unavailable")),
                StandardCharsets.UTF_8));
        evidence.add("native-dladdr-unavailable-injected");

        ScriptedNativeAccess eexist = new ScriptedNativeAccess(identity);
        eexist.result = new LinuxRenameat2MagnonceTransitionDurability.NativeRenameResult(-1, 17);
        assertThrows(FileAlreadyExistsException.class, () -> boundary(
                true, () -> eexist, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        evidence.add("native-eexist-mapped");

        ScriptedNativeAccess enoent = new ScriptedNativeAccess(identity);
        enoent.result = new LinuxRenameat2MagnonceTransitionDurability.NativeRenameResult(-1, 2);
        assertThrows(NoSuchFileException.class, () -> boundary(
                true, () -> enoent, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        evidence.add("native-enoent-mapped");

        ScriptedNativeAccess unknown = new ScriptedNativeAccess(identity);
        unknown.result = new LinuxRenameat2MagnonceTransitionDurability.NativeRenameResult(-1, 5);
        IOException unknownFailure = assertThrows(IOException.class, () -> boundary(
                true, () -> unknown, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        assertEquals("MAGNONCE native transition boundary failed", unknownFailure.getMessage());
        evidence.add("native-unknown-errno-fails-closed");

        ScriptedNativeAccess thrownErrno = new ScriptedNativeAccess(identity);
        thrownErrno.failure = new LastErrorException(17);
        assertThrows(FileAlreadyExistsException.class, () -> boundary(
                true, () -> thrownErrno, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        evidence.add("native-thrown-errno-mapped");

        ScriptedNativeAccess unavailableCall = new ScriptedNativeAccess(identity);
        unavailableCall.failure = new IllegalStateException("injected native invocation failure");
        IOException unavailableFailure = assertThrows(IOException.class, () -> boundary(
                true, () -> unavailableCall, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        assertTrue(unavailableFailure.getCause() instanceof IllegalStateException);
        evidence.add("native-invocation-unavailable-fails-closed");

        ScriptedNativeAccess stale = new ScriptedNativeAccess(identity);
        stale.nextIdentity = identity(root, 0x1000L, 0x1020L);
        assertThrows(IllegalStateException.class, () -> boundary(
                true, () -> stale, StandardCharsets.UTF_8).boundaryIdentity());
        evidence.add("native-provider-identity-stale");

        ScriptedNativeAccess unresolved = new ScriptedNativeAccess(identity);
        unresolved.nextResolutionFailure = new IOException("injected provider identity loss");
        assertThrows(IllegalStateException.class, () -> boundary(
                true, () -> unresolved, StandardCharsets.UTF_8).boundaryIdentity());
        evidence.add("native-provider-identity-unresolved");

        LinuxRenameat2MagnonceTransitionDurability asciiBoundary = boundary(
                true, () -> new ScriptedNativeAccess(identity), StandardCharsets.US_ASCII);
        assertThrows(IOException.class, () -> asciiBoundary.renameNoReplace(
                root.resolve("source-\u20ac"), root.resolve("target-\u20ac")));
        evidence.add("native-path-encoding-rejected");

        LinuxRenameat2MagnonceTransitionDurability exactPathBoundary = boundary(
                true, () -> new ScriptedNativeAccess(identity), StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> exactPathBoundary.renameNoReplace(
                Path.of("relative-source"), Path.of("relative-target")));
        assertThrows(IOException.class, () -> exactPathBoundary.renameNoReplace(
                root.resolve("nested/../source"), root.resolve("target")));
        evidence.add("native-inexact-path-rejected");
        return evidence;
    }

    public static List<String> exerciseMountQualification(Path root) throws Exception {
        List<String> evidence = new ArrayList<>();
        Path escapedMount = root.resolve("mount point");
        LinuxMountIdentity escaped = MagnonceStorageQualification.selectMountIdentity(
                escapedMount.resolve("child"),
                List.of("41 20 0:1 /root\\040with\\011tab "
                        + escapedMount.toString().replace(" ", "\\040")
                        + " rw\\054nosuid shared:7 - ext4 /dev/disk\\040name rw\\134flag"));
        assertEquals("/root with\ttab", escaped.mountRoot());
        assertEquals(escapedMount.toString(), escaped.mountPoint());
        assertEquals("rw,nosuid", escaped.mountOptions());
        assertEquals(List.of("shared:7"), escaped.optionalFields());
        assertEquals("/dev/disk name", escaped.mountSource());
        assertEquals("rw\\flag", escaped.superOptions());
        evidence.add("mount-escaped-fields-decoded");

        LinuxMountIdentity componentAware = MagnonceStorageQualification.selectMountIdentity(
                Path.of("/mnt/database/key"),
                List.of(
                        "1 0 0:1 / / rw - rootfs rootfs rw",
                        "2 1 0:2 / /mnt/data rw - ext4 /dev/data rw"));
        assertEquals("/", componentAware.mountPoint());
        evidence.add("mount-component-prefix-enforced");

        LinuxMountIdentity longest = MagnonceStorageQualification.selectMountIdentity(
                Path.of("/mnt/data/nested/key"),
                List.of(
                        "1 0 0:1 / / rw - rootfs rootfs rw",
                        "2 1 0:2 / /mnt rw - ext4 /dev/mnt rw",
                        "3 2 0:3 / /mnt/data rw - ext4 /dev/data rw",
                        "4 3 0:4 / /mnt/data/nested rw - ext4 /dev/nested rw"));
        assertEquals(4, longest.mountId());
        evidence.add("mount-longest-component-match");

        assertThrows(IOException.class, () -> MagnonceStorageQualification.selectMountIdentity(
                Path.of("/mnt/data/key"),
                List.of(
                        "3 1 0:3 / /mnt/data rw - ext4 /dev/a rw",
                        "4 1 0:4 / /mnt/data rw - ext4 /dev/b rw")));
        evidence.add("mount-equally-specific-tie-rejected");

        List<String> malformed = List.of(
                "",
                "1 0 0:1 / / rw ext4 /dev/root rw",
                "1 0 0:1 / / rw - ext4 /dev/root",
                "x 0 0:1 / / rw - ext4 /dev/root rw",
                "1 y 0:1 / / rw - ext4 /dev/root rw",
                "1 0 0:1 / /mnt\\08bad rw - ext4 /dev/root rw",
                "1 0 0:1 / /mnt\\0 rw - ext4 /dev/root rw",
                "1  0 0:1 / / rw - ext4 /dev/root rw");
        for (String line : malformed) {
            assertThrows(IOException.class, () ->
                    MagnonceStorageQualification.selectMountIdentity(Path.of("/"), List.of(line)));
        }
        evidence.add("mount-malformed-entry-rejected");

        assertThrows(IOException.class, () -> MagnonceStorageQualification.selectMountIdentity(
                Path.of("/required/path"),
                List.of("2 1 0:2 / /elsewhere rw - ext4 /dev/elsewhere rw")));
        evidence.add("mount-unavailable-rejected");
        return evidence;
    }

    public static List<String> exerciseAttestationMismatches(
            Path root,
            ExternallyGovernedMagnonceDeploymentAttestation complete,
            MagnonceTransitionDurability boundary) throws Exception {
        List<String> evidence = new ArrayList<>();
        BasicFileAttributes rootAttributes = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long rootDevice = ((Number) Files.getAttribute(
                root, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        MagnonceStorageQualification qualification =
                MagnonceStorageQualification.fromExternalGovernedAttestation(complete, boundary);

        Path otherRoot = Files.createTempDirectory(root.getParent(), "attested-other-root-")
                .toAbsolutePath().normalize();
        try {
            BasicFileAttributes otherAttributes = Files.readAttributes(
                    otherRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            long otherDevice = ((Number) Files.getAttribute(
                    otherRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
            assertFalse(qualification.matches(
                    otherRoot, otherAttributes.fileKey(), otherDevice, boundary));
        } finally {
            Files.deleteIfExists(otherRoot);
        }
        evidence.add("attestation-root-mismatch");

        assertRejected(withDevice(complete, rootDevice + 1L), boundary);
        evidence.add("attestation-device-mismatch");
        assertRejected(withFileKey(complete, rootAttributes.fileKey() + ":stale"), boundary);
        evidence.add("attestation-file-key-mismatch");
        assertRejected(withOperatingSystem(complete, new OperatingSystemIdentity(
                complete.actualOperatingSystem().name() + "-stale",
                complete.actualOperatingSystem().version(),
                complete.actualOperatingSystem().architecture())), boundary);
        evidence.add("attestation-os-mismatch");
        assertRejected(withNativeIdentity(
                complete, complete.actualNativeBoundaryIdentity() + ":stale"), boundary);
        evidence.add("attestation-native-mismatch");

        LinuxMountIdentity mount = complete.actualMountIdentity();
        LinuxMountIdentity otherMount = new LinuxMountIdentity(
                mount.mountId() + 1, mount.parentMountId(), mount.majorMinor(), mount.mountRoot(),
                mount.mountPoint(), mount.mountOptions(), mount.optionalFields(),
                mount.fileSystemType(), mount.mountSource(), mount.superOptions());
        assertRejected(withMount(complete, otherMount), boundary);
        evidence.add("attestation-mount-mismatch");

        StorageStackIdentity stack = complete.actualStorageStackIdentity();
        assertRejected(withStorage(complete, new StorageStackIdentity(
                stack.rootDevice(), stack.rootFileKey() + ":stale", stack.exactMount())), boundary);
        evidence.add("attestation-storage-mismatch");

        assertThrows(NullPointerException.class, () -> withScope(complete, null));
        evidence.add("attestation-scope-absent");
        assertRejected(withRenameQualification(complete, false), boundary);
        evidence.add("attestation-rename-qualification-absent");
        assertRejected(withFsyncQualification(complete, false), boundary);
        evidence.add("attestation-fsync-qualification-absent");

        Instant future = Instant.now().plusSeconds(3_600);
        assertRejected(withTime(complete, future, future.plusSeconds(60)), boundary);
        evidence.add("attestation-not-yet-valid");
        assertRejected(withTime(complete, Instant.EPOCH, Instant.EPOCH.plusSeconds(1)), boundary);
        evidence.add("attestation-expired");

        assertThrows(NullPointerException.class, () -> new ExternallyGovernedMagnonceDeploymentAttestation(
                null, complete.exactNormalizedRoot(), complete.exactDevice(),
                complete.exactRootFileKey(), complete.actualOperatingSystem(),
                complete.actualNativeBoundaryIdentity(), complete.actualMountIdentity(),
                complete.actualStorageStackIdentity(), complete.deploymentScope(), true, true,
                complete.attestedAt(), complete.validUntil()));
        assertThrows(IllegalArgumentException.class, () -> new ExternallyGovernedMagnonceDeploymentAttestation(
                " ", complete.exactNormalizedRoot(), complete.exactDevice(),
                complete.exactRootFileKey(), complete.actualOperatingSystem(),
                complete.actualNativeBoundaryIdentity(), complete.actualMountIdentity(),
                complete.actualStorageStackIdentity(), complete.deploymentScope(), true, true,
                complete.attestedAt(), complete.validUntil()));
        assertThrows(IllegalArgumentException.class, () -> withTime(
                complete, complete.validUntil(), complete.attestedAt()));
        evidence.add("attestation-absent-or-incomplete-input-rejected");
        return evidence;
    }

    private static LinuxRenameat2MagnonceTransitionDurability boundary(
            boolean linux,
            Supplier<LinuxRenameat2MagnonceTransitionDurability.NativeAccess> supplier,
            java.nio.charset.Charset charset) {
        return new LinuxRenameat2MagnonceTransitionDurability(linux, supplier, charset);
    }

    private static Supplier<LinuxRenameat2MagnonceTransitionDurability.NativeAccess> unavailable(
            Throwable failure) {
        return () -> {
            if (failure instanceof LinkageError linkage) {
                throw linkage;
            }
            if (failure instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new AssertionError(failure);
        };
    }

    private static LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity identity(
            Path root, long base, long symbol) {
        return new LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity(
                root.resolve("libc-fixture.so"), 1L, 2L, "fixture-key", 3L,
                "0".repeat(64), "renameat2", base, symbol);
    }

    private static void assertRejected(
            ExternallyGovernedMagnonceDeploymentAttestation attestation,
            MagnonceTransitionDurability boundary) {
        assertThrows(IllegalArgumentException.class, () ->
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        attestation, boundary));
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withDevice(
            ExternallyGovernedMagnonceDeploymentAttestation source, long device) {
        return copy(source, source.exactNormalizedRoot(), device, source.exactRootFileKey(),
                source.actualOperatingSystem(), source.actualNativeBoundaryIdentity(),
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withFileKey(
            ExternallyGovernedMagnonceDeploymentAttestation source, String fileKey) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(), fileKey,
                source.actualOperatingSystem(), source.actualNativeBoundaryIdentity(),
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withOperatingSystem(
            ExternallyGovernedMagnonceDeploymentAttestation source,
            OperatingSystemIdentity operatingSystem) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), operatingSystem, source.actualNativeBoundaryIdentity(),
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withNativeIdentity(
            ExternallyGovernedMagnonceDeploymentAttestation source, String identity) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(), identity,
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withMount(
            ExternallyGovernedMagnonceDeploymentAttestation source, LinuxMountIdentity mount) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), mount, source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withStorage(
            ExternallyGovernedMagnonceDeploymentAttestation source, StorageStackIdentity storage) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(), storage,
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withScope(
            ExternallyGovernedMagnonceDeploymentAttestation source,
            ExternallyGovernedMagnonceDeploymentAttestation.DeploymentScope scope) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), scope,
                source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withRenameQualification(
            ExternallyGovernedMagnonceDeploymentAttestation source, boolean qualified) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), source.deploymentScope(), qualified,
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withFsyncQualification(
            ExternallyGovernedMagnonceDeploymentAttestation source, boolean qualified) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), source.deploymentScope(),
                source.renameat2NoReplaceQualified(), qualified, source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation withTime(
            ExternallyGovernedMagnonceDeploymentAttestation source,
            Instant attestedAt,
            Instant validUntil) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), source.deploymentScope(),
                source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), attestedAt, validUntil);
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation copy(
            ExternallyGovernedMagnonceDeploymentAttestation source,
            Path root,
            long device,
            String fileKey,
            OperatingSystemIdentity operatingSystem,
            String nativeIdentity,
            LinuxMountIdentity mount,
            StorageStackIdentity storage,
            ExternallyGovernedMagnonceDeploymentAttestation.DeploymentScope scope,
            boolean renameQualified,
            boolean fsyncQualified,
            Instant attestedAt,
            Instant validUntil) {
        return new ExternallyGovernedMagnonceDeploymentAttestation(
                source.governanceReference(), root, device, fileKey, operatingSystem,
                nativeIdentity, mount, storage, scope, renameQualified, fsyncQualified,
                attestedAt, validUntil);
    }

    private static final class ScriptedNativeAccess
            implements LinuxRenameat2MagnonceTransitionDurability.NativeAccess {
        private final LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity identity;
        private final IOException initialResolutionFailure;
        private LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity nextIdentity;
        private IOException nextResolutionFailure;
        private LinuxRenameat2MagnonceTransitionDurability.NativeRenameResult result =
                new LinuxRenameat2MagnonceTransitionDurability.NativeRenameResult(0, 0);
        private RuntimeException failure;
        private int resolutions;

        private ScriptedNativeAccess(
                LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity identity) {
            this.identity = identity;
            this.initialResolutionFailure = null;
        }

        private ScriptedNativeAccess(IOException initialResolutionFailure) {
            this.identity = null;
            this.initialResolutionFailure = initialResolutionFailure;
        }

        @Override
        public LinuxRenameat2MagnonceTransitionDurability.NativeRenameResult renameNoReplace(
                byte[] source, byte[] target) {
            if (failure != null) {
                throw failure;
            }
            assertEquals(0, source[source.length - 1]);
            assertEquals(0, target[target.length - 1]);
            return result;
        }

        @Override
        public LinuxRenameat2MagnonceTransitionDurability.NativeProviderIdentity
                resolveExactProviderIdentity() throws IOException {
            if (resolutions++ == 0) {
                if (initialResolutionFailure != null) {
                    throw initialResolutionFailure;
                }
                return identity;
            }
            if (nextResolutionFailure != null) {
                throw nextResolutionFailure;
            }
            return nextIdentity == null ? identity : nextIdentity;
        }
    }
}
