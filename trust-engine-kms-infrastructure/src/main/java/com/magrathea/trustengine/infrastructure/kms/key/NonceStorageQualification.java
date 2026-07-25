package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.LinuxMountIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.StorageStackIdentity;
import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/** Runtime binding of one external governed MAGNONCE deployment attestation. */
public final class MagnonceStorageQualification {
    private static final Path SELF_MOUNTINFO = Path.of("/proc/self/mountinfo");

    private final Path qualifiedRoot;
    private final Object qualifiedRootFileKey;
    private final long qualifiedDevice;
    private final ExternallyGovernedMagnonceDeploymentAttestation attestation;

    private MagnonceStorageQualification(
            Path qualifiedRoot,
            Object qualifiedRootFileKey,
            long qualifiedDevice,
            ExternallyGovernedMagnonceDeploymentAttestation attestation) {
        this.qualifiedRoot = qualifiedRoot;
        this.qualifiedRootFileKey = qualifiedRootFileKey;
        this.qualifiedDevice = qualifiedDevice;
        this.attestation = attestation;
    }

    /**
     * Binds an explicitly operator-supplied external governed attestation to current runtime
     * identity. This validates exact binding and freshness; the external claim, not this code,
     * qualifies rename and crash-persistence semantics.
     */
    public static MagnonceStorageQualification fromExternalGovernedAttestation(
            ExternallyGovernedMagnonceDeploymentAttestation suppliedAttestation,
            MagnonceTransitionDurability selectedBoundary) throws IOException {
        ExternallyGovernedMagnonceDeploymentAttestation attestation = Objects.requireNonNull(
                suppliedAttestation, "suppliedAttestation");
        MagnonceTransitionDurability boundary = Objects.requireNonNull(
                selectedBoundary, "selectedBoundary");
        RootSnapshot current = currentRootSnapshot(attestation.exactNormalizedRoot());
        Instant now = Instant.now();
        boolean boundaryMatches;
        try {
            boundaryMatches = attestation.actualNativeBoundaryIdentity()
                    .equals(boundary.boundaryIdentity());
        } catch (RuntimeException staleNativeProvider) {
            boundaryMatches = false;
        }
        if (attestation.exactDevice() != current.device()
                || !attestation.exactRootFileKey().equals(current.fileKey().toString())
                || !attestation.actualOperatingSystem().equals(currentOperatingSystemIdentity())
                || !boundaryMatches
                || !attestation.actualMountIdentity().equals(current.mountIdentity())
                || !attestation.actualStorageStackIdentity().equals(current.storageStackIdentity())
                || attestation.deploymentScope() != DeploymentScope.HOST_LOCAL_ONE_PROCESS
                || !attestation.renameat2NoReplaceQualified()
                || !attestation.directoryFsyncCrashPersistenceQualified()
                || !boundary.providesRenameat2NoReplace()
                || attestation.attestedAt().isAfter(now)
                || !now.isBefore(attestation.validUntil())) {
            throw new IllegalArgumentException(
                    "External governed MAGNONCE deployment attestation does not match");
        }
        return new MagnonceStorageQualification(
                attestation.exactNormalizedRoot(), current.fileKey(), current.device(), attestation);
    }

    public String governanceReference() {
        return attestation.governanceReference();
    }

    /** Reads the exact longest decoded matching Linux mountinfo entry for the supplied path. */
    public static LinuxMountIdentity currentMountIdentity(Path path) throws IOException {
        List<String> entries = new ArrayList<>();
        try (BufferedReader lines = Files.newBufferedReader(SELF_MOUNTINFO, StandardCharsets.UTF_8)) {
            for (String line; (line = lines.readLine()) != null; ) {
                entries.add(line);
            }
        }
        return selectMountIdentity(path, entries);
    }

    static LinuxMountIdentity selectMountIdentity(Path path, Iterable<String> entries)
            throws IOException {
        Path exact = Objects.requireNonNull(path, "path").toAbsolutePath().normalize();
        LinuxMountIdentity selected = null;
        int selectedDepth = -1;
        int selectedLength = -1;
        try {
            for (String line : Objects.requireNonNull(entries, "entries")) {
                LinuxMountIdentity candidate = parseMountInfo(line);
                Path mountPoint = Path.of(candidate.mountPoint()).toAbsolutePath().normalize();
                if (!exact.startsWith(mountPoint)) {
                    continue;
                }
                int depth = mountPoint.getNameCount();
                int length = candidate.mountPoint().length();
                if (depth > selectedDepth || (depth == selectedDepth && length > selectedLength)) {
                    selected = candidate;
                    selectedDepth = depth;
                    selectedLength = length;
                } else if (depth == selectedDepth && length == selectedLength
                        && !candidate.equals(selected)) {
                    throw new IOException("Linux mount identity is ambiguous");
                }
            }
        } catch (RuntimeException malformed) {
            throw new IOException("Linux mount identity is indeterminate", malformed);
        }
        if (selected == null) {
            throw new IOException("Linux mount identity is unavailable");
        }
        return selected;
    }

    /** Reads the exact root device/file identity bound to its exact Linux mountinfo entry. */
    public static StorageStackIdentity currentStorageStackIdentity(Path root) throws IOException {
        return currentRootSnapshot(root).storageStackIdentity();
    }

    private static OperatingSystemIdentity currentOperatingSystemIdentity() {
        return new OperatingSystemIdentity(
                System.getProperty("os.name"),
                System.getProperty("os.version"),
                System.getProperty("os.arch"));
    }

    boolean matches(
            Path actualRoot,
            Object rootFileKey,
            long device,
            MagnonceTransitionDurability selectedBoundary) {
        try {
            Instant now = Instant.now();
            RootSnapshot current = currentRootSnapshot(actualRoot);
            return qualifiedRoot.equals(actualRoot)
                    && qualifiedRootFileKey.equals(rootFileKey)
                    && qualifiedRootFileKey.equals(current.fileKey())
                    && qualifiedDevice == device
                    && qualifiedDevice == current.device()
                    && attestation.actualOperatingSystem().equals(currentOperatingSystemIdentity())
                    && attestation.actualNativeBoundaryIdentity()
                            .equals(selectedBoundary.boundaryIdentity())
                    && attestation.actualMountIdentity().equals(current.mountIdentity())
                    && attestation.actualStorageStackIdentity()
                            .equals(current.storageStackIdentity())
                    && selectedBoundary.providesRenameat2NoReplace()
                    && !attestation.attestedAt().isAfter(now)
                    && now.isBefore(attestation.validUntil());
        } catch (IOException | RuntimeException staleRuntimeIdentity) {
            return false;
        }
    }

    boolean matchesPath(
            Path actualPath,
            long device,
            MagnonceTransitionDurability selectedBoundary) {
        try {
            Instant now = Instant.now();
            LinuxMountIdentity mount = currentMountIdentity(actualPath);
            return qualifiedDevice == device
                    && attestation.actualMountIdentity().equals(mount)
                    && attestation.actualNativeBoundaryIdentity()
                            .equals(selectedBoundary.boundaryIdentity())
                    && selectedBoundary.providesRenameat2NoReplace()
                    && !attestation.attestedAt().isAfter(now)
                    && now.isBefore(attestation.validUntil());
        } catch (IOException | RuntimeException staleMountIdentity) {
            return false;
        }
    }

    private static RootSnapshot currentRootSnapshot(Path root) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        Object fileKey = Objects.requireNonNull(attributes.fileKey(), "rootFileKey");
        Map<String, Object> unix = Files.readAttributes(
                root, "unix:dev", LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) unix.get("dev")).longValue();
        LinuxMountIdentity mount = currentMountIdentity(root);
        if (!mount.majorMinor().equals(linuxMajorMinor(device))) {
            throw new IOException("Linux mount and root device identities disagree");
        }
        StorageStackIdentity stack = new StorageStackIdentity(
                device, fileKey.toString(), mount);
        return new RootSnapshot(fileKey, device, mount, stack);
    }

    private static LinuxMountIdentity parseMountInfo(String line) throws IOException {
        String[] fields = line.split(" ", -1);
        int separator = -1;
        for (int index = 6; index < fields.length; index++) {
            if ("-".equals(fields[index])) {
                separator = index;
                break;
            }
        }
        if (separator < 6 || separator + 3 >= fields.length) {
            throw new IOException("Linux mountinfo entry is malformed");
        }
        List<String> optional = new ArrayList<>();
        for (int index = 6; index < separator; index++) {
            optional.add(decodeMountInfo(fields[index]));
        }
        try {
            return new LinuxMountIdentity(
                    Integer.parseInt(fields[0]),
                    Integer.parseInt(fields[1]),
                    fields[2],
                    decodeMountInfo(fields[3]),
                    decodeMountInfo(fields[4]),
                    decodeMountInfo(fields[5]),
                    optional,
                    decodeMountInfo(fields[separator + 1]),
                    decodeMountInfo(fields[separator + 2]),
                    decodeMountInfo(fields[separator + 3]));
        } catch (IllegalArgumentException malformed) {
            throw new IOException("Linux mountinfo entry is malformed", malformed);
        }
    }

    private static String decodeMountInfo(String encoded) throws IOException {
        StringBuilder decoded = new StringBuilder(encoded.length());
        for (int index = 0; index < encoded.length(); index++) {
            char current = encoded.charAt(index);
            if (current != '\\') {
                decoded.append(current);
                continue;
            }
            if (index + 3 >= encoded.length()
                    || !isOctal(encoded.charAt(index + 1))
                    || !isOctal(encoded.charAt(index + 2))
                    || !isOctal(encoded.charAt(index + 3))) {
                throw new IOException("Linux mountinfo escape is malformed");
            }
            int value = (encoded.charAt(index + 1) - '0') * 64
                    + (encoded.charAt(index + 2) - '0') * 8
                    + encoded.charAt(index + 3) - '0';
            decoded.append((char) value);
            index += 3;
        }
        return decoded.toString();
    }

    private static boolean isOctal(char value) {
        return value >= '0' && value <= '7';
    }

    private static String linuxMajorMinor(long device) {
        long major = ((device >>> 8) & 0xfffL) | ((device >>> 32) & 0xfffff000L);
        long minor = (device & 0xffL) | ((device >>> 12) & 0xffffff00L);
        return major + ":" + minor;
    }

    private record RootSnapshot(
            Object fileKey,
            long device,
            LinuxMountIdentity mountIdentity,
            StorageStackIdentity storageStackIdentity) {
    }
}
