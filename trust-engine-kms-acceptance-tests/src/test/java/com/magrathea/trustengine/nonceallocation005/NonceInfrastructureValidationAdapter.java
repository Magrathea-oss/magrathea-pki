package com.magrathea.trustengine.nonceallocation005;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.LinuxMountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.StorageStackIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.LinuxRenameat2NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceTransitionDurability;
import com.sun.jna.LastErrorException;
import java.io.IOException;
import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.Charset;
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
import java.util.function.Supplier;

/** Acceptance bridge for package-private native, mount, and attestation validation seams. */
final class NonceInfrastructureValidationAdapter {
    private static final String BOUNDARY_TYPE =
            "com.magrathea.trustengine.infrastructure.kms.nonce."
                    + "LinuxRenameat2NonceTransitionDurability";
    private static final Class<?> NATIVE_ACCESS = loadType(BOUNDARY_TYPE + "$NativeAccess");
    private static final Constructor<?> BOUNDARY_CONSTRUCTOR = constructor(
            LinuxRenameat2NonceTransitionDurability.class,
            boolean.class, Supplier.class, Charset.class);
    private static final Constructor<?> NATIVE_RESULT_CONSTRUCTOR = constructor(
            loadType(BOUNDARY_TYPE + "$NativeRenameResult"), int.class, int.class);
    private static final Constructor<?> NATIVE_IDENTITY_CONSTRUCTOR = constructor(
            loadType(BOUNDARY_TYPE + "$NativeProviderIdentity"),
            Path.class,
            long.class,
            long.class,
            String.class,
            long.class,
            String.class,
            String.class,
            long.class,
            long.class);
    private static final Method SELECT_MOUNT = method(
            NonceStorageQualification.class,
            "selectMountIdentity",
            Path.class,
            Iterable.class);
    private static final Method MATCHES = method(
            NonceStorageQualification.class,
            "matches",
            Path.class,
            Object.class,
            long.class,
            NonceTransitionDurability.class);

    private NonceInfrastructureValidationAdapter() {
    }

    static List<String> exerciseNativeBoundary(Path root) throws Exception {
        List<String> evidence = new ArrayList<>();
        Object identity = identity(root, 0x1000L, 0x1010L);

        assertThrows(IllegalStateException.class, () -> boundary(
                false, new ScriptedNativeAccess(identity), StandardCharsets.UTF_8));
        evidence.add("native-non-linux-unavailable");

        assertThrows(IllegalStateException.class, () -> boundary(
                true,
                new SupplierFailure(new UnsatisfiedLinkError("injected libc unavailable")),
                StandardCharsets.UTF_8));
        evidence.add("native-library-unavailable-injected");

        assertThrows(IllegalStateException.class, () -> boundary(
                true,
                new SupplierFailure(new IllegalArgumentException(
                        "injected renameat2 symbol unavailable")),
                StandardCharsets.UTF_8));
        evidence.add("native-symbol-unavailable-injected");

        assertThrows(IllegalStateException.class, () -> boundary(
                true,
                new ScriptedNativeAccess(new IOException("injected dladdr unavailable")),
                StandardCharsets.UTF_8));
        evidence.add("native-dladdr-unavailable-injected");

        ScriptedNativeAccess eexist = new ScriptedNativeAccess(identity);
        eexist.result = nativeResult(-1, 17);
        assertThrows(FileAlreadyExistsException.class, () -> boundary(
                true, eexist, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        evidence.add("native-eexist-mapped");

        ScriptedNativeAccess enoent = new ScriptedNativeAccess(identity);
        enoent.result = nativeResult(-1, 2);
        assertThrows(NoSuchFileException.class, () -> boundary(
                true, enoent, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        evidence.add("native-enoent-mapped");

        ScriptedNativeAccess unknown = new ScriptedNativeAccess(identity);
        unknown.result = nativeResult(-1, 5);
        IOException unknownFailure = assertThrows(IOException.class, () -> boundary(
                true, unknown, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        assertEquals(
                "Nonce Authority native transition boundary failed", unknownFailure.getMessage());
        evidence.add("native-unknown-errno-fails-closed");

        ScriptedNativeAccess thrownErrno = new ScriptedNativeAccess(identity);
        thrownErrno.failure = new LastErrorException(17);
        assertThrows(FileAlreadyExistsException.class, () -> boundary(
                true, thrownErrno, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        evidence.add("native-thrown-errno-mapped");

        ScriptedNativeAccess unavailableCall = new ScriptedNativeAccess(identity);
        unavailableCall.failure = new IllegalStateException("injected native invocation failure");
        IOException unavailableFailure = assertThrows(IOException.class, () -> boundary(
                true, unavailableCall, StandardCharsets.UTF_8).renameNoReplace(
                        root.resolve("source"), root.resolve("target")));
        assertTrue(unavailableFailure.getCause() instanceof IllegalStateException);
        evidence.add("native-invocation-unavailable-fails-closed");

        ScriptedNativeAccess stale = new ScriptedNativeAccess(identity);
        stale.nextIdentity = identity(root, 0x1000L, 0x1020L);
        assertThrows(IllegalStateException.class, () -> boundary(
                true, stale, StandardCharsets.UTF_8).boundaryIdentity());
        evidence.add("native-provider-identity-stale");

        ScriptedNativeAccess unresolved = new ScriptedNativeAccess(identity);
        unresolved.nextResolutionFailure = new IOException("injected provider identity loss");
        assertThrows(IllegalStateException.class, () -> boundary(
                true, unresolved, StandardCharsets.UTF_8).boundaryIdentity());
        evidence.add("native-provider-identity-unresolved");

        LinuxRenameat2NonceTransitionDurability asciiBoundary = boundary(
                true, new ScriptedNativeAccess(identity), StandardCharsets.US_ASCII);
        assertThrows(IOException.class, () -> asciiBoundary.renameNoReplace(
                root.resolve("source-\u20ac"), root.resolve("target-\u20ac")));
        evidence.add("native-path-encoding-rejected");

        LinuxRenameat2NonceTransitionDurability exactPathBoundary = boundary(
                true, new ScriptedNativeAccess(identity), StandardCharsets.UTF_8);
        assertThrows(IOException.class, () -> exactPathBoundary.renameNoReplace(
                Path.of("relative-source"), Path.of("relative-target")));
        assertThrows(IOException.class, () -> exactPathBoundary.renameNoReplace(
                root.resolve("nested/../source"), root.resolve("target")));
        evidence.add("native-inexact-path-rejected");
        return evidence;
    }

    static List<String> exerciseMountQualification(Path root) throws Exception {
        List<String> evidence = new ArrayList<>();
        Path escapedMount = root.resolve("mount point");
        LinuxMountIdentity escaped = selectMount(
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

        LinuxMountIdentity componentAware = selectMount(
                Path.of("/mnt/database/key"),
                List.of(
                        "1 0 0:1 / / rw - rootfs rootfs rw",
                        "2 1 0:2 / /mnt/data rw - ext4 /dev/data rw"));
        assertEquals("/", componentAware.mountPoint());
        evidence.add("mount-component-prefix-enforced");

        LinuxMountIdentity longest = selectMount(
                Path.of("/mnt/data/nested/key"),
                List.of(
                        "1 0 0:1 / / rw - rootfs rootfs rw",
                        "2 1 0:2 / /mnt rw - ext4 /dev/mnt rw",
                        "3 2 0:3 / /mnt/data rw - ext4 /dev/data rw",
                        "4 3 0:4 / /mnt/data/nested rw - ext4 /dev/nested rw"));
        assertEquals(4, longest.mountId());
        evidence.add("mount-longest-component-match");

        assertThrows(IOException.class, () -> selectMount(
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
            assertThrows(IOException.class, () -> selectMount(Path.of("/"), List.of(line)));
        }
        evidence.add("mount-malformed-entry-rejected");

        assertThrows(IOException.class, () -> selectMount(
                Path.of("/required/path"),
                List.of("2 1 0:2 / /elsewhere rw - ext4 /dev/elsewhere rw")));
        evidence.add("mount-unavailable-rejected");
        return evidence;
    }

    static List<String> exerciseAttestationMismatches(
            Path root,
            ExternallyGovernedNonceDeploymentAttestation complete,
            NonceTransitionDurability boundary) throws Exception {
        List<String> evidence = new ArrayList<>();
        BasicFileAttributes rootAttributes = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long rootDevice = ((Number) Files.getAttribute(
                root, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(complete, boundary);

        Path otherRoot = Files.createTempDirectory(root.getParent(), "attested-other-root-")
                .toAbsolutePath().normalize();
        try {
            BasicFileAttributes otherAttributes = Files.readAttributes(
                    otherRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
            long otherDevice = ((Number) Files.getAttribute(
                    otherRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
            assertFalse(matches(
                    qualification,
                    otherRoot,
                    otherAttributes.fileKey(),
                    otherDevice,
                    boundary));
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
                mount.mountId() + 1,
                mount.parentMountId(),
                mount.majorMinor(),
                mount.mountRoot(),
                mount.mountPoint(),
                mount.mountOptions(),
                mount.optionalFields(),
                mount.fileSystemType(),
                mount.mountSource(),
                mount.superOptions());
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

        assertThrows(NullPointerException.class, () ->
                new ExternallyGovernedNonceDeploymentAttestation(
                        null,
                        complete.exactNormalizedRoot(),
                        complete.exactDevice(),
                        complete.exactRootFileKey(),
                        complete.actualOperatingSystem(),
                        complete.actualNativeBoundaryIdentity(),
                        complete.actualMountIdentity(),
                        complete.actualStorageStackIdentity(),
                        complete.deploymentScope(),
                        true,
                        true,
                        complete.attestedAt(),
                        complete.validUntil()));
        assertThrows(IllegalArgumentException.class, () ->
                new ExternallyGovernedNonceDeploymentAttestation(
                        " ",
                        complete.exactNormalizedRoot(),
                        complete.exactDevice(),
                        complete.exactRootFileKey(),
                        complete.actualOperatingSystem(),
                        complete.actualNativeBoundaryIdentity(),
                        complete.actualMountIdentity(),
                        complete.actualStorageStackIdentity(),
                        complete.deploymentScope(),
                        true,
                        true,
                        complete.attestedAt(),
                        complete.validUntil()));
        assertThrows(IllegalArgumentException.class, () ->
                withTime(complete, complete.validUntil(), complete.attestedAt()));
        evidence.add("attestation-absent-or-incomplete-input-rejected");
        return evidence;
    }

    private static LinuxRenameat2NonceTransitionDurability boundary(
            boolean linux, NativeAccessSupplier scripted, Charset charset) throws Exception {
        Supplier<Object> supplier = scripted::get;
        try {
            return (LinuxRenameat2NonceTransitionDurability) BOUNDARY_CONSTRUCTOR.newInstance(
                    linux, supplier, charset);
        } catch (InvocationTargetException failure) {
            throw rethrow(failure.getCause());
        }
    }

    private static Object identity(Path root, long base, long symbol) throws Exception {
        return instantiate(
                NATIVE_IDENTITY_CONSTRUCTOR,
                root.resolve("libc-fixture.so"),
                1L,
                2L,
                "fixture-key",
                3L,
                "0".repeat(64),
                "renameat2",
                base,
                symbol);
    }

    private static Object nativeResult(int result, int errno) throws Exception {
        return instantiate(NATIVE_RESULT_CONSTRUCTOR, result, errno);
    }

    private static LinuxMountIdentity selectMount(Path path, Iterable<String> entries)
            throws Exception {
        try {
            return (LinuxMountIdentity) SELECT_MOUNT.invoke(null, path, entries);
        } catch (InvocationTargetException failure) {
            throw rethrow(failure.getCause());
        }
    }

    private static boolean matches(
            NonceStorageQualification qualification,
            Path root,
            Object fileKey,
            long device,
            NonceTransitionDurability boundary) throws Exception {
        try {
            return (boolean) MATCHES.invoke(qualification, root, fileKey, device, boundary);
        } catch (InvocationTargetException failure) {
            throw rethrow(failure.getCause());
        }
    }

    private static void assertRejected(
            ExternallyGovernedNonceDeploymentAttestation attestation,
            NonceTransitionDurability boundary) {
        assertThrows(IllegalArgumentException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        attestation, boundary));
    }

    private static ExternallyGovernedNonceDeploymentAttestation withDevice(
            ExternallyGovernedNonceDeploymentAttestation source, long device) {
        return copy(source, source.exactNormalizedRoot(), device, source.exactRootFileKey(),
                source.actualOperatingSystem(), source.actualNativeBoundaryIdentity(),
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withFileKey(
            ExternallyGovernedNonceDeploymentAttestation source, String fileKey) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(), fileKey,
                source.actualOperatingSystem(), source.actualNativeBoundaryIdentity(),
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withOperatingSystem(
            ExternallyGovernedNonceDeploymentAttestation source,
            OperatingSystemIdentity operatingSystem) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), operatingSystem, source.actualNativeBoundaryIdentity(),
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withNativeIdentity(
            ExternallyGovernedNonceDeploymentAttestation source, String identity) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(), identity,
                source.actualMountIdentity(), source.actualStorageStackIdentity(),
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withMount(
            ExternallyGovernedNonceDeploymentAttestation source, LinuxMountIdentity mount) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), mount,
                source.actualStorageStackIdentity(), source.deploymentScope(),
                source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withStorage(
            ExternallyGovernedNonceDeploymentAttestation source, StorageStackIdentity storage) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(), storage,
                source.deploymentScope(), source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withScope(
            ExternallyGovernedNonceDeploymentAttestation source, DeploymentScope scope) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), scope,
                source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withRenameQualification(
            ExternallyGovernedNonceDeploymentAttestation source, boolean qualified) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), source.deploymentScope(), qualified,
                source.directoryFsyncCrashPersistenceQualified(), source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withFsyncQualification(
            ExternallyGovernedNonceDeploymentAttestation source, boolean qualified) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), source.deploymentScope(),
                source.renameat2NoReplaceQualified(), qualified, source.attestedAt(),
                source.validUntil());
    }

    private static ExternallyGovernedNonceDeploymentAttestation withTime(
            ExternallyGovernedNonceDeploymentAttestation source,
            Instant attestedAt,
            Instant validUntil) {
        return copy(source, source.exactNormalizedRoot(), source.exactDevice(),
                source.exactRootFileKey(), source.actualOperatingSystem(),
                source.actualNativeBoundaryIdentity(), source.actualMountIdentity(),
                source.actualStorageStackIdentity(), source.deploymentScope(),
                source.renameat2NoReplaceQualified(),
                source.directoryFsyncCrashPersistenceQualified(), attestedAt, validUntil);
    }

    private static ExternallyGovernedNonceDeploymentAttestation copy(
            ExternallyGovernedNonceDeploymentAttestation source,
            Path root,
            long device,
            String fileKey,
            OperatingSystemIdentity operatingSystem,
            String nativeIdentity,
            LinuxMountIdentity mount,
            StorageStackIdentity storage,
            DeploymentScope scope,
            boolean renameQualified,
            boolean fsyncQualified,
            Instant attestedAt,
            Instant validUntil) {
        return new ExternallyGovernedNonceDeploymentAttestation(
                source.governanceReference(),
                root,
                device,
                fileKey,
                operatingSystem,
                nativeIdentity,
                mount,
                storage,
                scope,
                renameQualified,
                fsyncQualified,
                attestedAt,
                validUntil);
    }

    private static Class<?> loadType(String name) {
        try {
            return Class.forName(name);
        } catch (ClassNotFoundException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Constructor<?> constructor(Class<?> type, Class<?>... parameters) {
        try {
            Constructor<?> constructor = type.getDeclaredConstructor(parameters);
            if (!constructor.trySetAccessible()) {
                throw new IllegalStateException(type.getName() + " constructor is inaccessible");
            }
            return constructor;
        } catch (NoSuchMethodException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Method method(Class<?> type, String name, Class<?>... parameters) {
        try {
            Method method = type.getDeclaredMethod(name, parameters);
            if (!method.trySetAccessible()) {
                throw new IllegalStateException(type.getName() + " method is inaccessible");
            }
            return method;
        } catch (NoSuchMethodException unavailable) {
            throw new ExceptionInInitializerError(unavailable);
        }
    }

    private static Object instantiate(Constructor<?> constructor, Object... arguments)
            throws Exception {
        try {
            return constructor.newInstance(arguments);
        } catch (InvocationTargetException failure) {
            throw rethrow(failure.getCause());
        }
    }

    private static Exception rethrow(Throwable failure) throws Exception {
        if (failure instanceof Exception exception) {
            return exception;
        }
        if (failure instanceof Error error) {
            throw error;
        }
        return new IllegalStateException(failure);
    }

    @FunctionalInterface
    private interface NativeAccessSupplier {
        Object get();
    }

    private static final class SupplierFailure implements NativeAccessSupplier {
        private final Throwable failure;

        private SupplierFailure(Throwable failure) {
            this.failure = failure;
        }

        @Override
        public Object get() {
            if (failure instanceof LinkageError linkage) {
                throw linkage;
            }
            if (failure instanceof RuntimeException runtime) {
                throw runtime;
            }
            throw new AssertionError(failure);
        }
    }

    private static final class ScriptedNativeAccess
            implements NativeAccessSupplier, InvocationHandler {
        private final Object identity;
        private final IOException initialResolutionFailure;
        private Object nextIdentity;
        private IOException nextResolutionFailure;
        private Object result;
        private RuntimeException failure;
        private int resolutions;

        private ScriptedNativeAccess(Object identity) throws Exception {
            this.identity = identity;
            this.initialResolutionFailure = null;
            this.result = nativeResult(0, 0);
        }

        private ScriptedNativeAccess(IOException initialResolutionFailure) throws Exception {
            this.identity = null;
            this.initialResolutionFailure = initialResolutionFailure;
            this.result = nativeResult(0, 0);
        }

        @Override
        public Object get() {
            return Proxy.newProxyInstance(
                    NATIVE_ACCESS.getClassLoader(), new Class<?>[] {NATIVE_ACCESS}, this);
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] arguments) throws Throwable {
            return switch (method.getName()) {
                case "renameNoReplace" -> renameNoReplace(arguments);
                case "resolveExactProviderIdentity" -> resolveExactProviderIdentity();
                case "toString" -> "ScriptedNativeAccess";
                case "hashCode" -> System.identityHashCode(proxy);
                case "equals" -> proxy == arguments[0];
                default -> throw new UnsupportedOperationException(method.toString());
            };
        }

        private Object renameNoReplace(Object[] arguments) {
            if (failure != null) {
                throw failure;
            }
            byte[] source = (byte[]) arguments[0];
            byte[] target = (byte[]) arguments[1];
            assertEquals(0, source[source.length - 1]);
            assertEquals(0, target[target.length - 1]);
            return result;
        }

        private Object resolveExactProviderIdentity() throws IOException {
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
