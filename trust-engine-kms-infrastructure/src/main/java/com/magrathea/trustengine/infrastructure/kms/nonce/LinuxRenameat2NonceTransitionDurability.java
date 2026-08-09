package com.magrathea.trustengine.infrastructure.kms.nonce;

import com.sun.jna.Function;
import com.sun.jna.LastErrorException;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Platform;
import com.sun.jna.Pointer;
import com.sun.jna.Structure;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Linux libc {@code renameat2(RENAME_NOREPLACE)} transition boundary for Nonce Authority v1.
 *
 * <p>Selection fails closed when Linux, libc, the symbol, or strict native path encoding is
 * unavailable. External governed deployment attestation remains mandatory; successful loading
 * is not qualification evidence.</p>
 */
public final class LinuxRenameat2NonceTransitionDurability
        implements NonceTransitionDurability {
    private static final int AT_FDCWD = -100;
    private static final int RENAME_NOREPLACE = 1;
    private static final int ENOENT = 2;
    private static final int EEXIST = 17;

    private final FileChannelNonceTransitionDurability fileDurability =
            new FileChannelNonceTransitionDurability();
    private final NativeLibrary libc;
    private final Function renameat2;
    private final Function dladdr;
    private final Charset nativeCharset;
    private final NativeProviderIdentity loadedProviderIdentity;
    private final NativeAccess injectedNativeAccess;

    public LinuxRenameat2NonceTransitionDurability() {
        if (!Platform.isLinux()) {
            throw new IllegalStateException("Linux renameat2 boundary is unavailable");
        }
        try {
            libc = NativeLibrary.getInstance(Platform.C_LIBRARY_NAME);
            renameat2 = libc.getFunction("renameat2");
            dladdr = libc.getFunction("dladdr");
            nativeCharset = Charset.forName(Native.getDefaultStringEncoding());
            injectedNativeAccess = null;
            loadedProviderIdentity = resolveExactProviderIdentity();
        } catch (IOException | LinkageError | RuntimeException unavailable) {
            throw new IllegalStateException("Linux renameat2 boundary is unavailable", unavailable);
        }
    }

    LinuxRenameat2NonceTransitionDurability(
            boolean linux,
            Supplier<NativeAccess> nativeAccessSupplier,
            Charset selectedNativeCharset) {
        if (!linux) {
            throw new IllegalStateException("Linux renameat2 boundary is unavailable");
        }
        try {
            libc = null;
            renameat2 = null;
            dladdr = null;
            nativeCharset = Objects.requireNonNull(selectedNativeCharset, "selectedNativeCharset");
            injectedNativeAccess = Objects.requireNonNull(
                    nativeAccessSupplier, "nativeAccessSupplier").get();
            loadedProviderIdentity = resolveExactProviderIdentity();
        } catch (IOException | LinkageError | RuntimeException unavailable) {
            throw new IllegalStateException("Linux renameat2 boundary is unavailable", unavailable);
        }
    }

    @Override
    public void writeAndForce(
            Path path, byte[] bytes, Set<PosixFilePermission> permissions) throws IOException {
        fileDurability.writeAndForce(path, bytes, permissions);
    }

    @Override
    public void renameNoReplace(Path observedSource, Path absentTarget) throws IOException {
        Path source = exactAbsolutePath(observedSource);
        Path target = exactAbsolutePath(absentTarget);
        if (source.equals(target)
                || source.getParent() == null
                || !source.getParent().equals(target.getParent())) {
            throw new AtomicMoveNotSupportedException(
                    source.toString(), target.toString(), "same-directory transition required");
        }
        byte[] encodedSource = encodeStrictly(source);
        byte[] encodedTarget = encodeStrictly(target);
        int result;
        int errno;
        try {
            if (injectedNativeAccess != null) {
                NativeRenameResult attempt =
                        injectedNativeAccess.renameNoReplace(encodedSource, encodedTarget);
                result = attempt.result();
                errno = attempt.errno();
            } else {
                Native.setLastError(0);
                result = renameat2.invokeInt(new Object[] {
                        AT_FDCWD, encodedSource, AT_FDCWD, encodedTarget, RENAME_NOREPLACE
                });
                errno = Native.getLastError();
            }
        } catch (LastErrorException nativeFailure) {
            throw mappedFailure(source, target, nativeFailure.getErrorCode());
        } catch (LinkageError | RuntimeException unavailable) {
            throw new IOException(
                    "Nonce Authority native transition boundary failed", unavailable);
        }
        if (result != 0) {
            throw mappedFailure(source, target, errno);
        }
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        fileDurability.forceDirectory(directory);
    }

    @Override
    public String boundaryIdentity() {
        try {
            NativeProviderIdentity current = resolveExactProviderIdentity();
            if (!loadedProviderIdentity.equals(current)) {
                throw new IllegalStateException("Linux renameat2 provider identity is stale");
            }
            String jnaVersion = Native.class.getPackage().getImplementationVersion();
            if (jnaVersion == null || jnaVersion.isBlank()) {
                jnaVersion = "unreported";
            }
            return "JNA/" + jnaVersion + ":" + current
                    + ":renameat2(RENAME_NOREPLACE):" + nativeCharset.name();
        } catch (IOException unresolved) {
            throw new IllegalStateException(
                    "Linux renameat2 provider identity cannot be revalidated", unresolved);
        }
    }

    @Override
    public boolean providesRenameat2NoReplace() {
        return true;
    }

    private Path exactAbsolutePath(Path supplied) throws IOException {
        Path path = Objects.requireNonNull(supplied, "path");
        if (!path.isAbsolute() || !path.equals(path.normalize())) {
            throw new IOException(
                    "Nonce Authority native path must be exact, absolute, and normalized");
        }
        return path;
    }

    private byte[] encodeStrictly(Path path) throws IOException {
        String value = path.toString();
        if (value.indexOf('\0') >= 0) {
            throw new IOException("Nonce Authority native path encoding is invalid");
        }
        try {
            ByteBuffer encoded = nativeCharset.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            byte[] content = new byte[encoded.remaining()];
            encoded.get(content);
            String decoded = nativeCharset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(content))
                    .toString();
            if (!decoded.equals(value)) {
                throw new IOException(
                        "Nonce Authority native path encoding is not round-trippable");
            }
            byte[] terminated = new byte[content.length + 1];
            System.arraycopy(content, 0, terminated, 0, content.length);
            return terminated;
        } catch (CharacterCodingException invalidEncoding) {
            throw new IOException(
                    "Nonce Authority native path encoding is invalid", invalidEncoding);
        }
    }

    private static IOException mappedFailure(Path source, Path target, int errno) {
        return switch (errno) {
            case ENOENT -> new NoSuchFileException(source.toString());
            case EEXIST -> new FileAlreadyExistsException(target.toString());
            default -> new IOException("Nonce Authority native transition boundary failed");
        };
    }

    private NativeProviderIdentity resolveExactProviderIdentity() throws IOException {
        if (injectedNativeAccess != null) {
            return Objects.requireNonNull(
                    injectedNativeAccess.resolveExactProviderIdentity(),
                    "resolvedNativeProviderIdentity");
        }
        DlInfo info = new DlInfo();
        int resolved;
        try {
            resolved = dladdr.invokeInt(new Object[] {renameat2, info.getPointer()});
            info.read();
        } catch (LinkageError | RuntimeException failure) {
            throw new IOException("Linux renameat2 provider cannot be resolved", failure);
        }
        if (resolved == 0 || info.libraryPath == null || info.symbolName == null
                || info.libraryBase == null || info.symbolAddress == null) {
            throw new IOException("Linux renameat2 provider cannot be resolved exactly");
        }
        String symbolName = info.symbolName.getString(0, nativeCharset.name());
        if (!"renameat2".equals(symbolName)
                || Pointer.nativeValue(info.symbolAddress) != Pointer.nativeValue(renameat2)) {
            throw new IOException("Linux renameat2 symbol identity is indeterminate");
        }
        Path canonicalLibrary = Path.of(info.libraryPath.getString(0, nativeCharset.name()))
                .toRealPath();
        BasicFileAttributes basic = java.nio.file.Files.readAttributes(
                canonicalLibrary, BasicFileAttributes.class);
        Object fileKey = Objects.requireNonNull(basic.fileKey(), "nativeProviderFileKey");
        Map<String, Object> unix = java.nio.file.Files.readAttributes(
                canonicalLibrary, "unix:dev,ino");
        return new NativeProviderIdentity(
                canonicalLibrary,
                ((Number) unix.get("dev")).longValue(),
                ((Number) unix.get("ino")).longValue(),
                fileKey.toString(),
                basic.size(),
                sha256(canonicalLibrary),
                symbolName,
                Pointer.nativeValue(info.libraryBase),
                Pointer.nativeValue(info.symbolAddress));
    }

    private static String sha256(Path path) throws IOException {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            try (InputStream input = java.nio.file.Files.newInputStream(path)) {
                byte[] buffer = new byte[16_384];
                for (int read; (read = input.read(buffer)) >= 0; ) {
                    if (read > 0) {
                        digest.update(buffer, 0, read);
                    }
                }
            }
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IOException("SHA-256 is unavailable", unavailable);
        }
    }

    @Structure.FieldOrder({"libraryPath", "libraryBase", "symbolName", "symbolAddress"})
    public static final class DlInfo extends Structure {
        public Pointer libraryPath;
        public Pointer libraryBase;
        public Pointer symbolName;
        public Pointer symbolAddress;
    }

    interface NativeAccess {
        NativeRenameResult renameNoReplace(byte[] source, byte[] target);

        NativeProviderIdentity resolveExactProviderIdentity() throws IOException;
    }

    record NativeRenameResult(int result, int errno) {
    }

    record NativeProviderIdentity(
            Path canonicalLibraryPath,
            long device,
            long inode,
            String fileKey,
            long size,
            String sha256,
            String symbolName,
            long libraryBaseAddress,
            long symbolAddress) {
    }
}
