package com.magrathea.trustengine.infrastructure.kms.key;

import com.sun.jna.Function;
import com.sun.jna.LastErrorException;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Platform;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Objects;
import java.util.Set;

/**
 * Linux libc {@code renameat2(RENAME_NOREPLACE)} transition boundary for MAGNONCE.
 *
 * <p>Selection fails closed when Linux, libc, the symbol, or strict native path encoding is
 * unavailable. External governed deployment attestation remains mandatory; successful loading
 * is not qualification evidence.</p>
 */
public final class LinuxRenameat2MagnonceTransitionDurability
        implements MagnonceTransitionDurability {
    private static final int AT_FDCWD = -100;
    private static final int RENAME_NOREPLACE = 1;
    private static final int ENOENT = 2;
    private static final int EEXIST = 17;

    private final FileChannelMagnonceTransitionDurability fileDurability =
            new FileChannelMagnonceTransitionDurability();
    private final NativeLibrary libc;
    private final Function renameat2;
    private final Charset nativeCharset;
    private final String boundaryIdentity;

    public LinuxRenameat2MagnonceTransitionDurability() {
        if (!Platform.isLinux()) {
            throw new IllegalStateException("Linux renameat2 boundary is unavailable");
        }
        try {
            libc = NativeLibrary.getInstance(Platform.C_LIBRARY_NAME);
            renameat2 = libc.getFunction("renameat2");
            nativeCharset = Charset.forName(Native.getDefaultStringEncoding());
            boundaryIdentity = boundaryIdentity(libc, nativeCharset);
        } catch (LinkageError | RuntimeException unavailable) {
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
        try {
            Native.setLastError(0);
            result = renameat2.invokeInt(new Object[] {
                    AT_FDCWD, encodedSource, AT_FDCWD, encodedTarget, RENAME_NOREPLACE
            });
        } catch (LastErrorException nativeFailure) {
            throw mappedFailure(source, target, nativeFailure.getErrorCode());
        } catch (LinkageError | RuntimeException unavailable) {
            throw new IOException("MAGNONCE native transition boundary failed", unavailable);
        }
        if (result != 0) {
            throw mappedFailure(source, target, Native.getLastError());
        }
    }

    @Override
    public void forceDirectory(Path directory) throws IOException {
        fileDurability.forceDirectory(directory);
    }

    @Override
    public String boundaryIdentity() {
        return boundaryIdentity;
    }

    @Override
    public boolean providesRenameat2NoReplace() {
        return true;
    }

    private Path exactAbsolutePath(Path supplied) throws IOException {
        Path path = Objects.requireNonNull(supplied, "path");
        if (!path.isAbsolute() || !path.equals(path.normalize())) {
            throw new IOException("MAGNONCE native path must be exact, absolute, and normalized");
        }
        return path;
    }

    private byte[] encodeStrictly(Path path) throws IOException {
        String value = path.toString();
        if (value.indexOf('\0') >= 0) {
            throw new IOException("MAGNONCE native path encoding is invalid");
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
                throw new IOException("MAGNONCE native path encoding is not round-trippable");
            }
            byte[] terminated = new byte[content.length + 1];
            System.arraycopy(content, 0, terminated, 0, content.length);
            return terminated;
        } catch (CharacterCodingException invalidEncoding) {
            throw new IOException("MAGNONCE native path encoding is invalid", invalidEncoding);
        }
    }

    private static IOException mappedFailure(Path source, Path target, int errno) {
        return switch (errno) {
            case ENOENT -> new NoSuchFileException(source.toString());
            case EEXIST -> new FileAlreadyExistsException(target.toString());
            default -> new IOException("MAGNONCE native transition boundary failed");
        };
    }

    private static String boundaryIdentity(NativeLibrary library, Charset charset) {
        File file = library.getFile();
        String libraryIdentity = file == null
                ? library.getName()
                : file.getAbsoluteFile().toPath().normalize().toString();
        String jnaVersion = Native.class.getPackage().getImplementationVersion();
        if (jnaVersion == null || jnaVersion.isBlank()) {
            jnaVersion = "unreported";
        }
        return "JNA/" + jnaVersion + ":" + libraryIdentity
                + ":renameat2(RENAME_NOREPLACE):" + charset.name();
    }
}
