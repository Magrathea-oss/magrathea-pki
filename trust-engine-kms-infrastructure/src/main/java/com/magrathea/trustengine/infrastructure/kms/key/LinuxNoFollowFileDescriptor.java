package com.magrathea.trustengine.infrastructure.kms.key;

import com.sun.jna.Function;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Platform;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.channels.FileChannel;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

/** Linux owner-process descriptor binding through {@code open(O_NOFOLLOW|O_CLOEXEC)} and procfs. */
public final class LinuxNoFollowFileDescriptor {
    private static final int O_RDONLY = 0;
    private static final int O_RDWR = 2;
    private static final int O_NOFOLLOW = 0x20000;
    private static final int O_CLOEXEC = 0x80000;
    private static final AtomicInteger OPEN_NATIVE_DESCRIPTORS = new AtomicInteger();
    private static final ThreadLocal<Runnable> BEFORE_OPEN_ONCE = new ThreadLocal<>();
    private static final ThreadLocal<Boolean> INVALIDATE_BEFORE_CLOSE_ONCE = new ThreadLocal<>();

    private LinuxNoFollowFileDescriptor() {
    }

    public static FileChannel open(Path suppliedPath, StandardOpenOption... requestedOptions)
            throws IOException {
        if (!Platform.isLinux()) {
            throw new IOException("Linux no-follow descriptor binding is unavailable");
        }
        Path path = exactAbsolutePath(suppliedPath);
        Set<OpenOption> javaOptions = javaOptions(requestedOptions);
        boolean writable = javaOptions.contains(StandardOpenOption.WRITE);
        Identity pathnameBefore = Identity.read(path, false);
        Runnable hook = BEFORE_OPEN_ONCE.get();
        if (hook != null) {
            BEFORE_OPEN_ONCE.remove();
            hook.run();
        }

        int descriptor;
        try {
            Native.setLastError(0);
            descriptor = NativeBoundary.OPEN.invokeInt(new Object[] {
                    encodeStrictly(path), (writable ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_CLOEXEC
            });
        } catch (LinkageError | RuntimeException failure) {
            throw new IOException("Linux no-follow descriptor open failed", failure);
        }
        if (descriptor < 0) {
            throw new IOException("Linux no-follow descriptor open failed with errno "
                    + Native.getLastError());
        }
        OPEN_NATIVE_DESCRIPTORS.incrementAndGet();

        FileChannel channel = null;
        IOException failure = null;
        try {
            Path procDescriptor = Path.of("/proc/self/fd", Integer.toString(descriptor));
            Identity descriptorBefore = Identity.read(procDescriptor, true);
            if (!pathnameBefore.equals(descriptorBefore)) {
                throw new IOException("Opened descriptor does not bind the admitted pathname identity");
            }
            channel = FileChannel.open(procDescriptor, javaOptions);
            Identity descriptorAfter = Identity.read(procDescriptor, true);
            Identity pathnameAfter = Identity.read(path, false);
            if (!descriptorBefore.equals(descriptorAfter)
                    || !pathnameBefore.equals(pathnameAfter)
                    || !descriptorBefore.equals(pathnameAfter)) {
                throw new IOException("Pathname or descriptor identity changed across bound open");
            }
            return channel;
        } catch (IOException | RuntimeException openFailure) {
            if (channel != null) {
                try {
                    channel.close();
                } catch (IOException closeFailure) {
                    openFailure.addSuppressed(closeFailure);
                }
            }
            failure = openFailure instanceof IOException io
                    ? io
                    : new IOException("Cannot establish bound Java descriptor", openFailure);
            throw failure;
        } finally {
            try {
                invalidateBeforeCloseForAcceptance(descriptor);
                closeNative(descriptor);
            } catch (IOException closeFailure) {
                if (failure != null) {
                    failure.addSuppressed(closeFailure);
                } else if (channel != null) {
                    try {
                        channel.close();
                    } catch (IOException channelCloseFailure) {
                        closeFailure.addSuppressed(channelCloseFailure);
                    }
                    throw closeFailure;
                } else {
                    throw closeFailure;
                }
            }
        }
    }

    public static Identity pathnameIdentity(Path path) throws IOException {
        return Identity.read(exactAbsolutePath(path), false);
    }

    static void runBeforeOpenOnceForAcceptance(Runnable action) {
        if (BEFORE_OPEN_ONCE.get() != null) {
            throw new IllegalStateException("A descriptor-open acceptance hook is already installed");
        }
        BEFORE_OPEN_ONCE.set(Objects.requireNonNull(action, "action"));
    }

    static int openNativeDescriptorCountForAcceptance() {
        return OPEN_NATIVE_DESCRIPTORS.get();
    }

    static void invalidateBeforeCloseOnceForAcceptance() {
        if (INVALIDATE_BEFORE_CLOSE_ONCE.get() != null) {
            throw new IllegalStateException("A descriptor-close acceptance hook is already installed");
        }
        INVALIDATE_BEFORE_CLOSE_ONCE.set(Boolean.TRUE);
    }

    private static Set<OpenOption> javaOptions(StandardOpenOption[] requested) throws IOException {
        Set<OpenOption> options = new HashSet<>();
        for (StandardOpenOption option : requested) {
            if (option != StandardOpenOption.READ && option != StandardOpenOption.WRITE) {
                throw new IOException("Bound descriptor supports existing-file read/write only");
            }
            options.add(option);
        }
        if (options.isEmpty()) {
            throw new IOException("Bound descriptor requires read or write access");
        }
        return Set.copyOf(options);
    }

    private static Path exactAbsolutePath(Path supplied) throws IOException {
        Path path = Objects.requireNonNull(supplied, "path");
        if (!path.isAbsolute() || !path.equals(path.normalize()) || path.toString().indexOf('\0') >= 0) {
            throw new IOException("Native descriptor path must be exact, absolute, and normalized");
        }
        return path;
    }

    private static byte[] encodeStrictly(Path path) throws IOException {
        Charset charset = NativeBoundary.CHARSET;
        try {
            ByteBuffer encoded = charset.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(path.toString()));
            byte[] content = new byte[encoded.remaining()];
            encoded.get(content);
            String decoded = charset.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(content))
                    .toString();
            if (!decoded.equals(path.toString())) {
                throw new IOException("Native descriptor path is not round-trippable");
            }
            byte[] terminated = new byte[content.length + 1];
            System.arraycopy(content, 0, terminated, 0, content.length);
            return terminated;
        } catch (CharacterCodingException failure) {
            throw new IOException("Native descriptor path encoding is invalid", failure);
        }
    }

    private static void invalidateBeforeCloseForAcceptance(int descriptor) throws IOException {
        if (INVALIDATE_BEFORE_CLOSE_ONCE.get() == null) {
            return;
        }
        INVALIDATE_BEFORE_CLOSE_ONCE.remove();
        try {
            Native.setLastError(0);
            if (NativeBoundary.CLOSE.invokeInt(new Object[] {descriptor}) != 0) {
                throw new IOException("Cannot install descriptor-close acceptance fault with errno "
                        + Native.getLastError());
            }
        } catch (LinkageError | RuntimeException failure) {
            throw new IOException("Cannot install descriptor-close acceptance fault", failure);
        }
    }

    private static void closeNative(int descriptor) throws IOException {
        try {
            Native.setLastError(0);
            if (NativeBoundary.CLOSE.invokeInt(new Object[] {descriptor}) != 0) {
                throw new IOException("Linux descriptor close failed with errno " + Native.getLastError());
            }
        } catch (LinkageError | RuntimeException failure) {
            throw new IOException("Linux descriptor close failed", failure);
        } finally {
            OPEN_NATIVE_DESCRIPTORS.decrementAndGet();
        }
    }

    public record Identity(
            String fileKey,
            long device,
            long inode,
            long linkCount,
            int unixMode,
            long ownerId,
            UserPrincipal owner,
            Set<PosixFilePermission> permissions,
            long size,
            boolean regularFile,
            boolean directory) {
        public Identity {
            fileKey = Objects.requireNonNull(fileKey, "fileKey");
            owner = Objects.requireNonNull(owner, "owner");
            permissions = Set.copyOf(permissions);
        }

        public ObjectIdentity objectIdentity() {
            return new ObjectIdentity(fileKey, device, inode);
        }

        private static Identity read(Path path, boolean followProcDescriptor) throws IOException {
            java.nio.file.LinkOption[] links = followProcDescriptor
                    ? new java.nio.file.LinkOption[0]
                    : new java.nio.file.LinkOption[] {java.nio.file.LinkOption.NOFOLLOW_LINKS};
            BasicFileAttributes basic = java.nio.file.Files.readAttributes(
                    path, BasicFileAttributes.class, links);
            PosixFileAttributes posix = java.nio.file.Files.readAttributes(
                    path, PosixFileAttributes.class, links);
            var unix = java.nio.file.Files.readAttributes(
                    path, "unix:dev,ino,nlink,uid,mode", links);
            if (basic.fileKey() == null) {
                throw new IOException("Descriptor object identity is unavailable");
            }
            return new Identity(
                    basic.fileKey().toString(),
                    number(unix, "dev"),
                    number(unix, "ino"),
                    number(unix, "nlink"),
                    Math.toIntExact(number(unix, "mode")),
                    number(unix, "uid"),
                    posix.owner(),
                    posix.permissions(),
                    basic.size(),
                    basic.isRegularFile(),
                    basic.isDirectory());
        }

        private static long number(java.util.Map<String, Object> values, String name)
                throws IOException {
            Object value = values.get(name);
            if (!(value instanceof Number number)) {
                throw new IOException("Descriptor " + name + " identity is unavailable");
            }
            return number.longValue();
        }
    }

    public record ObjectIdentity(String fileKey, long device, long inode) {
    }

    private static final class NativeBoundary {
        private static final NativeLibrary LIBC;
        private static final Function OPEN;
        private static final Function CLOSE;
        private static final Charset CHARSET;

        static {
            try {
                LIBC = NativeLibrary.getInstance(Platform.C_LIBRARY_NAME);
                OPEN = LIBC.getFunction("open");
                CLOSE = LIBC.getFunction("close");
                CHARSET = Charset.forName(Native.getDefaultStringEncoding());
            } catch (LinkageError | RuntimeException unavailable) {
                throw new ExceptionInInitializerError(unavailable);
            }
        }

        private NativeBoundary() {
        }
    }
}
