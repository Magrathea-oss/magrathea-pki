package com.magrathea.trustengine.infrastructure.kms.key;

import com.magrathea.trustengine.application.kms.key.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.key.MagnonceAuthorityPort;
import com.magrathea.trustengine.application.kms.key.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename.State;
import com.magrathea.trustengine.kms.encryption.MagnonceDirectoryBasename;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * One-process restricted-local MAGNONCE v1 same-source rename authority.
 *
 * <p>The adapter keeps no reservation history and never repairs, rolls back, replaces, or
 * truncates evidence. Transitions delegate to a qualified Linux libc
 * {@code renameat2(RENAME_NOREPLACE)} boundary under the contract that exactly one KMS process
 * owns the owner-only tree.</p>
 *
 * <p>Traceability: REQ-KMS-ENCRYPTION-005, ADR-0013; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalMagnonceAuthorityAdapter implements MagnonceAuthorityPort {
    private static final long TERMINAL_COUNTER = 4_294_967_296L;
    private static final int MAX_AUTHORITY_BYTES = 314;
    private static final Set<PosixFilePermission> DIRECTORY_PERMISSIONS =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_PERMISSIONS =
            PosixFilePermissions.fromString("rw-------");
    private static final byte[] LEGACY_PATH_DOMAIN = new byte[0];
    private static final Map<Path, ReentrantLock> PROCESS_TRANSITION_LOCKS =
            new ConcurrentHashMap<>();

    private final Path root;
    private final KmsOsAccountIdentity kmsAccountIdentity;
    private final MagnonceTransitionDurability durability;
    private final MagnonceStorageQualification storageQualification;
    private final Supplier<UUID> tokens;
    private final int maxStaleRetries;
    private final Map<Path, Boolean> uncertainAuthorities = new ConcurrentHashMap<>();

    public RestrictedLocalMagnonceAuthorityAdapter(
            Path root,
            KmsOsAccountIdentity kmsAccountIdentity,
            MagnonceTransitionDurability durability,
            MagnonceStorageQualification storageQualification,
            Supplier<UUID> tokens,
            int maxStaleRetries) {
        Path supplied = Objects.requireNonNull(root, "root").toAbsolutePath();
        if (!supplied.equals(supplied.normalize())) {
            throw new IllegalArgumentException("MAGNONCE root must already be normalized");
        }
        this.root = supplied;
        this.kmsAccountIdentity = Objects.requireNonNull(
                kmsAccountIdentity, "kmsAccountIdentity");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.storageQualification = Objects.requireNonNull(
                storageQualification, "storageQualification");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        if (maxStaleRetries < 1) {
            throw new IllegalArgumentException("maxStaleRetries must be positive");
        }
        this.maxStaleRetries = maxStaleRetries;
    }

    @Override
    public void initialize(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        execute(() -> {
            BoundAuthority bound = boundAuthority(keyHandle, custodyContext);
            validateRoot();
            rejectLegacyPath(bound.keyHandle());
            Path directory = directory(bound.keyHandle());
            if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
                throw new EncryptionNonceAllocationFailureException();
            }
            Files.createDirectory(
                    directory, PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS));
            validateDirectory(directory);
            durability.forceDirectory(root);

            MagnonceAuthorityStateBasename initial = new MagnonceAuthorityStateBasename(
                    bound.authority(), State.OPEN, 0L, freshToken());
            Path authorityPath = directory.resolve(initial.value());
            durability.writeAndForce(authorityPath, NonceCodec.encode(bound.authority()), FILE_PERMISSIONS);
            ObservedAuthority observed = observe(bound, directory);
            if (!observed.path().equals(authorityPath)
                    || !observed.state().equals(initial)) {
                throw new EncryptionNonceAllocationFailureException();
            }
            durability.forceDirectory(directory);
            return null;
        });
    }

    @Override
    public Reservation reserve(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        return execute(() -> reserveChecked(boundAuthority(keyHandle, custodyContext)));
    }

    @Override
    public AuthorityStatus recover(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        return execute(() -> {
            BoundAuthority bound = boundAuthority(keyHandle, custodyContext);
            validateRoot();
            rejectLegacyPath(bound.keyHandle());
            Path directory = directory(bound.keyHandle());
            ObservedAuthority observed = observe(bound, directory);
            durability.forceDirectory(directory);
            uncertainAuthorities.remove(directory);
            return classify(observed.state());
        });
    }

    @Override
    public AuthorityStatus recoverLifecycleClosure(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        return execute(() -> {
            BoundAuthority bound = boundAuthority(keyHandle, custodyContext);
            closeChecked(bound);
            return recover(bound.keyHandle(), custodyContext);
        });
    }

    @Override
    public void close(KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        execute(() -> {
            closeChecked(boundAuthority(keyHandle, custodyContext));
            return null;
        });
    }

    public Path authorityDirectory(KeyHandle keyHandle) {
        return directory(Objects.requireNonNull(keyHandle, "keyHandle"));
    }

    public Path unsupportedLegacyPath(KeyHandle keyHandle) {
        byte[] handle = Objects.requireNonNull(keyHandle, "keyHandle")
                .token().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        return root.resolve("nonce-" + HexFormat.of().formatHex(sha256(LEGACY_PATH_DOMAIN, handle))
                + ".v1");
    }

    private Reservation reserveChecked(BoundAuthority bound) throws IOException {
        validateRoot();
        rejectLegacyPath(bound.keyHandle());
        Path directory = directory(bound.keyHandle());
        if (uncertainAuthorities.containsKey(directory)) {
            throw new EncryptionNonceAllocationFailureException();
        }
        ReentrantLock transitionLock = PROCESS_TRANSITION_LOCKS.computeIfAbsent(
                directory, ignored -> new ReentrantLock());
        for (int attempt = 0; attempt < maxStaleRetries; attempt++) {
            transitionLock.lock();
            try {
                validateRoot();
                ObservedAuthority observed = observe(bound, directory);
                UUID successorToken = observed.state().state() == State.OPEN
                        ? freshToken()
                        : null;
                MagnonceAuthorityStateBasename.Reservation selected =
                        observed.state().reserve(successorToken);
                Path target = directory.resolve(selected.successor().value());
                try {
                    requireStableIdentity(observed);
                    durability.renameNoReplace(observed.path(), target);
                } catch (NoSuchFileException staleSource) {
                    if (!isPositiveStaleTransition(
                            bound, directory, observed, StaleTransition.RESERVATION)) {
                        throw new EncryptionNonceAllocationFailureException(staleSource);
                    }
                    continue;
                } catch (FileAlreadyExistsException collision) {
                    throw new EncryptionNonceAllocationFailureException(collision);
                } catch (IOException uncertainRename) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainRename;
                }
                try {
                    ObservedAuthority successor = observe(bound, directory);
                    if (!successor.path().equals(target)
                            || !successor.state().equals(selected.successor())) {
                        uncertainAuthorities.put(directory, Boolean.TRUE);
                        throw new EncryptionNonceAllocationFailureException();
                    }
                    durability.forceDirectory(directory);
                } catch (IOException | RuntimeException uncertainFsync) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainFsync;
                }
                return new Reservation(selected.selectedCounter(), selected.nonce());
            } finally {
                transitionLock.unlock();
            }
        }
        throw new EncryptionNonceAllocationFailureException();
    }

    private void closeChecked(BoundAuthority bound) throws IOException {
        validateRoot();
        rejectLegacyPath(bound.keyHandle());
        Path directory = directory(bound.keyHandle());
        if (uncertainAuthorities.containsKey(directory)) {
            throw new EncryptionNonceAllocationFailureException();
        }
        ReentrantLock transitionLock = PROCESS_TRANSITION_LOCKS.computeIfAbsent(
                directory, ignored -> new ReentrantLock());
        for (int attempt = 0; attempt < maxStaleRetries; attempt++) {
            transitionLock.lock();
            try {
                validateRoot();
                ObservedAuthority observed = observe(bound, directory);
                if (observed.state().state() == State.CLOSED) {
                    durability.forceDirectory(directory);
                    return;
                }
                MagnonceAuthorityStateBasename successor = observed.state().close(freshToken());
                Path target = directory.resolve(successor.value());
                try {
                    requireStableIdentity(observed);
                    durability.renameNoReplace(observed.path(), target);
                } catch (NoSuchFileException staleSource) {
                    if (!isPositiveStaleTransition(
                            bound, directory, observed, StaleTransition.CLOSURE)) {
                        throw new EncryptionNonceAllocationFailureException(staleSource);
                    }
                    continue;
                } catch (FileAlreadyExistsException collision) {
                    throw new EncryptionNonceAllocationFailureException(collision);
                } catch (IOException uncertainRename) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainRename;
                }
                try {
                    ObservedAuthority closed = observe(bound, directory);
                    if (!closed.path().equals(target) || !closed.state().equals(successor)) {
                        uncertainAuthorities.put(directory, Boolean.TRUE);
                        throw new EncryptionNonceAllocationFailureException();
                    }
                    durability.forceDirectory(directory);
                    return;
                } catch (IOException | RuntimeException uncertainFsync) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainFsync;
                }
            } finally {
                transitionLock.unlock();
            }
        }
        throw new EncryptionNonceAllocationFailureException();
    }

    private BoundAuthority boundAuthority(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        try {
            KeyHandle exactHandle = Objects.requireNonNull(keyHandle, "keyHandle");
            RecoveredSecretCustodyContext context = Objects.requireNonNull(
                    custodyContext, "custodyContext");
            if (context.initialNextCounter() != 0L) {
                throw new EncryptionNonceAllocationFailureException();
            }
            NonceAuthority authority = new NonceAuthority(
                    exactHandle, context.nonceFixedField());
            return new BoundAuthority(exactHandle, authority);
        } catch (EncryptionNonceAllocationFailureException failure) {
            throw failure;
        } catch (RuntimeException invalidBinding) {
            throw new EncryptionNonceAllocationFailureException(invalidBinding);
        }
    }

    private ObservedAuthority observe(BoundAuthority bound, Path directory) throws IOException {
        FileIdentity directoryBefore = validateDirectory(directory);
        Path entry = soleEntry(directory);
        FileIdentity before = validateAuthorityMetadata(entry);
        byte[] bytes = readBounded(entry);
        FileIdentity after = validateAuthorityMetadata(entry);
        FileIdentity directoryAfter = validateDirectory(directory);
        if (!before.equals(after) || !directoryBefore.equals(directoryAfter)) {
            throw new EncryptionNonceAllocationFailureException();
        }
        NonceAuthority parsed = NonceCodec.parse(ByteBuffer.wrap(bytes));
        if (!parsed.equals(bound.authority())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        MagnonceAuthorityStateBasename state =
                MagnonceAuthorityStateBasename.parse(parsed, entry.getFileName().toString());
        return new ObservedAuthority(entry, state, before, directoryAfter);
    }

    private boolean isPositiveStaleTransition(
            BoundAuthority bound,
            Path directory,
            ObservedAuthority observed,
            StaleTransition attemptedTransition) throws IOException {
        validateRoot();
        FileIdentity currentDirectoryIdentity = validateDirectory(directory);
        if (!currentDirectoryIdentity.equals(observed.directoryIdentity())) {
            return false;
        }
        ObservedAuthority current = observe(bound, directory);
        if (!current.directoryIdentity().equals(observed.directoryIdentity())
                || current.path().equals(observed.path())) {
            return false;
        }
        try {
            MagnonceAuthorityStateBasename reservationSuccessor = observed.state()
                    .reserve(current.state().token())
                    .successor();
            if (reservationSuccessor.equals(current.state())) {
                return true;
            }
            return attemptedTransition == StaleTransition.CLOSURE
                    && observed.state().close(current.state().token()).equals(current.state());
        } catch (RuntimeException invalidSuccessor) {
            return false;
        }
    }

    private Path soleEntry(Path directory) throws IOException {
        try (DirectoryStream<Path> entries = Files.newDirectoryStream(directory)) {
            Iterator<Path> iterator = entries.iterator();
            if (!iterator.hasNext()) {
                throw new EncryptionNonceAllocationFailureException();
            }
            Path sole = iterator.next();
            if (iterator.hasNext()) {
                throw new EncryptionNonceAllocationFailureException();
            }
            return sole;
        }
    }

    private byte[] readBounded(Path path) throws IOException {
        Set<OpenOption> options = Set.of(StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS);
        try (FileChannel channel = FileChannel.open(path, options)) {
            ByteBuffer buffer = ByteBuffer.allocate(MAX_AUTHORITY_BYTES + 1);
            while (buffer.hasRemaining()) {
                int count = channel.read(buffer);
                if (count < 0) {
                    break;
                }
                if (count == 0) {
                    throw new EncryptionNonceAllocationFailureException();
                }
            }
            if (buffer.position() == 0 || buffer.position() > MAX_AUTHORITY_BYTES) {
                throw new EncryptionNonceAllocationFailureException();
            }
            return Arrays.copyOf(buffer.array(), buffer.position());
        }
    }

    private void validateRoot() throws IOException {
        validateNoSymlinkComponents(root);
        FileIdentity identity = validateDirectoryMetadata(root, DIRECTORY_PERMISSIONS);
        BasicFileAttributes basic = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!storageQualification.matches(
                root, basic.fileKey(), identity.device(), durability)) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private FileIdentity validateDirectory(Path directory) throws IOException {
        if (!directory.startsWith(root) || !root.equals(directory.getParent())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        validateNoSymlinkComponents(directory);
        FileIdentity identity = validateDirectoryMetadata(directory, DIRECTORY_PERMISSIONS);
        requireSameStore(root, directory);
        return identity;
    }

    private FileIdentity validateDirectoryMetadata(
            Path path, Set<PosixFilePermission> permissions) throws IOException {
        BasicFileAttributes basic = Files.readAttributes(
                path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isDirectory() || basic.isSymbolicLink()) {
            throw new EncryptionNonceAllocationFailureException();
        }
        PosixFileAttributeView view = Files.getFileAttributeView(
                path, PosixFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (view == null) {
            throw new EncryptionNonceAllocationFailureException();
        }
        PosixFileAttributes attributes = view.readAttributes();
        if (!attributes.permissions().equals(permissions)
                || !kmsAccountIdentity.matches(attributes.owner())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        rejectAccessGrantingAcl(path, kmsAccountIdentity.accountName());
        return fileIdentity(path);
    }

    private FileIdentity validateAuthorityMetadata(Path path) throws IOException {
        BasicFileAttributes basic = Files.readAttributes(
                path, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!basic.isRegularFile() || basic.isSymbolicLink()) {
            throw new EncryptionNonceAllocationFailureException();
        }
        PosixFileAttributes attributes = Files.readAttributes(
                path, PosixFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.permissions().equals(FILE_PERMISSIONS)
                || !kmsAccountIdentity.matches(attributes.owner())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        Map<String, Object> unix = Files.readAttributes(
                path, "unix:dev,ino,nlink", LinkOption.NOFOLLOW_LINKS);
        if (((Number) unix.get("nlink")).longValue() != 1L) {
            throw new EncryptionNonceAllocationFailureException();
        }
        rejectAccessGrantingAcl(path, kmsAccountIdentity.accountName());
        requireSameStore(root, path);
        return new FileIdentity(
                ((Number) unix.get("dev")).longValue(),
                ((Number) unix.get("ino")).longValue(),
                ((Number) unix.get("nlink")).longValue());
    }

    private void rejectAccessGrantingAcl(Path path, String ownerName) throws IOException {
        AclFileAttributeView acl = Files.getFileAttributeView(
                path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS);
        if (acl == null) {
            return;
        }
        for (AclEntry entry : acl.getAcl()) {
            if (!entry.principal().getName().equals(ownerName) && !entry.permissions().isEmpty()) {
                throw new EncryptionNonceAllocationFailureException();
            }
        }
    }

    private void validateNoSymlinkComponents(Path path) throws IOException {
        Path current = path.getRoot();
        if (current == null) {
            throw new EncryptionNonceAllocationFailureException();
        }
        for (Path component : path) {
            current = current.resolve(component);
            if (Files.isSymbolicLink(current)) {
                throw new EncryptionNonceAllocationFailureException();
            }
        }
        if (!path.toRealPath(LinkOption.NOFOLLOW_LINKS).equals(path)) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private void requireSameStore(Path left, Path right) throws IOException {
        FileStore leftStore = Files.getFileStore(left);
        FileStore rightStore = Files.getFileStore(right);
        long rightDevice = fileIdentity(right).device();
        if (!leftStore.equals(rightStore)
                || !storageQualification.matchesPath(right, rightDevice, durability)) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private static FileIdentity fileIdentity(Path path) throws IOException {
        Map<String, Object> unix = Files.readAttributes(
                path, "unix:dev,ino,nlink", LinkOption.NOFOLLOW_LINKS);
        return new FileIdentity(
                ((Number) unix.get("dev")).longValue(),
                ((Number) unix.get("ino")).longValue(),
                ((Number) unix.get("nlink")).longValue());
    }

    private void requireStableIdentity(ObservedAuthority observed) throws IOException {
        FileIdentity current = validateAuthorityMetadata(observed.path());
        if (!current.equals(observed.identity())) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private void rejectLegacyPath(KeyHandle keyHandle) {
        if (Files.exists(unsupportedLegacyPath(keyHandle), LinkOption.NOFOLLOW_LINKS)) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private Path directory(KeyHandle keyHandle) {
        return root.resolve(MagnonceDirectoryBasename.from(keyHandle).value());
    }

    private UUID freshToken() {
        UUID token = tokens.get();
        if (token == null || token.version() != 4 || token.variant() != 2) {
            throw new EncryptionNonceAllocationFailureException();
        }
        return token;
    }

    private static AuthorityStatus classify(MagnonceAuthorityStateBasename state) {
        if (state.state() == State.OPEN) {
            return AuthorityStatus.OPEN;
        }
        return state.nextCounter() == TERMINAL_COUNTER
                ? AuthorityStatus.EXHAUSTED
                : AuthorityStatus.LIFECYCLE_CLOSED;
    }

    private static byte[] sha256(byte[]... parts) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            for (byte[] part : parts) {
                digest.update(part);
            }
            return digest.digest();
        } catch (NoSuchAlgorithmException unavailable) {
            throw new IllegalStateException("SHA-256 is unavailable", unavailable);
        }
    }

    private <T> T execute(CheckedOperation<T> operation) {
        try {
            return operation.run();
        } catch (EncryptionNonceExhaustedException exhausted) {
            throw exhausted;
        } catch (EncryptionNonceAllocationFailureException failure) {
            throw failure;
        } catch (IOException | RuntimeException failure) {
            throw new EncryptionNonceAllocationFailureException(failure);
        }
    }

    @FunctionalInterface
    private interface CheckedOperation<T> {
        T run() throws IOException;
    }

    private record BoundAuthority(KeyHandle keyHandle, NonceAuthority authority) {
    }

    private record FileIdentity(long device, long inode, long links) {
    }

    private record ObservedAuthority(
            Path path,
            MagnonceAuthorityStateBasename state,
            FileIdentity identity,
            FileIdentity directoryIdentity) {
    }

    private enum StaleTransition {
        RESERVATION,
        CLOSURE
    }
}
