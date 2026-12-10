package com.magrathea.trustengine.infrastructure.kms.nonce;

import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityState.State;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.OpenOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Iterator;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Supplier;

/**
 * One-process restricted-local Nonce Authority v1 same-source rename authority.
 *
 * <p>The adapter keeps no reservation history and never repairs, rolls back, replaces, or
 * truncates evidence. Transitions delegate to a qualified Linux libc
 * {@code renameat2(RENAME_NOREPLACE)} boundary under the contract that exactly one KMS process
 * owns the owner-only tree.</p>
 *
 * <p>Traceability: REQ-KMS-ENCRYPTION-005, ADR-0013; {@code
 * features/kms/key-encryption.feature}; ARC42 requirements appendix, A.7.</p>
 */
public final class RestrictedLocalNonceAuthorityAdapter implements NonceAuthorityPort {
    private static final long TERMINAL_COUNTER = 4_294_967_296L;
    private static final Map<Path, ReentrantLock> PROCESS_TRANSITION_LOCKS =
            new ConcurrentHashMap<>();

    private final Path root;
    private final KmsOsAccountIdentity kmsAccountIdentity;
    private final NonceTransitionDurability durability;
    private final NonceStorageQualification storageQualification;
    private final Supplier<UUID> tokens;
    private final int maxStaleRetries;
    private final Map<Path, Boolean> uncertainAuthorities = new ConcurrentHashMap<>();
    private final NonceAuthoritySerializer serializer;
    private final NonceAuthorityVerifier verifier;

    public RestrictedLocalNonceAuthorityAdapter(
            Path root,
            KmsOsAccountIdentity kmsAccountIdentity,
            NonceTransitionDurability durability,
            NonceStorageQualification storageQualification,
            Supplier<UUID> tokens,
            int maxStaleRetries) {
        Path supplied = Objects.requireNonNull(root, "root").toAbsolutePath();
        if (!supplied.equals(supplied.normalize())) {
            throw new IllegalArgumentException(
                    "Nonce Authority root must already be normalized");
        }
        this.root = supplied;
        this.kmsAccountIdentity = Objects.requireNonNull(
                kmsAccountIdentity, "kmsAccountIdentity");
        this.durability = Objects.requireNonNull(durability, "durability");
        this.storageQualification = Objects.requireNonNull(
                storageQualification, "storageQualification");
        this.tokens = Objects.requireNonNull(tokens, "tokens");
        if (maxStaleRetries < 1) {
            throw new IllegalArgumentException(
                    "maxStaleRetries must be positive");
        }
        this.maxStaleRetries = maxStaleRetries;
        this.serializer = new NonceAuthoritySerializer();
        this.verifier = new NonceAuthorityVerifier(
                root, kmsAccountIdentity, storageQualification, durability);
    }

    @Override
    public void initialize(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        execute(() -> {
            BoundAuthority bound = boundAuthority(keyHandle, custodyContext);
            verifier.validateRoot();
            rejectUnsupportedInput(bound.keyHandle());
            Path directory = directory(bound.keyHandle());
            if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
                throw new EncryptionNonceAllocationFailureException();
            }
            Files.createDirectory(directory,
                    PosixFilePermissions.asFileAttribute(
                            NonceAuthorityVerifier.DIRECTORY_PERMISSIONS));
            verifier.validateDirectory(directory);
            durability.forceDirectory(root);

            NonceAuthorityState initial = new NonceAuthorityState(
                    bound.authority(), State.OPEN, 0L, freshToken());
            Path authorityPath = directory.resolve(
                    serializer.serializeStateBasename(initial));
            durability.writeAndForce(authorityPath,
                    serializer.serializeAuthority(bound.authority()),
                    NonceAuthorityVerifier.FILE_PERMISSIONS);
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
        return execute(() -> reserveChecked(
                boundAuthority(keyHandle, custodyContext)));
    }

    @Override
    public AuthorityStatus recover(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        return execute(() -> {
            BoundAuthority bound = boundAuthority(keyHandle, custodyContext);
            verifier.validateRoot();
            rejectUnsupportedInput(bound.keyHandle());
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
    public void close(
            KeyHandle keyHandle, RecoveredSecretCustodyContext custodyContext) {
        execute(() -> {
            closeChecked(boundAuthority(keyHandle, custodyContext));
            return null;
        });
    }

    public Path authorityDirectory(KeyHandle keyHandle) {
        return execute(() -> directory(Objects.requireNonNull(keyHandle, "keyHandle")));
    }

    public Path unsupportedLegacyPath(KeyHandle keyHandle) throws IOException {
        byte[] handle = serializer.encodeDirectoryKeyHandle(
                Objects.requireNonNull(keyHandle, "keyHandle").token());
        return root.resolve("nonce-"
                + HexFormat.of().formatHex(
                        serializer.sha256(
                                NonceAuthoritySerializer.LEGACY_PATH_DOMAIN,
                                handle))
                + ".v1");
    }

    private Path formerBrandedDirectory(KeyHandle keyHandle) throws IOException {
        return root.resolve(serializer.serializeFormerBrandedDirectoryBasename(
                Objects.requireNonNull(keyHandle, "keyHandle")));
    }

    private Reservation reserveChecked(BoundAuthority bound) throws IOException {
        verifier.validateRoot();
        rejectUnsupportedInput(bound.keyHandle());
        Path directory = directory(bound.keyHandle());
        if (uncertainAuthorities.containsKey(directory)) {
            throw new EncryptionNonceAllocationFailureException();
        }
        ReentrantLock transitionLock = PROCESS_TRANSITION_LOCKS.computeIfAbsent(
                directory, ignored -> new ReentrantLock());
        for (int attempt = 0; attempt < maxStaleRetries; attempt++) {
            transitionLock.lock();
            try {
                verifier.validateRoot();
                ObservedAuthority observed = observe(bound, directory);
                UUID successorToken = observed.state().state() == State.OPEN
                        ? freshToken() : null;
                NonceAuthorityState.Reservation selected =
                        observed.state().reserve(successorToken);
                Path target = directory.resolve(
                        serializer.serializeStateBasename(selected.successor()));
                try {
                    verifier.requireStableIdentity(
                            observed.path(), observed.identity());
                    durability.renameNoReplace(observed.path(), target);
                } catch (NoSuchFileException staleSource) {
                    if (!isPositiveStaleTransition(
                            bound, directory, observed,
                            StaleTransition.RESERVATION)) {
                        throw new EncryptionNonceAllocationFailureException(
                                staleSource);
                    }
                    continue;
                } catch (FileAlreadyExistsException collision) {
                    throw new EncryptionNonceAllocationFailureException(
                            collision);
                } catch (IOException uncertainRename) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainRename;
                }
                try {
                    ObservedAuthority successor = observe(bound, directory);
                    if (!successor.path().equals(target)
                            || !successor.state().equals(
                                    selected.successor())) {
                        uncertainAuthorities.put(directory, Boolean.TRUE);
                        throw new EncryptionNonceAllocationFailureException();
                    }
                    durability.forceDirectory(directory);
                } catch (IOException | RuntimeException uncertainFsync) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainFsync;
                }
                return new Reservation(
                        selected.selectedCounter(),
                        com.magrathea.trustengine.infrastructure.kms.encryption.NonceCodec
                                .encodeNonce(
                                        selected.fixedField(),
                                        selected.selectedCounter()));
            } finally {
                transitionLock.unlock();
            }
        }
        throw new EncryptionNonceAllocationFailureException();
    }

    private void closeChecked(BoundAuthority bound) throws IOException {
        verifier.validateRoot();
        rejectUnsupportedInput(bound.keyHandle());
        Path directory = directory(bound.keyHandle());
        if (uncertainAuthorities.containsKey(directory)) {
            throw new EncryptionNonceAllocationFailureException();
        }
        ReentrantLock transitionLock = PROCESS_TRANSITION_LOCKS.computeIfAbsent(
                directory, ignored -> new ReentrantLock());
        for (int attempt = 0; attempt < maxStaleRetries; attempt++) {
            transitionLock.lock();
            try {
                verifier.validateRoot();
                ObservedAuthority observed = observe(bound, directory);
                if (observed.state().state() == State.CLOSED) {
                    durability.forceDirectory(directory);
                    return;
                }
                NonceAuthorityState successor =
                        observed.state().close(freshToken());
                Path target = directory.resolve(
                        serializer.serializeStateBasename(successor));
                try {
                    verifier.requireStableIdentity(
                            observed.path(), observed.identity());
                    durability.renameNoReplace(observed.path(), target);
                } catch (NoSuchFileException staleSource) {
                    if (!isPositiveStaleTransition(
                            bound, directory, observed,
                            StaleTransition.CLOSURE)) {
                        throw new EncryptionNonceAllocationFailureException(
                                staleSource);
                    }
                    continue;
                } catch (FileAlreadyExistsException collision) {
                    throw new EncryptionNonceAllocationFailureException(
                            collision);
                } catch (IOException uncertainRename) {
                    uncertainAuthorities.put(directory, Boolean.TRUE);
                    throw uncertainRename;
                }
                try {
                    ObservedAuthority closed = observe(bound, directory);
                    if (!closed.path().equals(target)
                            || !closed.state().equals(successor)) {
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
            KeyHandle keyHandle,
            RecoveredSecretCustodyContext custodyContext) {
        try {
            KeyHandle exactHandle = Objects.requireNonNull(
                    keyHandle, "keyHandle");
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
            throw new EncryptionNonceAllocationFailureException(
                    invalidBinding);
        }
    }

    private ObservedAuthority observe(
            BoundAuthority bound, Path directory) throws IOException {
        NonceAuthorityVerifier.FileIdentity directoryBefore =
                verifier.validateDirectory(directory);
        Path entry = soleEntry(directory);
        NonceAuthorityVerifier.FileIdentity before =
                verifier.validateAuthorityMetadata(entry);
        byte[] bytes = serializer.readBounded(entry);
        NonceAuthorityVerifier.FileIdentity after =
                verifier.validateAuthorityMetadata(entry);
        NonceAuthorityVerifier.FileIdentity directoryAfter =
                verifier.validateDirectory(directory);
        if (!before.equals(after)
                || !directoryBefore.equals(directoryAfter)) {
            throw new EncryptionNonceAllocationFailureException();
        }
        NonceAuthority parsed = serializer.parseAuthority(bytes);
        if (!parsed.equals(bound.authority())) {
            throw new EncryptionNonceAllocationFailureException();
        }
        NonceAuthorityState state = serializer.parseStateBasename(
                parsed, entry.getFileName().toString());
        return new ObservedAuthority(
                entry, state, before, directoryAfter);
    }

    private boolean isPositiveStaleTransition(
            BoundAuthority bound,
            Path directory,
            ObservedAuthority observed,
            StaleTransition attemptedTransition) throws IOException {
        verifier.validateRoot();
        NonceAuthorityVerifier.FileIdentity currentDirectoryIdentity =
                verifier.validateDirectory(directory);
        if (!currentDirectoryIdentity.equals(
                observed.directoryIdentity())) {
            return false;
        }
        ObservedAuthority current = observe(bound, directory);
        if (!current.directoryIdentity().equals(
                observed.directoryIdentity())
                || current.path().equals(observed.path())) {
            return false;
        }
        try {
            NonceAuthorityState reservationSuccessor =
                    observed.state().reserve(current.state().token())
                            .successor();
            if (reservationSuccessor.equals(current.state())) {
                return true;
            }
            return attemptedTransition == StaleTransition.CLOSURE
                    && observed.state().close(current.state().token())
                            .equals(current.state());
        } catch (RuntimeException invalidSuccessor) {
            return false;
        }
    }

    private Path soleEntry(Path directory) throws IOException {
        try (DirectoryStream<Path> entries =
                     Files.newDirectoryStream(directory)) {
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

    private UUID freshToken() {
        try {
            return serializer.freshToken(tokens);
        } catch (IOException failure) {
            throw new EncryptionNonceAllocationFailureException(failure);
        }
    }

    private void rejectUnsupportedInput(KeyHandle keyHandle) throws IOException {
        if (Files.exists(unsupportedLegacyPath(keyHandle), LinkOption.NOFOLLOW_LINKS)
                || Files.exists(
                        formerBrandedDirectory(keyHandle),
                        LinkOption.NOFOLLOW_LINKS)) {
            throw new EncryptionNonceAllocationFailureException();
        }
    }

    private Path directory(KeyHandle keyHandle) throws IOException {
        return root.resolve(serializer.serializeDirectoryBasename(keyHandle));
    }

    private static AuthorityStatus classify(NonceAuthorityState state) {
        if (state.state() == State.OPEN) {
            return AuthorityStatus.OPEN;
        }
        return state.nextCounter() == TERMINAL_COUNTER
                ? AuthorityStatus.EXHAUSTED
                : AuthorityStatus.LIFECYCLE_CLOSED;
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

    private record BoundAuthority(
            KeyHandle keyHandle, NonceAuthority authority) {
    }

    private record ObservedAuthority(
            Path path,
            NonceAuthorityState state,
            NonceAuthorityVerifier.FileIdentity identity,
            NonceAuthorityVerifier.FileIdentity directoryIdentity) {
    }

    private enum StaleTransition {
        RESERVATION,
        CLOSURE
    }
}
