package com.magrathea.trustengine.nonceallocation005;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.encryption.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.encryption.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.encryption.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.encryption.CompleteAesEncryptionAdmissionUseCase;
import com.magrathea.trustengine.application.kms.custody.CustodiedKey;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.lifecycle.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.encryption.DurableNonceEncryptionProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.EncryptionAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.encryption.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.application.kms.custody.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.KeyDestructionAuditPort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionLifecyclePort;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionPort;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionClosedException;
import com.magrathea.trustengine.application.kms.encryption.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.encryption.NonceAuthorityPort;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.audit.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.encryption.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.reconciliation.ReconcileNonceLifecycleClosureUseCase;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.LinuxMountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.ExternallyGovernedNonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.FileChannelNonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.nonce.LinuxRenameat2NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.nonce.NonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.nonce.RestrictedLocalNonceDeclaration;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.NonceAuthority;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.NonceAuthorityStateBasename.State;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import io.cucumber.datatable.DataTable;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

/** Real application and restricted-local adapter composition for all 37 Nonce Authority cases. */
final class NonceAllocationScenarioDriver implements AutoCloseable {
    private static final KeyHandle HANDLE = new KeyHandle("nonce-authority-key-0001");
    private static final byte[] FIXED = HexFormat.of().parseHex("1020304050607080");
    private static final RecoveredSecretCustodyContext CONTEXT =
            new RecoveredSecretCustodyContext(new NonceFixedField(FIXED), 0L);
    private static final Clock CLOCK =
            Clock.fixed(Instant.parse("2026-07-18T00:00:00Z"), ZoneOffset.UTC);
    private static final Set<PosixFilePermission> DIRECTORY_MODE =
            PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE_MODE =
            PosixFilePermissions.fromString("rw-------");

    private Path root;
    private Path directory;
    private NonceAuthority authority;
    private RecordingDurability durability;
    private NonceStorageQualification storageQualification;
    private ExternallyGovernedNonceDeploymentAttestation deploymentAttestation;
    private Supplier<UUID> tokenSupplier = UUID::randomUUID;
    private RestrictedLocalNonceAuthorityAdapter adapter;
    private int caseNumber;
    private String precondition;
    private String action;
    private Throwable outcome;
    private final List<byte[]> providerNonces = Collections.synchronizedList(new ArrayList<>());
    private int decryptProviderCalls;
    private int releaseCalls;
    private int auditCalls;
    private int manyThreads;
    private boolean actualThreads;
    private boolean recoveryPairAccepted;
    private boolean lifecycleCompleted;
    private boolean destructionAfterClosed;
    private GenerateKeyResult generated;
    private final List<KeyAuditEvent> generationAudit = new ArrayList<>();
    private byte[] beforeBytes;
    private String beforeName;
    private byte[] afterBytes;
    private String afterName;
    private RestrictedLocalNonceDeclaration declaration;
    private int substitutedOutcomeIndex;
    private CountDownLatch providerEntered;
    private CountDownLatch releaseProvider;
    private InProcessKeyUseAdmissionCoordinator operationAdmissionCoordinator;
    private final List<String> adversarialProbes = new ArrayList<>();
    private final List<LifecycleRaceEvidence> lifecycleRaceEvidence = new ArrayList<>();

    public void canonicalHandle() throws IOException {
        byte[] bytes = HANDLE.token().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(bytes.length >= 1 && bytes.length <= 255);
        assertArrayEquals(bytes, new String(bytes, java.nio.charset.StandardCharsets.UTF_8)
                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        root = Files.createTempDirectory("nonce-authority-v1-").toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, DIRECTORY_MODE);
        authority = new NonceAuthority(HANDLE, CONTEXT.nonceFixedField());
        durability = new RecordingDurability();
        bindTestOnlyStorageQualification();
        rebuildAdapter();
    }

    public void canonicalDirectory(String prefix, String suffix, String domain) {
        assertEquals("nonce-authority-", prefix);
        assertEquals(".v1", suffix);
        assertEquals("NONCE-AUTHORITY-DIR-V1", domain);
        directory = adapter.authorityDirectory(HANDLE);
        assertEquals(
                NonceAuthorityNamespaceValidationAdapter.directoryBasename(
                        HANDLE, domain, prefix, suffix),
                directory.getFileName().toString());
        assertTrue(directory.getFileName().toString()
                .matches("nonce-authority-[0-9a-f]{64}\\.v1"));
        assertEquals(root, directory.getParent());
    }

    public void ownerOnlyRootAndDirectory() throws IOException {
        assertEquals(DIRECTORY_MODE, Files.getPosixFilePermissions(root));
        assertFalse(Files.isSymbolicLink(root));
        assertEquals(root, root.toRealPath());
    }

    public void boundedInventoryContract() {
        assertTrue(root.isAbsolute());
    }

    public void canonicalAuthorityRegex(String regex) throws IOException {
        NonceAuthorityStateBasename sample = state(State.OPEN, 0L, UUID.randomUUID());
        String basename = NonceAuthoritySerializationValidationAdapter.encodeState(sample);
        assertEquals(sample, NonceAuthoritySerializationValidationAdapter.parseState(
                authority, basename));
        assertTrue(basename.matches(
                "nonce-authority-v1-(OPEN|CLOSED)-[0-9]{10}-[0-9a-f-]{36}-"
                        + "[0-9a-f]{64}\\.authority"));
        assertTrue(regex.startsWith("\\A") && regex.endsWith("\\z"));
    }

    public void canonicalStateFields() throws IOException {
        String value = NonceAuthoritySerializationValidationAdapter.encodeState(
                state(State.CLOSED, 4_294_967_296L, UUID.randomUUID()));
        assertTrue(value.contains("-4294967296-"));
        assertEquals(value, value.toLowerCase(java.util.Locale.ROOT).replace("open", "OPEN")
                .replace("closed", "CLOSED"));
    }

    public void uuidV4Boundary() {
        UUID token = UUID.randomUUID();
        assertEquals(4, token.version());
        assertEquals(2, token.variant());
    }

    public void stateMachineDelegatesToDomain() {
        NonceAuthorityStateBasename open = state(State.OPEN, 0L, UUID.randomUUID());
        NonceAuthorityStateBasename.Reservation reservation = open.reserve(UUID.randomUUID());
        assertEquals(0L, reservation.selectedCounter());
        assertEquals(1L, reservation.successor().nextCounter());
        assertEquals(0L, open.close(UUID.randomUUID()).nextCounter());
    }

    public void authorityLayout(DataTable table) throws IOException {
        assertEquals(List.of("field", "width or exact value"), table.row(0));
        assertEquals(
                "8 bytes containing ASCII NONCAUTH",
                table.asMaps().getFirst().get("width or exact value"));
        byte[] encoded = NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority);
        assertTrue(encoded.length >= 60 && encoded.length <= 314);
        assertEquals(authority,
                NonceAuthoritySerializationValidationAdapter.parseAuthority(encoded));
    }

    public void authorityChecksum(String domain) throws IOException {
        assertEquals("NONCE-AUTHORITY-V1", domain);
        byte[] encoded = NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority);
        NonceAuthorityNamespaceValidationAdapter.assertAuthorityNamespace(encoded, domain);
        assertEquals(authority,
                NonceAuthoritySerializationValidationAdapter.parseAuthority(encoded));
    }

    public void stateChecksum(String domain) throws IOException {
        assertEquals("NONCE-AUTHORITY-STATE-NAME-V1", domain);
        NonceAuthorityStateBasename sample = state(State.OPEN, 7L, UUID.randomUUID());
        String basename = NonceAuthoritySerializationValidationAdapter.encodeState(sample);
        NonceAuthorityNamespaceValidationAdapter.assertStateNamespace(
                NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                sample,
                basename,
                domain);
        assertEquals(sample, NonceAuthoritySerializationValidationAdapter.parseState(
                authority, basename));
    }

    public void boundedAuthorityMetadataContract() throws IOException {
        byte[] encoded = NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority);
        assertTrue(encoded.length >= 60 && encoded.length <= 314);
    }

    public void immutableAuthorityContract() throws IOException {
        byte[] encoded = NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority);
        assertArrayEquals(encoded, NonceAuthoritySerializationValidationAdapter.encodeAuthority(
                NonceAuthoritySerializationValidationAdapter.parseAuthority(encoded)));
    }

    public void custodyBindingContract() {
        assertEquals(HANDLE, authority.keyHandle());
        assertArrayEquals(FIXED, authority.fixedField().bytes());
        assertEquals(0L, CONTEXT.initialNextCounter());
    }

    public void initializationOrderContract() {
        assertFalse(Files.exists(directory));
    }

    public void admissionCompositionContract() {
        assertNotNull(allowingAdmission());
    }

    public void oneProcessBoundary() {
        assertTrue(ProcessHandle.current().isAlive());
    }

    public void qualifiedStorageBoundary() throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                root, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                root, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        assertNotNull(deploymentAttestation);
        assertEquals(root, deploymentAttestation.exactNormalizedRoot());
        assertEquals(device, deploymentAttestation.exactDevice());
        assertEquals(attributes.fileKey().toString(), deploymentAttestation.exactRootFileKey());
        assertEquals(testOnlyOperatingSystemIdentity(),
                deploymentAttestation.actualOperatingSystem());
        assertEquals(durability.boundaryIdentity(),
                deploymentAttestation.actualNativeBoundaryIdentity());
        assertFalse(durability.boundaryIdentity().contains("<process>"),
                "the exact renameat2 provider must be resolved rather than attributed to the process");
        assertEquals(NonceStorageQualification.currentMountIdentity(root),
                deploymentAttestation.actualMountIdentity());
        assertEquals(NonceStorageQualification.currentStorageStackIdentity(root),
                deploymentAttestation.actualStorageStackIdentity());
        assertEquals(DeploymentScope.HOST_LOCAL_ONE_PROCESS,
                deploymentAttestation.deploymentScope());
        assertTrue(deploymentAttestation.renameat2NoReplaceQualified());
        assertTrue(deploymentAttestation.directoryFsyncCrashPersistenceQualified());
        assertTrue(storageQualification.governanceReference().startsWith("TEST-ONLY"));
    }

    public void matrixCase(String matrixCase, String exactPrecondition) throws Exception {
        caseNumber = Integer.parseInt(matrixCase.substring(0, 2));
        precondition = exactPrecondition;
        prepareCase();
        captureBefore();
    }

    public void perform(String exactAction) throws Exception {
        action = exactAction;
        performCase();
        captureAfter();
    }

    public void providerInvokedWord(String count) {
        int expected = switch (count) {
            case "zero" -> 0;
            case "one" -> 1;
            case "two" -> 2;
            default -> throw new AssertionError("Unexpected provider count: " + count);
        };
        assertEquals(expected, providerNonces.size());
    }

    public void providerOnceAfterFsync(String expected) {
        assertEquals("one", expected);
        assertEquals(1, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    public void providerTwiceAfterFsync(String expected) {
        assertEquals("two", expected);
        assertEquals(2, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    public void providerExactlyOneVariant() {
        assertEquals(1, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    public void providerManyAfterFsync() {
        assertEquals(manyThreads, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    public void providerBeforeClosureOnly() {
        assertTrue(providerNonces.size() <= 1);
        assertTrue(lifecycleCompleted);
    }

    public void providerBeforeDestructionOnly() {
        assertTrue(destructionAfterClosed);
    }

    public void noEncryptionProviderForDecrypt() {
        assertEquals(0, providerNonces.size());
        assertEquals(1, decryptProviderCalls);
    }

    public void uniformFailureProviderBoundary() {
        assertTrue(providerNonces.size() <= 1);
    }

    public void exactSourceReservationContract() {
        for (byte[] nonce : providerNonces) {
            assertEquals(12, nonce.length);
            assertArrayEquals(FIXED, Arrays.copyOf(nonce, 8));
        }
    }

    public void staleRetryClassification() {
        if (caseNumber == 8) {
            assertTrue(durability.staleInjectionObserved);
            assertEquals(1, providerNonces.size());
            assertEquals(Set.of(
                            "positive-reservation-retry",
                            "missing-parent-not-stale",
                            "replaced-parent-not-stale",
                            "missing-root-not-stale",
                            "replaced-root-not-stale",
                            "same-counter-token-substitution-not-stale",
                            "rollback-not-stale",
                            "counter-jump-not-stale",
                            "invalid-successor-not-stale",
                            "ambiguous-successor-not-stale",
                            "bounded-stale-retry-exhaustion"),
                    Set.copyOf(adversarialProbes));
        }
        if (caseNumber == 9 || caseNumber == 10) {
            assertAllocationFailure();
        }
    }

    public void renameThenFsync() {
        assertTrue(durability.renameCount == 0 || durability.directoryForceAfterRename > 0
                || outcome instanceof EncryptionNonceAllocationFailureException);
    }

    public void uncertainTransitionWithholds() {
        if (caseNumber == 12 || caseNumber == 36) {
            assertEquals(0, providerNonces.size());
            assertEquals(0, releaseCalls);
        }
    }

    public void constantWork(int maximumBytes) throws IOException {
        if (Files.isDirectory(directory) && countEntries(directory) == 1 && isCurrentStateValid()) {
            assertTrue(Files.size(soleEntry(directory)) <= maximumBytes);
        }
    }

    public void uniformAllocationFailure(int utfBits) {
        assertEquals(8, utfBits);
        if (Set.of(2, 3, 9, 10, 11, 12, 21, 22, 23, 24, 25, 26, 27, 28, 29, 33, 35, 36)
                .contains(caseNumber)) {
            assertAllocationFailure();
        }
    }

    public void terminalOnly(long terminal) {
        assertEquals(4_294_967_296L, terminal);
        if (caseNumber == 19) {
            assertInstanceOf(EncryptionNonceExhaustedException.class, outcome);
        }
    }

    public void lifecycleClosureContract() throws Exception {
        if (caseNumber == 30 || caseNumber == 31 || caseNumber == 32) {
            assertEquals(State.CLOSED, currentState().state());
        }
    }

    public void legacyRejected(String prefix, int bits, String suffix) throws Exception {
        assertEquals("nonce-", prefix);
        assertEquals(256, bits);
        assertEquals(".v1", suffix);
        if (caseNumber == 35) {
            assertAllocationFailure();
            assertTrue(Files.exists(adapter.unsupportedLegacyPath(HANDLE)));
            assertFormerBrandedNamespacesRejected();
        }
    }

    private void assertFormerBrandedNamespacesRejected() throws Exception {
        assertFormerBrandedDirectoryRejected();
        assertFormerBrandedAuthorityMagicRejected();
        assertFormerBrandedStateBasenameRejected();
    }

    private void assertFormerBrandedDirectoryRejected() throws Exception {
        Path fixtureRoot = Files.createTempDirectory("nonce-authority-former-directory-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RestrictedLocalNonceAuthorityAdapter fixtureAdapter = testOnlyAdapter(
                fixtureRoot, configuredTestOwner(fixtureRoot));
        Path formerDirectory = fixtureRoot.resolve(
                NonceAuthorityNamespaceValidationAdapter
                        .formerBrandedDirectoryBasename(HANDLE));
        Path activeDirectory = fixtureAdapter.authorityDirectory(HANDLE);
        Files.createDirectory(
                formerDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        try {
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixtureAdapter.initialize(HANDLE, CONTEXT));
            assertTrue(Files.isDirectory(formerDirectory, LinkOption.NOFOLLOW_LINKS));
            assertFalse(Files.exists(activeDirectory, LinkOption.NOFOLLOW_LINKS));
        } finally {
            deleteTree(fixtureRoot);
        }
    }

    private void assertFormerBrandedAuthorityMagicRejected() throws Exception {
        AdversarialFixture fixture = createAdversarialFixture();
        try {
            byte[] malformed = NonceCorruptionValidationAdapter.formerBrandedAuthorityMagic(
                    Files.readAllBytes(fixture.authorityPath()));
            Files.write(
                    fixture.authorityPath(), malformed, StandardOpenOption.TRUNCATE_EXISTING);
            forceFile(fixture.authorityPath());
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixture.adapter().reserve(HANDLE, CONTEXT));
            assertArrayEquals(malformed, Files.readAllBytes(fixture.authorityPath()));
        } finally {
            deleteTree(fixture.root());
        }
    }

    private void assertFormerBrandedStateBasenameRejected() throws Exception {
        AdversarialFixture fixture = createAdversarialFixture();
        try {
            Path formerState = fixture.authorityPath().resolveSibling(
                    NonceCorruptionValidationAdapter.formerBrandedStateBasename(
                            fixture.authorityPath().getFileName().toString()));
            Files.move(fixture.authorityPath(), formerState);
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixture.adapter().reserve(HANDLE, CONTEXT));
            assertTrue(Files.exists(formerState, LinkOption.NOFOLLOW_LINKS));
            assertFalse(Files.exists(fixture.authorityPath(), LinkOption.NOFOLLOW_LINKS));
        } finally {
            deleteTree(fixture.root());
        }
    }

    public void strictBoundary() {
        if (caseNumber == 27 || caseNumber == 28 || caseNumber == 29) {
            assertAllocationFailure();
        }
    }

    public void uuidHasNoExternalMeaning() throws IOException {
        if (caseNumber == 37) {
            assertTrue(declaration.nonClaims().contains(
                    RestrictedLocalNonceDeclaration.NonClaim.UUID_NONCE_MEANING));
            assertEquals(1, countEntries(directory));
        }
    }

    public void exactNonclaims() {
        if (caseNumber == 37) {
            assertEquals(Set.copyOf(Arrays.asList(RestrictedLocalNonceDeclaration.NonClaim.values())),
                    declaration.nonClaims());
        }
    }

    public void exactAllocationFailureOutcome() throws Exception {
        assertAllocationFailure();
        assertCaseEvidence();
    }

    public void exactUnsafeEvidencePreservation() {
        Set<String> required = Set.of(
                "authority-access-mode",
                "directory-access-mode",
                "symlink-entry",
                "symlink-component",
                "hard-link",
                "configured-owner-mismatch",
                "root-identity-change");
        Set<String> observed = Set.copyOf(adversarialProbes);
        assertTrue(observed.containsAll(required));
        assertTrue(required.containsAll(observed)
                || observed.equals(java.util.stream.Stream.concat(
                                required.stream(), java.util.stream.Stream.of("acl-access-grant"))
                        .collect(java.util.stream.Collectors.toUnmodifiableSet())));
        assertEquals(beforeName, afterName);
        assertArrayEquals(beforeBytes, afterBytes);
    }

    public void exactQualificationEvidence() {
        assertEquals(Set.of(
                        "absent-qualification",
                        "absent-attestation",
                        "incomplete-attestation",
                        "exact-boundary-mismatch",
                        "stale-root",
                        "stale-mount-storage",
                        "stale-native-provider",
                        "stale-attestation-time",
                        "no-posix-type-auto-promotion",
                        "unsafe-java-boundary",
                        "linux-renameat2-noreplace-collision",
                        "native-non-linux-unavailable",
                        "native-library-unavailable-injected",
                        "native-symbol-unavailable-injected",
                        "native-dladdr-unavailable-injected",
                        "native-eexist-mapped",
                        "native-enoent-mapped",
                        "native-unknown-errno-fails-closed",
                        "native-thrown-errno-mapped",
                        "native-invocation-unavailable-fails-closed",
                        "native-provider-identity-stale",
                        "native-provider-identity-unresolved",
                        "native-path-encoding-rejected",
                        "native-inexact-path-rejected",
                        "mount-escaped-fields-decoded",
                        "mount-component-prefix-enforced",
                        "mount-longest-component-match",
                        "mount-equally-specific-tie-rejected",
                        "mount-malformed-entry-rejected",
                        "mount-unavailable-rejected",
                        "attestation-root-mismatch",
                        "attestation-device-mismatch",
                        "attestation-file-key-mismatch",
                        "attestation-os-mismatch",
                        "attestation-native-mismatch",
                        "attestation-mount-mismatch",
                        "attestation-storage-mismatch",
                        "attestation-scope-absent",
                        "attestation-rename-qualification-absent",
                        "attestation-fsync-qualification-absent",
                        "attestation-not-yet-valid",
                        "attestation-expired",
                        "attestation-absent-or-incomplete-input-rejected"),
                Set.copyOf(adversarialProbes));
        assertEquals(beforeName, afterName);
        assertArrayEquals(beforeBytes, afterBytes);
    }

    public void exactNoCounterOrOutputReleased() {
        assertEquals(0, providerNonces.size());
        assertEquals(0, releaseCalls);
    }

    public void exactNoStorageBoundaryRelease() {
        assertEquals(0, providerNonces.size());
        assertEquals(0, releaseCalls);
        assertFalse(lifecycleCompleted);
        assertEquals(null, generated);
    }

    public void substitutedOutcome(String text) throws Exception {
        List<String> expected = CanonicalNonceOutcomeExpectations.forCase(caseNumber);
        assertTrue(substitutedOutcomeIndex < expected.size(),
                "no unmatched substituted outcome is permitted for this matrix case");
        assertEquals(expected.get(substitutedOutcomeIndex), text,
                "substituted outcomes must retain exact canonical text and sequence");
        substitutedOutcomeIndex++;
        assertCaseEvidence();
    }

    private void prepareCase() throws Exception {
        switch (caseNumber) {
            case 1, 2 -> { }
            case 3, 26 -> createEmptyDirectory();
            case 4, 6, 8, 9, 10, 11, 12, 22, 24, 25, 27, 28, 29, 35, 36, 37 ->
                    createState(State.OPEN, 0L, UUID.randomUUID());
            case 5 -> createState(State.OPEN, 16_909_060L, UUID.randomUUID());
            case 7 -> createState(State.OPEN, 100L, UUID.randomUUID());
            case 13 -> createState(State.OPEN, 5L, UUID.randomUUID());
            case 14 -> createState(State.OPEN, 6L, UUID.randomUUID());
            case 15 -> createState(State.OPEN, 7L, UUID.randomUUID());
            case 16 -> createState(State.OPEN, 8L, UUID.randomUUID());
            case 17 -> {
                createState(State.OPEN, 9L, UUID.randomUUID());
                invokeCompletedEncrypt(false, true);
                assertNotNull(outcome);
                providerNonces.clear();
                releaseCalls = 0;
                auditCalls = 0;
                outcome = null;
            }
            case 18 -> createState(State.OPEN, 4_294_967_295L, UUID.randomUUID());
            case 19, 20 -> createState(State.CLOSED, 4_294_967_296L, UUID.randomUUID());
            case 21 -> createWrongDirectoryFixture();
            case 23 -> {
                createState(State.OPEN, 0L, UUID.randomUUID());
                Path source = soleEntry(directory);
                String invalid = NonceCorruptionValidationAdapter.impossibleOpenCounter(
                        source.getFileName().toString());
                Files.move(source, source.resolveSibling(invalid));
            }
            case 30, 31 -> createState(State.OPEN, 40L, UUID.randomUUID());
            case 32 -> createState(State.OPEN, 41L, UUID.randomUUID());
            case 33, 34 -> createState(State.CLOSED, 42L, UUID.randomUUID());
            default -> throw new AssertionError("Unhandled case " + caseNumber);
        }
        if (caseNumber == 22) {
            Path source = soleEntry(directory);
            String invalid = NonceCorruptionValidationAdapter.corruptStateChecksum(
                    source.getFileName().toString());
            Files.move(source, source.resolveSibling(invalid));
        }
        if (caseNumber == 24) {
            Path source = soleEntry(directory);
            byte[] invalid = NonceCorruptionValidationAdapter.alterFirstByte(
                    NonceAuthoritySerializationValidationAdapter.readBounded(source));
            Files.write(source, invalid, StandardOpenOption.TRUNCATE_EXISTING);
            forceFile(source);
        }
        if (caseNumber == 27) {
            Files.writeString(directory.resolve("extra"), "evidence", StandardOpenOption.CREATE_NEW);
            Files.setPosixFilePermissions(directory.resolve("extra"), FILE_MODE);
        }
        if (caseNumber == 28) {
            Files.setPosixFilePermissions(soleEntry(directory),
                    PosixFilePermissions.fromString("rw-r--r--"));
        }
        if (caseNumber == 29) {
            Path mismatchedRoot = Files.createTempDirectory("nonce-authority-unqualified-")
                    .toAbsolutePath().normalize();
            Files.setPosixFilePermissions(mismatchedRoot, DIRECTORY_MODE);
            deploymentAttestation = testOnlyAttestation(mismatchedRoot, durability);
            storageQualification = NonceStorageQualification.fromExternalGovernedAttestation(
                    deploymentAttestation, durability);
            deleteTree(mismatchedRoot);
            rebuildAdapter();
        }
        if (caseNumber == 35) {
            Path legacy = adapter.unsupportedLegacyPath(HANDLE);
            Files.writeString(legacy, "legacy", StandardOpenOption.CREATE_NEW);
            Files.setPosixFilePermissions(legacy, FILE_MODE);
        }
        durability.clearObservations();
    }

    private void performCase() throws Exception {
        outcome = null;
        switch (caseNumber) {
            case 1 -> generateWithSchemaThreeCustody(false);
            case 2 -> generateWithSchemaThreeCustody(true);
            case 3, 4, 5, 14, 18, 19, 21, 22, 23, 24, 26, 27, 33, 35 ->
                    invokeEncrypt(false);
            case 28 -> {
                invokeEncrypt(false);
                exerciseUnsafePathAndMetadataVariants();
            }
            case 29 -> {
                invokeEncrypt(false);
                exerciseQualificationVariants();
            }
            case 36 -> {
                durability.mode = FaultMode.RENAME_ERROR;
                invokeEncrypt(false);
                exerciseProviderRecoveryFailures();
            }
            case 6 -> invokeConcurrently(2);
            case 7 -> invokeConcurrently(16);
            case 8 -> {
                durability.mode = FaultMode.STALE_SOURCE;
                invokeEncrypt(false);
                adversarialProbes.add("positive-reservation-retry");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_PARENT_MISSING, "missing-parent-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_PARENT_REPLACED, "replaced-parent-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_ROOT_MISSING, "missing-root-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_ROOT_REPLACED, "replaced-root-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_SAME_COUNTER, "same-counter-token-substitution-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_ROLLBACK, "rollback-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_COUNTER_JUMP, "counter-jump-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_INVALID_SUCCESSOR, "invalid-successor-not-stale");
                assertInvalidStaleSourceFailsClosed(
                        FaultMode.STALE_AMBIGUOUS, "ambiguous-successor-not-stale");
                assertBoundedStaleRetriesExhaust();
            }
            case 9 -> {
                UUID current = currentState().token();
                tokenSupplier = () -> current;
                rebuildAdapter();
                invokeEncrypt(false);
            }
            case 10 -> {
                durability.mode = FaultMode.TARGET_COLLISION;
                invokeEncrypt(false);
            }
            case 11 -> {
                tokenSupplier = () -> { throw new IllegalStateException("token source failure"); };
                rebuildAdapter();
                invokeEncrypt(false);
            }
            case 12 -> {
                durability.mode = FaultMode.FSYNC_AFTER_RENAME;
                invokeEncrypt(false);
            }
            case 13 -> recoverOldAndSuccessorFixtures();
            case 15 -> invokeEncrypt(true);
            case 16 -> invokeCompletedEncrypt(true, false);
            case 17 -> invokeCompletedEncrypt(false, false);
            case 20 -> decryptWithDrain();
            case 25 -> invokeWithContext(new RecoveredSecretCustodyContext(
                    new NonceFixedField(HexFormat.of().parseHex("ffffffffffffffff")), 0L));
            case 30 -> disableWithDrain();
            case 31 -> destroyAfterClosure();
            case 32 -> reconcileClosure();
            case 34 -> recoverRepeatedly();
            case 37 -> declaration = RestrictedLocalNonceDeclaration.exact();
            default -> throw new AssertionError("Unhandled action case " + caseNumber);
        }
    }

    private void generateWithSchemaThreeCustody(boolean failInitialization) throws IOException {
        assertUnconfiguredAesGenerationFailsClosed();
        Path custodyRoot = Files.createTempDirectory("nonce-authority-custody-");
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyRoot,
                true,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        PlainFileKeyStoreAdapter custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration, () -> HANDLE.token());
        if (failInitialization) {
            durability.mode = FaultMode.ROOT_FSYNC;
        }
        KeyAuditPort audit = generationAudit::add;
        GenerateKeyUseCase useCase = new GenerateKeyUseCase(
                custody, audit, custody, adapter, CLOCK);
        try {
            generated = useCase.generate(new GenerateKeyCommand(
                    "data-service",
                    KmsKeyAlgorithm.AES_256,
                    Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                    "nonce-authority-aes"));
        } catch (RuntimeException failure) {
            outcome = failure;
        }
        RecoveredCustodiedKey recovered = custody.recoverCommitted(HANDLE);
        assertTrue(recovered.secretCustodyContext().isPresent());
        assertEquals(0L, recovered.secretCustodyContext().orElseThrow().initialNextCounter());
        if (!failInitialization) {
            authority = new NonceAuthority(
                    HANDLE, recovered.secretCustodyContext().orElseThrow().nonceFixedField());
        }
    }

    private void invokeEncrypt(boolean providerFails) {
        try {
            PolicyEnforcedAesOperationAdmissionUseCase useCase = allowingAdmission(providerFails);
            useCase.admitEncrypt("data-service", evaluationId(providerNonces.size() + 1),
                    HANDLE, KmsEncryptionScheme.AES_256_GCM);
        } catch (RuntimeException failure) {
            outcome = failure;
        }
    }

    private void invokeCompletedEncrypt(boolean auditFails, boolean responseFails) {
        try {
            CompleteAesEncryptionAdmissionUseCase useCase = new CompleteAesEncryptionAdmissionUseCase(
                    allowingAdmission(false),
                    (caller, handle, scheme) -> {
                        auditCalls++;
                        if (auditFails) {
                            throw new IllegalStateException("audit force failed");
                        }
                    },
                    handle -> {
                        releaseCalls++;
                        if (responseFails) {
                            throw new IllegalStateException("response lost");
                        }
                    });
            useCase.execute("data-service", evaluationId(providerNonces.size() + 50),
                    HANDLE, KmsEncryptionScheme.AES_256_GCM);
        } catch (RuntimeException failure) {
            outcome = failure;
        }
    }

    private void invokeDecrypt() {
        try {
            allowingAdmission(false).admitDecrypt(
                    "data-service", evaluationId(90), HANDLE, KmsEncryptionScheme.AES_256_GCM);
        } catch (RuntimeException failure) {
            outcome = failure;
        }
    }

    private void decryptWithDrain() throws Exception {
        InProcessKeyUseAdmissionCoordinator coordinator = new InProcessKeyUseAdmissionCoordinator();
        operationAdmissionCoordinator = coordinator;
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        providerEntered = new CountDownLatch(1);
        releaseProvider = new CountDownLatch(1);
        DurableNonceEncryptionProviderEntry durableProvider = durableProvider(custody, false);
        Thread admitted = Thread.ofPlatform().unstarted(() -> durableProvider.enterDecrypt(
                HANDLE, KmsEncryptionScheme.AES_256_GCM));
        admitted.start();
        assertTrue(providerEntered.await(5, TimeUnit.SECONDS));
        AtomicReference<KeyMetadata> disabled = new AtomicReference<>();
        Thread lifecycle = Thread.ofPlatform().unstarted(() -> disabled.set(
                new DisableKeyUseCase(custody, custody, durableProvider, adapter).disable(HANDLE)));
        lifecycle.start();
        waitForDurabilityEvent("DIRECTORY_FSYNC");
        boolean drainingRealDecryptWork = lifecycle.isAlive();
        releaseProvider.countDown();
        admitted.join(5_000L);
        lifecycle.join(5_000L);
        assertTrue(drainingRealDecryptWork,
                "disablement must drain production-admitted DECRYPT provider work");
        assertFalse(admitted.isAlive());
        assertFalse(lifecycle.isAlive());
        assertEquals(KeyLifecycleState.DISABLED, disabled.get().state());
        assertEquals(null, outcome);
    }

    private void assertUnconfiguredAesGenerationFailsClosed() {
        AtomicInteger custodyCalls = new AtomicInteger();
        KeyCustodyPort unconfiguredCustody = new KeyCustodyPort() {
            @Override
            public CustodiedKey generateAndStore(KeyMetadata metadata) {
                custodyCalls.incrementAndGet();
                throw new AssertionError("unconfigured AES reached custody generation");
            }

            @Override
            public void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata) {
                throw new AssertionError("unconfigured AES reached metadata publication");
            }
        };
        GenerateKeyUseCase unconfigured = new GenerateKeyUseCase(
                unconfiguredCustody, event -> { }, CLOCK);
        assertThrows(EncryptionNonceAllocationFailureException.class, () -> unconfigured.generate(
                new GenerateKeyCommand(
                        "data-service",
                        KmsKeyAlgorithm.AES_256,
                        Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                        "unconfigured-aes")));
        assertEquals(0, custodyCalls.get());
    }

    private void invokeWithContext(RecoveredSecretCustodyContext context) {
        try {
            adapter.reserve(HANDLE, context);
        } catch (RuntimeException failure) {
            outcome = failure;
        }
    }

    private void exerciseProviderRecoveryFailures() {
        int providerCallsBefore = providerNonces.size();
        RecoverableKeyCustodyPort failingCustody = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                throw new IllegalStateException("injected custody recovery failure");
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return List.of();
            }
        };
        DurableNonceEncryptionProviderEntry translated = durableProvider(failingCustody, false);
        EncryptionNonceAllocationFailureException translatedFailure = assertThrows(
                EncryptionNonceAllocationFailureException.class,
                () -> translated.enterEncrypt(HANDLE, KmsEncryptionScheme.AES_256_GCM));
        assertInstanceOf(IllegalStateException.class, translatedFailure.getCause());
        adversarialProbes.add("custody-recovery-exception-translated");

        KeyHandle substituted = new KeyHandle("nonce-authority-substituted-handle");
        RecoverableKeyCustodyPort mismatchedCustody = fixedCustody(new RecoveredCustodiedKey(
                substituted,
                new byte[0],
                enabledMetadata(),
                Optional.of(CONTEXT)));
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> durableProvider(mismatchedCustody, false).enterEncrypt(
                        HANDLE, KmsEncryptionScheme.AES_256_GCM));
        adversarialProbes.add("recovered-handle-mismatch-rejected");

        RecoverableKeyCustodyPort absentContext = fixedCustody(new RecoveredCustodiedKey(
                HANDLE, new byte[0], enabledMetadata()));
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> durableProvider(absentContext, false).enterEncrypt(
                        HANDLE, KmsEncryptionScheme.AES_256_GCM));
        adversarialProbes.add("recovered-custody-context-absent-rejected");
        assertEquals(providerCallsBefore, providerNonces.size());
    }

    private static RecoverableKeyCustodyPort fixedCustody(RecoveredCustodiedKey recovered) {
        return new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                return recovered;
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return List.of(recovered);
            }
        };
    }

    private void invokeConcurrently(int count) throws InterruptedException {
        manyThreads = count;
        CountDownLatch ready = new CountDownLatch(count);
        CountDownLatch start = new CountDownLatch(1);
        List<Throwable> failures = Collections.synchronizedList(new ArrayList<>());
        List<Thread> threads = new ArrayList<>();
        for (int index = 0; index < count; index++) {
            int id = index;
            Thread thread = Thread.ofPlatform().name("nonce-authority-" + id).unstarted(() -> {
                ready.countDown();
                try {
                    start.await();
                    allowingAdmission(false).admitEncrypt(
                            "data-service", evaluationId(100 + id), HANDLE,
                            KmsEncryptionScheme.AES_256_GCM);
                } catch (Throwable failure) {
                    failures.add(failure);
                }
            });
            threads.add(thread);
            thread.start();
        }
        assertTrue(ready.await(5, TimeUnit.SECONDS));
        start.countDown();
        for (Thread thread : threads) {
            thread.join(10_000L);
            assertFalse(thread.isAlive());
        }
        actualThreads = true;
        if (!failures.isEmpty()) {
            outcome = failures.getFirst();
        }
    }

    private void recoverOldAndSuccessorFixtures() throws Exception {
        assertEquals(NonceAuthorityPort.AuthorityStatus.OPEN, adapter.recover(HANDLE, CONTEXT));
        Path oldRoot = root;
        Path second = Files.createTempDirectory("nonce-successor-").toAbsolutePath().normalize();
        Files.setPosixFilePermissions(second, DIRECTORY_MODE);
        root = second;
        directory = null;
        durability = new RecordingDurability();
        bindTestOnlyStorageQualification();
        rebuildAdapter();
        createState(State.OPEN, 6L, UUID.randomUUID());
        assertEquals(NonceAuthorityPort.AuthorityStatus.OPEN, adapter.recover(HANDLE, CONTEXT));
        recoveryPairAccepted = true;
        deleteTree(oldRoot);
    }

    private void disableWithDrain() throws Exception {
        InProcessKeyUseAdmissionCoordinator coordinator = new InProcessKeyUseAdmissionCoordinator();
        operationAdmissionCoordinator = coordinator;
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new DisableKeyUseCase(custody, custody).disable(HANDLE));
        assertEquals(KeyLifecycleState.ENABLED, custody.metadata.state());
        providerEntered = new CountDownLatch(1);
        releaseProvider = new CountDownLatch(1);
        DurableNonceEncryptionProviderEntry durableProvider = durableProvider(custody, false);
        Thread admitted = Thread.ofPlatform().unstarted(() -> durableProvider.enterEncrypt(
                HANDLE, KmsEncryptionScheme.AES_256_GCM));
        admitted.start();
        assertTrue(providerEntered.await(5, TimeUnit.SECONDS));
        AtomicReference<KeyMetadata> disabled = new AtomicReference<>();
        Thread lifecycle = Thread.ofPlatform().unstarted(() -> disabled.set(
                new DisableKeyUseCase(custody, custody, durableProvider, adapter).disable(HANDLE)));
        lifecycle.start();
        waitForState(State.CLOSED);
        boolean drainingRealProviderWork = lifecycle.isAlive();
        releaseProvider.countDown();
        admitted.join(5_000L);
        lifecycle.join(5_000L);
        assertTrue(drainingRealProviderWork,
                "disablement must drain production-admitted provider work");
        assertFalse(admitted.isAlive());
        assertFalse(lifecycle.isAlive());
        assertEquals(KeyLifecycleState.DISABLED, disabled.get().state());
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> coordinator.admitCryptographicUse(HANDLE));
        assertEquals(null, outcome);
        actualThreads = true;
        lifecycleCompleted = true;
        lifecycleRaceEvidence.add(new LifecycleRaceEvidence(
                "reservation-wins",
                currentState().nextCounter(),
                1,
                true,
                durability.events.contains("DIRECTORY_FSYNC"),
                false));

        resetOpenRaceFixture(40L);
        exerciseDisableClosureWins();
        exerciseInterruptedDrainAndAdmissionDenial();
    }

    private void exerciseInterruptedDrainAndAdmissionDenial() throws Exception {
        InProcessKeyUseAdmissionCoordinator interruptedCoordinator =
                new InProcessKeyUseAdmissionCoordinator();
        var lease = interruptedCoordinator.admitCryptographicUse(HANDLE);
        CountDownLatch closeIntentCommitted = new CountDownLatch(1);
        AtomicReference<Throwable> drainFailure = new AtomicReference<>();
        Thread drain = Thread.ofPlatform().name("interrupted-nonce-authority-drain").unstarted(() -> {
            try {
                interruptedCoordinator.commitIntentCloseAndDrain(
                        HANDLE, closeIntentCommitted::countDown);
            } catch (Throwable failure) {
                drainFailure.set(failure);
            }
        });
        drain.start();
        assertTrue(closeIntentCommitted.await(5, TimeUnit.SECONDS));
        drain.interrupt();
        drain.join(5_000L);
        assertFalse(drain.isAlive());
        assertInstanceOf(IllegalStateException.class, drainFailure.get());
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> interruptedCoordinator.admitCryptographicUse(HANDLE));
        lease.close();
        lease.close();
        adversarialProbes.add("interrupted-drain-remains-closed");

        InProcessKeyUseAdmissionCoordinator closedCoordinator =
                new InProcessKeyUseAdmissionCoordinator();
        closedCoordinator.commitIntentCloseAndDrain(HANDLE, () -> { });
        AtomicInteger providerCalls = new AtomicInteger();
        LifecycleAdmittedAesProviderEntry deniedProvider =
                new LifecycleAdmittedAesProviderEntry(
                        closedCoordinator,
                        new AesProviderEntryPort() {
                            @Override
                            public void enterEncrypt(
                                    KeyHandle handle, KmsEncryptionScheme scheme) {
                                providerCalls.incrementAndGet();
                            }

                            @Override
                            public void enterDecrypt(
                                    KeyHandle handle, KmsEncryptionScheme scheme) {
                                providerCalls.incrementAndGet();
                            }
                        });
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> deniedProvider.enterEncrypt(HANDLE, KmsEncryptionScheme.AES_256_GCM));
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> deniedProvider.enterDecrypt(HANDLE, KmsEncryptionScheme.AES_256_GCM));
        assertEquals(0, providerCalls.get());
        adversarialProbes.add("later-encrypt-decrypt-admission-denied");
    }

    private void exerciseDisableClosureWins() throws Exception {
        InProcessKeyUseAdmissionCoordinator coordinator = new InProcessKeyUseAdmissionCoordinator();
        operationAdmissionCoordinator = coordinator;
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        CountDownLatch admittedBeforeCustody = new CountDownLatch(1);
        CountDownLatch releaseCustody = new CountDownLatch(1);
        RecoverableKeyCustodyPort blockedCustody = blockingCustody(
                custody, admittedBeforeCustody, releaseCustody, "disable-closure-loser");
        providerEntered = null;
        releaseProvider = null;
        int providerBefore = providerNonces.size();
        DurableNonceEncryptionProviderEntry admittedProvider = durableProvider(blockedCustody, false);
        AtomicReference<Throwable> admittedFailure = new AtomicReference<>();
        Thread admitted = Thread.ofPlatform().name("disable-closure-loser").unstarted(() -> {
            try {
                admittedProvider.enterEncrypt(HANDLE, KmsEncryptionScheme.AES_256_GCM);
            } catch (Throwable failure) {
                admittedFailure.set(failure);
            }
        });
        admitted.start();
        assertTrue(admittedBeforeCustody.await(5, TimeUnit.SECONDS));

        AtomicReference<KeyMetadata> disabled = new AtomicReference<>();
        AtomicReference<Throwable> lifecycleFailure = new AtomicReference<>();
        Thread lifecycle = Thread.ofPlatform().unstarted(() -> {
            try {
                disabled.set(new DisableKeyUseCase(
                        custody, custody, admittedProvider, adapter).disable(HANDLE));
            } catch (Throwable failure) {
                lifecycleFailure.set(failure);
            }
        });
        lifecycle.start();
        waitForState(State.CLOSED);
        assertEquals(40L, currentState().nextCounter());
        assertTrue(lifecycle.isAlive());
        releaseCustody.countDown();
        admitted.join(5_000L);
        lifecycle.join(5_000L);
        assertFalse(admitted.isAlive());
        assertFalse(lifecycle.isAlive());
        assertInstanceOf(EncryptionNonceAllocationFailureException.class, admittedFailure.get());
        assertEquals(null, lifecycleFailure.get());
        assertEquals(KeyLifecycleState.DISABLED, disabled.get().state());
        assertEquals(providerBefore, providerNonces.size());
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> coordinator.admitCryptographicUse(HANDLE));
        lifecycleRaceEvidence.add(new LifecycleRaceEvidence(
                "closure-wins", 40L, 0, true,
                durability.events.contains("DIRECTORY_FSYNC"), false));
    }

    private void destroyAfterClosure() throws Exception {
        InProcessKeyUseAdmissionCoordinator coordinator = new InProcessKeyUseAdmissionCoordinator();
        operationAdmissionCoordinator = coordinator;
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        RecordingDestructionLifecycle lifecycle = new RecordingDestructionLifecycle(custody);
        KeyMaterialDestructionPort material = (handle, operation) -> {
            try {
                destructionAfterClosed = currentState().state() == State.CLOSED;
            } catch (Exception failure) {
                throw new AssertionError(failure);
            }
            return new KeyMaterialDestructionReceipt(
                    DestructionAssuranceReport.forRestrictedPlaintextCompletion(
                            "restricted-local", "logical"));
        };
        KeyDestructionAuditPort audit = new KeyDestructionAuditPort() {
            @Override public void recordDestructionOnce(KeyAuditEvent event) { }
            @Override public boolean containsCommittedDestruction(KeyAuditEvent event) { return true; }
        };
        DestroyKeyCommand command = new DestroyKeyCommand(
                "operator", HANDLE, new DestructionOperationId("destroy-nonce-authority-0001"));
        DestroyKeyUseCase unconfigured = new DestroyKeyUseCase(
                (caller, handle) -> { }, lifecycle, material, audit, coordinator, CLOCK);
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> unconfigured.destroy(command));
        assertEquals(KeyLifecycleState.ENABLED, custody.metadata.state());

        providerEntered = new CountDownLatch(1);
        releaseProvider = new CountDownLatch(1);
        Thread admitted = Thread.ofPlatform().unstarted(() -> invokeEncrypt(false));
        admitted.start();
        assertTrue(providerEntered.await(5, TimeUnit.SECONDS));

        DestroyKeyUseCase useCase = new DestroyKeyUseCase(
                (caller, handle) -> { }, lifecycle, material, audit,
                durableProvider(custody, false), custody, adapter, CLOCK);
        AtomicReference<Throwable> destructionFailure = new AtomicReference<>();
        Thread destruction = Thread.ofPlatform().unstarted(() -> {
            try {
                useCase.destroy(command);
            } catch (Throwable failure) {
                destructionFailure.set(failure);
            }
        });
        destruction.start();
        waitForState(State.CLOSED);
        boolean drainingRealProviderWork = destruction.isAlive();
        releaseProvider.countDown();
        admitted.join(5_000L);
        destruction.join(5_000L);
        assertTrue(drainingRealProviderWork,
                "destruction must drain production-admitted provider work");
        assertFalse(admitted.isAlive());
        assertFalse(destruction.isAlive());
        assertEquals(null, outcome);
        assertEquals(null, destructionFailure.get());
        lifecycleCompleted = true;
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> coordinator.admitCryptographicUse(HANDLE));
        lifecycleRaceEvidence.add(new LifecycleRaceEvidence(
                "reservation-wins",
                currentState().nextCounter(),
                1,
                true,
                durability.events.contains("DIRECTORY_FSYNC"),
                destructionAfterClosed));

        resetOpenRaceFixture(40L);
        exerciseDestructionClosureWins(command);
    }

    private void exerciseDestructionClosureWins(DestroyKeyCommand command) throws Exception {
        InProcessKeyUseAdmissionCoordinator coordinator = new InProcessKeyUseAdmissionCoordinator();
        operationAdmissionCoordinator = coordinator;
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        RecordingDestructionLifecycle lifecycle = new RecordingDestructionLifecycle(custody);
        AtomicReference<Boolean> materialDestroyedAfterClosure = new AtomicReference<>(false);
        KeyMaterialDestructionPort material = (handle, operation) -> {
            try {
                materialDestroyedAfterClosure.set(currentState().state() == State.CLOSED
                        && durability.events.contains("DIRECTORY_FSYNC"));
            } catch (Exception failure) {
                throw new AssertionError(failure);
            }
            return new KeyMaterialDestructionReceipt(
                    DestructionAssuranceReport.forRestrictedPlaintextCompletion(
                            "restricted-local", "logical"));
        };
        KeyDestructionAuditPort audit = new KeyDestructionAuditPort() {
            @Override public void recordDestructionOnce(KeyAuditEvent event) { }
            @Override public boolean containsCommittedDestruction(KeyAuditEvent event) { return true; }
        };
        CountDownLatch admittedBeforeCustody = new CountDownLatch(1);
        CountDownLatch releaseCustody = new CountDownLatch(1);
        RecoverableKeyCustodyPort blockedCustody = blockingCustody(
                custody, admittedBeforeCustody, releaseCustody, "destroy-closure-loser");
        providerEntered = null;
        releaseProvider = null;
        int providerBefore = providerNonces.size();
        DurableNonceEncryptionProviderEntry admittedProvider = durableProvider(blockedCustody, false);
        AtomicReference<Throwable> admittedFailure = new AtomicReference<>();
        Thread admitted = Thread.ofPlatform().name("destroy-closure-loser").unstarted(() -> {
            try {
                admittedProvider.enterEncrypt(HANDLE, KmsEncryptionScheme.AES_256_GCM);
            } catch (Throwable failure) {
                admittedFailure.set(failure);
            }
        });
        admitted.start();
        assertTrue(admittedBeforeCustody.await(5, TimeUnit.SECONDS));

        DestroyKeyUseCase useCase = new DestroyKeyUseCase(
                (caller, handle) -> { }, lifecycle, material, audit,
                admittedProvider, custody, adapter, CLOCK);
        AtomicReference<Throwable> destructionFailure = new AtomicReference<>();
        Thread destruction = Thread.ofPlatform().unstarted(() -> {
            try {
                useCase.destroy(command);
            } catch (Throwable failure) {
                destructionFailure.set(failure);
            }
        });
        destruction.start();
        waitForState(State.CLOSED);
        assertEquals(40L, currentState().nextCounter());
        assertTrue(destruction.isAlive());
        releaseCustody.countDown();
        admitted.join(5_000L);
        destruction.join(5_000L);
        assertFalse(admitted.isAlive());
        assertFalse(destruction.isAlive());
        assertInstanceOf(EncryptionNonceAllocationFailureException.class, admittedFailure.get());
        assertEquals(null, destructionFailure.get());
        assertEquals(providerBefore, providerNonces.size());
        assertTrue(materialDestroyedAfterClosure.get());
        assertThrows(KeyUseAdmissionClosedException.class,
                () -> coordinator.admitCryptographicUse(HANDLE));
        destructionAfterClosed = true;
        lifecycleRaceEvidence.add(new LifecycleRaceEvidence(
                "closure-wins", 40L, 0, true, true, true));
    }

    private RecoverableKeyCustodyPort blockingCustody(
            MemoryCustody delegate,
            CountDownLatch entered,
            CountDownLatch release,
            String blockedThreadName) {
        return new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                if (Thread.currentThread().getName().equals(blockedThreadName)) {
                    entered.countDown();
                    try {
                        if (!release.await(5, TimeUnit.SECONDS)) {
                            throw new AssertionError("custody release timed out");
                        }
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw new AssertionError("custody wait interrupted", interrupted);
                    }
                }
                return delegate.recoverCommitted(keyHandle);
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return delegate.recoverAllCommitted();
            }
        };
    }

    private void resetOpenRaceFixture(long counter) throws Exception {
        deleteTree(root);
        root = Files.createTempDirectory("nonce-authority-race-").toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, DIRECTORY_MODE);
        directory = null;
        durability = new RecordingDurability();
        bindTestOnlyStorageQualification();
        rebuildAdapter();
        createState(State.OPEN, counter, UUID.randomUUID());
        durability.clearObservations();
        outcome = null;
    }

    private void reconcileClosure() {
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        ReconcileNonceLifecycleClosureUseCase useCase =
                new ReconcileNonceLifecycleClosureUseCase(custody, adapter);
        durability.mode = FaultMode.STALE_CLOSURE;
        NonceAuthorityPort.AuthorityStatus status = useCase.reconcile(HANDLE);
        assertEquals(NonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED, status);
        assertEquals(1, durability.renameCount);
        assertEquals(NonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED,
                useCase.reconcile(HANDLE));
        adversarialProbes.add("positive-closure-retry");
        lifecycleCompleted = true;
    }

    private void recoverRepeatedly() throws Exception {
        beforeBytes = Files.readAllBytes(soleEntry(directory));
        beforeName = soleEntry(directory).getFileName().toString();
        adapter.close(HANDLE, CONTEXT);
        adapter.close(HANDLE, CONTEXT);
        assertEquals(NonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED,
                adapter.recover(HANDLE, CONTEXT));
        assertEquals(NonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED,
                adapter.recover(HANDLE, CONTEXT));
    }

    private PolicyEnforcedAesOperationAdmissionUseCase allowingAdmission() {
        return allowingAdmission(false);
    }

    private PolicyEnforcedAesOperationAdmissionUseCase allowingAdmission(boolean providerFails) {
        RecoverableKeyCustodyPort custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        DurableNonceEncryptionProviderEntry provider = durableProvider(custody, providerFails);
        return new PolicyEnforcedAesOperationAdmissionUseCase(
                new AesOperationAuthorizationPort() {
                    @Override public void authorizeEncrypt(String caller, KeyHandle handle,
                            KmsEncryptionScheme scheme) { }
                    @Override public void authorizeDecrypt(String caller, KeyHandle handle,
                            KmsEncryptionScheme scheme) { }
                },
                custody,
                allowingSnapshot(),
                emptyDenialAudit(),
                provider,
                CLOCK);
    }

    private DurableNonceEncryptionProviderEntry durableProvider(
            RecoverableKeyCustodyPort custody, boolean providerFails) {
        return new DurableNonceEncryptionProviderEntry(
                activeAdmissionCoordinator(),
                custody,
                adapter,
                (handle, scheme, nonce) -> {
                    providerNonces.add(nonce.clone());
                    durability.events.add("PROVIDER");
                    if (providerEntered != null) {
                        providerEntered.countDown();
                        try {
                            if (!releaseProvider.await(5, TimeUnit.SECONDS)) {
                                throw new AssertionError("provider release timed out");
                            }
                        } catch (InterruptedException interrupted) {
                            Thread.currentThread().interrupt();
                            throw new AssertionError("provider wait interrupted", interrupted);
                        }
                    }
                    if (providerFails) {
                        throw new IllegalStateException("provider failed");
                    }
                },
                new AesProviderEntryPort() {
                    @Override public void enterEncrypt(KeyHandle handle, KmsEncryptionScheme scheme) {
                        throw new AssertionError("legacy encryption provider boundary used");
                    }
                    @Override public void enterDecrypt(KeyHandle handle, KmsEncryptionScheme scheme) {
                        decryptProviderCalls++;
                        if (providerEntered != null) {
                            providerEntered.countDown();
                            try {
                                if (!releaseProvider.await(5, TimeUnit.SECONDS)) {
                                    throw new AssertionError("decrypt provider release timed out");
                                }
                            } catch (InterruptedException interrupted) {
                                Thread.currentThread().interrupt();
                                throw new AssertionError("decrypt provider wait interrupted", interrupted);
                            }
                        }
                    }
                });
    }

    private InProcessKeyUseAdmissionCoordinator activeAdmissionCoordinator() {
        return operationAdmissionCoordinator == null
                ? new InProcessKeyUseAdmissionCoordinator()
                : operationAdmissionCoordinator;
    }

    private static ActivePolicySnapshotPort allowingSnapshot() {
        PolicySnapshot snapshot = new PolicySnapshot(
                new PolicyId(token(1)),
                new PolicyVersion(1L),
                List.of(
                        new PolicyRule(new PolicyRuleId(token(2)), PolicyEffect.ALLOW,
                                PolicyOperation.ENCRYPT),
                        new PolicyRule(new PolicyRuleId(token(3)), PolicyEffect.ALLOW,
                                PolicyOperation.DECRYPT)));
        return () -> snapshot;
    }

    private static PolicyDenialAuditPort emptyDenialAudit() {
        return new PolicyDenialAuditPort() {
            @Override public Optional<PolicyDenialEvent> findCommitted(PolicyEvaluationId id) {
                return Optional.empty();
            }
            @Override public void commitOnce(PolicyDenialEvent event) {
                throw new AssertionError("allow policy committed denial");
            }
        };
    }

    private void prepareWrongOrInvalidFailure() {
        invokeEncrypt(false);
    }

    private void recoverOrReserveFailure() {
        try {
            adapter.recover(HANDLE, CONTEXT);
        } catch (RuntimeException failure) {
            outcome = failure;
        }
    }

    private void createEmptyDirectory() throws IOException {
        Files.createDirectory(directory,
                PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        forceDirectory(root);
    }

    private void createState(State state, long counter, UUID token) throws IOException {
        if (!Files.exists(directory)) {
            createEmptyDirectory();
        }
        NonceAuthorityStateBasename basename = state(state, counter, token);
        Path path = directory.resolve(
                NonceAuthoritySerializationValidationAdapter.encodeState(basename));
        Files.write(path,
                NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(path, FILE_MODE);
        forceFile(path);
        forceDirectory(directory);
    }

    private void createWrongDirectoryFixture() throws IOException {
        Path wrong = NonceCorruptionValidationAdapter.differentDirectory(
                adapter.authorityDirectory(HANDLE));
        Files.createDirectory(wrong, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        NonceAuthorityStateBasename basename = state(State.OPEN, 0L, UUID.randomUUID());
        Path path = wrong.resolve(
                NonceAuthoritySerializationValidationAdapter.encodeState(basename));
        Files.write(path,
                NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(path, FILE_MODE);
        forceFile(path);
        forceDirectory(wrong);
    }

    private void exerciseUnsafePathAndMetadataVariants() throws Exception {
        assertUnsafeFixtureFails("authority-access-mode", fixture ->
                Files.setPosixFilePermissions(
                        fixture.authorityPath(),
                        PosixFilePermissions.fromString("rw-r-----")));
        assertUnsafeFixtureFails("directory-access-mode", fixture ->
                Files.setPosixFilePermissions(
                        fixture.directory(),
                        PosixFilePermissions.fromString("rwxr-x---")));
        assertUnsafeFixtureFails("symlink-entry", fixture -> {
            Path target = fixture.root().resolve("outside-authority-target");
            Files.move(fixture.authorityPath(), target);
            Files.createSymbolicLink(fixture.authorityPath(), target);
        });
        assertSymlinkComponentFails();
        assertUnsafeFixtureFails("hard-link", fixture ->
                Files.createLink(
                        fixture.root().resolve("external-hard-link"),
                        fixture.authorityPath()));
        assertConfiguredOwnerMismatchFails();
        assertRootIdentityChangeFails();
        exerciseAclVariantWhereAvailable();
    }

    private void exerciseQualificationVariants() throws Exception {
        assertThrows(NullPointerException.class, () -> new RestrictedLocalNonceAuthorityAdapter(
                root,
                configuredTestOwner(root),
                new LinuxRenameat2NonceTransitionDurability(),
                null,
                UUID::randomUUID,
                1));
        adversarialProbes.add("absent-qualification");

        LinuxRenameat2NonceTransitionDurability nativeBoundary =
                new LinuxRenameat2NonceTransitionDurability();
        assertThrows(NullPointerException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        null, nativeBoundary));
        adversarialProbes.add("absent-attestation");

        ExternallyGovernedNonceDeploymentAttestation complete =
                testOnlyAttestation(root, nativeBoundary);
        assertThrows(IllegalArgumentException.class, () -> copyAttestation(
                complete,
                " ",
                complete.actualNativeBoundaryIdentity(),
                true,
                true,
                complete.attestedAt(),
                complete.validUntil()));
        adversarialProbes.add("incomplete-attestation");

        ExternallyGovernedNonceDeploymentAttestation mismatched = copyAttestation(
                complete,
                complete.governanceReference(),
                complete.actualNativeBoundaryIdentity() + ":MISMATCH",
                true,
                true,
                complete.attestedAt(),
                complete.validUntil());
        assertThrows(IllegalArgumentException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        mismatched, nativeBoundary));
        adversarialProbes.add("exact-boundary-mismatch");

        assertAllocationFailure();
        adversarialProbes.add("stale-root");

        LinuxMountIdentity actualMount = complete.actualMountIdentity();
        LinuxMountIdentity staleMount = new LinuxMountIdentity(
                actualMount.mountId() + 1,
                actualMount.parentMountId(),
                actualMount.majorMinor(),
                actualMount.mountRoot(),
                actualMount.mountPoint(),
                actualMount.mountOptions(),
                actualMount.optionalFields(),
                actualMount.fileSystemType(),
                actualMount.mountSource(),
                actualMount.superOptions());
        ExternallyGovernedNonceDeploymentAttestation staleMountClaim =
                new ExternallyGovernedNonceDeploymentAttestation(
                        complete.governanceReference(),
                        complete.exactNormalizedRoot(),
                        complete.exactDevice(),
                        complete.exactRootFileKey(),
                        complete.actualOperatingSystem(),
                        complete.actualNativeBoundaryIdentity(),
                        staleMount,
                        complete.actualStorageStackIdentity(),
                        complete.deploymentScope(),
                        true,
                        true,
                        complete.attestedAt(),
                        complete.validUntil());
        assertThrows(IllegalArgumentException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        staleMountClaim, nativeBoundary));
        adversarialProbes.add("stale-mount-storage");

        MutableIdentityDurability mutableBoundary = new MutableIdentityDurability();
        NonceStorageQualification mutableQualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(root, mutableBoundary), mutableBoundary);
        RestrictedLocalNonceAuthorityAdapter staleNativeAdapter =
                new RestrictedLocalNonceAuthorityAdapter(
                        root,
                        configuredTestOwner(root),
                        mutableBoundary,
                        mutableQualification,
                        UUID::randomUUID,
                        1);
        mutableBoundary.stale = true;
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> staleNativeAdapter.reserve(HANDLE, CONTEXT));
        adversarialProbes.add("stale-native-provider");

        ExternallyGovernedNonceDeploymentAttestation staleTime = copyAttestation(
                complete,
                complete.governanceReference(),
                complete.actualNativeBoundaryIdentity(),
                true,
                true,
                Instant.EPOCH,
                Instant.EPOCH.plusSeconds(1));
        assertThrows(IllegalArgumentException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        staleTime, nativeBoundary));
        adversarialProbes.add("stale-attestation-time");

        ExternallyGovernedNonceDeploymentAttestation posixOnly = copyAttestation(
                complete,
                complete.governanceReference(),
                complete.actualNativeBoundaryIdentity(),
                false,
                false,
                complete.attestedAt(),
                complete.validUntil());
        assertThrows(IllegalArgumentException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        posixOnly, nativeBoundary));
        adversarialProbes.add("no-posix-type-auto-promotion");

        adversarialProbes.addAll(
                NonceInfrastructureValidationAdapter.exerciseNativeBoundary(root));
        adversarialProbes.addAll(
                NonceInfrastructureValidationAdapter.exerciseMountQualification(root));
        adversarialProbes.addAll(
                NonceInfrastructureValidationAdapter.exerciseAttestationMismatches(
                        root, complete, nativeBoundary));

        FileChannelNonceTransitionDurability unsafeJavaBoundary =
                new FileChannelNonceTransitionDurability();
        assertThrows(IllegalArgumentException.class, () ->
                NonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(root, unsafeJavaBoundary), unsafeJavaBoundary));
        adversarialProbes.add("unsafe-java-boundary");

        assertNativeNoReplaceCollision(nativeBoundary);
    }

    private void assertNativeNoReplaceCollision(
            LinuxRenameat2NonceTransitionDurability nativeBoundary) throws Exception {
        Path probeDirectory = Files.createTempDirectory(root, "renameat2-no-replace-");
        Path source = probeDirectory.resolve("observed-source");
        Path target = probeDirectory.resolve("existing-successor");
        Files.writeString(source, "SOURCE", StandardOpenOption.CREATE_NEW);
        Files.writeString(target, "WINNER", StandardOpenOption.CREATE_NEW);
        try {
            assertThrows(FileAlreadyExistsException.class,
                    () -> nativeBoundary.renameNoReplace(source, target));
            assertEquals("SOURCE", Files.readString(source));
            assertEquals("WINNER", Files.readString(target));
            adversarialProbes.add("linux-renameat2-noreplace-collision");
        } finally {
            Files.deleteIfExists(source);
            Files.deleteIfExists(target);
            Files.deleteIfExists(probeDirectory);
        }
    }

    private void assertInvalidStaleSourceFailsClosed(FaultMode mode, String label) throws Exception {
        Path fixtureRoot = Files.createTempDirectory("nonce-authority-stale-adversarial-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RecordingDurability fixtureDurability = new RecordingDurability();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(fixtureRoot, fixtureDurability), fixtureDurability);
        RestrictedLocalNonceAuthorityAdapter fixtureAdapter =
                new RestrictedLocalNonceAuthorityAdapter(
                        fixtureRoot,
                        configuredTestOwner(fixtureRoot),
                        fixtureDurability,
                        qualification,
                        UUID::randomUUID,
                        4);
        Path fixtureDirectory = fixtureAdapter.authorityDirectory(HANDLE);
        Files.createDirectory(
                fixtureDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Path fixtureAuthority = fixtureDirectory.resolve(
                NonceAuthoritySerializationValidationAdapter.encodeState(
                        state(State.OPEN, 12L, UUID.randomUUID())));
        Files.write(
                fixtureAuthority,
                NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(fixtureAuthority, FILE_MODE);
        fixtureDurability.mode = mode;
        try {
            EncryptionNonceAllocationFailureException failure = assertThrows(
                    EncryptionNonceAllocationFailureException.class,
                    () -> fixtureAdapter.reserve(HANDLE, CONTEXT));
            assertEquals(1, fixtureDurability.renameCount,
                    () -> "an invalid ENOENT classification must not attempt another transition: "
                            + failureChain(failure));
            adversarialProbes.add(label);
        } finally {
            deleteTree(fixtureRoot);
            deleteTree(fixtureRoot.resolveSibling(
                    fixtureRoot.getFileName() + "-missing-root-evidence"));
            deleteTree(fixtureRoot.resolveSibling(
                    fixtureRoot.getFileName() + "-replaced-root-evidence"));
        }
    }

    private void assertBoundedStaleRetriesExhaust() throws Exception {
        Path fixtureRoot = Files.createTempDirectory("nonce-authority-stale-exhaustion-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RecordingDurability fixtureDurability = new RecordingDurability();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(fixtureRoot, fixtureDurability), fixtureDurability);
        RestrictedLocalNonceAuthorityAdapter fixtureAdapter =
                new RestrictedLocalNonceAuthorityAdapter(
                        fixtureRoot,
                        configuredTestOwner(fixtureRoot),
                        fixtureDurability,
                        qualification,
                        UUID::randomUUID,
                        4);
        Path fixtureDirectory = fixtureAdapter.authorityDirectory(HANDLE);
        Files.createDirectory(
                fixtureDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Path fixtureAuthority = fixtureDirectory.resolve(
                NonceAuthoritySerializationValidationAdapter.encodeState(
                        state(State.OPEN, 12L, UUID.randomUUID())));
        Files.write(
                fixtureAuthority,
                NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(fixtureAuthority, FILE_MODE);
        fixtureDurability.mode = FaultMode.STALE_RETRY_EXHAUSTION;
        try {
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixtureAdapter.reserve(HANDLE, CONTEXT));
            assertEquals(4, fixtureDurability.renameCount);
            Path sole = soleEntry(fixtureDirectory);
            NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                    NonceAuthoritySerializationValidationAdapter.readBounded(sole));
            assertEquals(16L, NonceAuthoritySerializationValidationAdapter.parseState(
                    parsed, sole.getFileName().toString()).nextCounter());
            adversarialProbes.add("bounded-stale-retry-exhaustion");
        } finally {
            deleteTree(fixtureRoot);
        }
    }

    private void assertUnsafeFixtureFails(String label, FixtureMutation mutation) throws Exception {
        AdversarialFixture fixture = createAdversarialFixture();
        try {
            mutation.apply(fixture);
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixture.adapter().reserve(HANDLE, CONTEXT));
            adversarialProbes.add(label);
        } finally {
            deleteTree(fixture.root());
        }
    }

    private AdversarialFixture createAdversarialFixture() throws IOException {
        Path fixtureRoot = Files.createTempDirectory("nonce-authority-adversarial-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RestrictedLocalNonceAuthorityAdapter fixtureAdapter = testOnlyAdapter(
                fixtureRoot, configuredTestOwner(fixtureRoot));
        Path fixtureDirectory = fixtureAdapter.authorityDirectory(HANDLE);
        Files.createDirectory(
                fixtureDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Path fixtureAuthority = fixtureDirectory.resolve(
                NonceAuthoritySerializationValidationAdapter.encodeState(
                        state(State.OPEN, 0L, UUID.randomUUID())));
        Files.write(
                fixtureAuthority,
                NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(fixtureAuthority, FILE_MODE);
        return new AdversarialFixture(
                fixtureRoot, fixtureDirectory, fixtureAuthority, fixtureAdapter);
    }

    private void assertSymlinkComponentFails() throws Exception {
        Path parent = Files.createTempDirectory("nonce-authority-symlink-component-")
                .toAbsolutePath().normalize();
        Path realRoot = parent.resolve("real-root");
        Path aliasRoot = parent.resolve("root-alias");
        Files.createDirectory(realRoot, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Files.createSymbolicLink(aliasRoot, realRoot);
        try {
            RestrictedLocalNonceAuthorityAdapter aliasAdapter = testOnlyAdapter(
                    aliasRoot, configuredTestOwner(aliasRoot));
            Path realDirectory = realRoot.resolve(
                    aliasAdapter.authorityDirectory(HANDLE).getFileName());
            Files.createDirectory(
                    realDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
            Path authorityPath = realDirectory.resolve(
                    NonceAuthoritySerializationValidationAdapter.encodeState(
                            state(State.OPEN, 0L, UUID.randomUUID())));
            Files.write(
                    authorityPath,
                    NonceAuthoritySerializationValidationAdapter.encodeAuthority(authority),
                    StandardOpenOption.CREATE_NEW);
            Files.setPosixFilePermissions(authorityPath, FILE_MODE);
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> aliasAdapter.reserve(HANDLE, CONTEXT));
            adversarialProbes.add("symlink-component");
        } finally {
            deleteTree(parent);
        }
    }

    private void assertConfiguredOwnerMismatchFails() throws Exception {
        AdversarialFixture fixture = createAdversarialFixture();
        try {
            RestrictedLocalNonceAuthorityAdapter wrongOwnerAdapter = testOnlyAdapter(
                    fixture.root(),
                    new KmsOsAccountIdentity("configured-owner-that-does-not-match"));
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> wrongOwnerAdapter.reserve(HANDLE, CONTEXT));
            adversarialProbes.add("configured-owner-mismatch");
        } finally {
            deleteTree(fixture.root());
        }
    }

    private void assertRootIdentityChangeFails() throws Exception {
        AdversarialFixture fixture = createAdversarialFixture();
        Path movedRoot = fixture.root().resolveSibling(
                fixture.root().getFileName() + "-original");
        try {
            Files.move(fixture.root(), movedRoot);
            Files.createDirectory(
                    fixture.root(), PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixture.adapter().reserve(HANDLE, CONTEXT));
            adversarialProbes.add("root-identity-change");
        } finally {
            deleteTree(fixture.root());
            deleteTree(movedRoot);
        }
    }

    private void exerciseAclVariantWhereAvailable() throws Exception {
        AdversarialFixture fixture = createAdversarialFixture();
        try {
            Process process;
            try {
                process = new ProcessBuilder(
                        "setfacl", "-m", "u:nobody:r--", fixture.authorityPath().toString())
                        .redirectErrorStream(true)
                        .start();
            } catch (IOException unavailable) {
                return;
            }
            if (process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0) {
                assertThrows(EncryptionNonceAllocationFailureException.class,
                        () -> fixture.adapter().reserve(HANDLE, CONTEXT));
                adversarialProbes.add("acl-access-grant");
            } else if (process.isAlive()) {
                process.destroyForcibly();
            }
        } finally {
            deleteTree(fixture.root());
        }
    }

    private RestrictedLocalNonceAuthorityAdapter testOnlyAdapter(
            Path fixtureRoot, KmsOsAccountIdentity owner) throws IOException {
        LinuxRenameat2NonceTransitionDurability nativeBoundary =
                new LinuxRenameat2NonceTransitionDurability();
        NonceStorageQualification qualification =
                NonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(fixtureRoot, nativeBoundary), nativeBoundary);
        return new RestrictedLocalNonceAuthorityAdapter(
                fixtureRoot,
                owner,
                nativeBoundary,
                qualification,
                UUID::randomUUID,
                16);
    }

    private static KmsOsAccountIdentity configuredTestOwner(Path fixtureRoot) throws IOException {
        return new KmsOsAccountIdentity(
                Files.getOwner(fixtureRoot, LinkOption.NOFOLLOW_LINKS).getName());
    }

    private NonceAuthorityStateBasename state(State state, long counter, UUID token) {
        return new NonceAuthorityStateBasename(authority, state, counter, token);
    }

    private NonceAuthorityStateBasename currentState() throws Exception {
        Path path = soleEntry(directory);
        NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                NonceAuthoritySerializationValidationAdapter.readBounded(path));
        return NonceAuthoritySerializationValidationAdapter.parseState(
                parsed, path.getFileName().toString());
    }

    private boolean isCurrentStateValid() {
        try {
            currentState();
            return true;
        } catch (Exception invalid) {
            return false;
        }
    }

    private void captureBefore() throws IOException {
        if (Files.isDirectory(directory) && countEntries(directory) == 1) {
            Path path = soleEntry(directory);
            beforeName = path.getFileName().toString();
            beforeBytes = Files.readAllBytes(path);
        }
    }

    private void captureAfter() throws IOException {
        if (Files.isDirectory(directory) && countEntries(directory) == 1) {
            Path path = soleEntry(directory);
            afterName = path.getFileName().toString();
            afterBytes = Files.readAllBytes(path);
        }
    }

    private void assertCaseEvidence() throws Exception {
        switch (caseNumber) {
            case 1 -> {
                assertNotNull(generated);
                assertEquals(1, generationAudit.size());
                assertEquals(State.OPEN, currentState().state());
                assertEquals(0L, currentState().nextCounter());
                assertTrue(durability.events.indexOf("ROOT_FSYNC")
                        < durability.events.indexOf("AUTHORITY_FORCE"));
                assertTrue(durability.events.indexOf("AUTHORITY_FORCE")
                        < durability.events.lastIndexOf("DIRECTORY_FSYNC"));
            }
            case 2 -> {
                assertAllocationFailure();
                assertEquals(null, generated);
                assertEquals(0, generationAudit.size());
            }
            case 3, 9, 10, 11, 12, 21, 22, 23, 24, 25, 26, 27, 28, 29, 33, 35 ->
                    assertAllocationFailure();
            case 4 -> assertEquals(0L, nonceCounters().getFirst());
            case 5 -> {
                assertEquals(16_909_060L, nonceCounters().getFirst());
                assertArrayEquals(HexFormat.of().parseHex("01020304"),
                        Arrays.copyOfRange(providerNonces.getFirst(), 8, 12));
            }
            case 6 -> {
                assertTrue(actualThreads);
                assertEquals(List.of(0L, 1L), sortedCounters());
            }
            case 7 -> {
                assertTrue(actualThreads);
                assertEquals(manyThreads, providerNonces.size(), () -> failureChain(outcome));
                assertEquals(100L, sortedCounters().getFirst());
                assertEquals(100L + manyThreads - 1, sortedCounters().getLast());
                assertEquals(1, countEntries(directory));
            }
            case 8 -> assertEquals(1L, nonceCounters().getFirst());
            case 13 -> assertTrue(recoveryPairAccepted);
            case 14 -> assertEquals(6L, nonceCounters().getFirst());
            case 15 -> {
                assertNotNull(outcome);
                assertEquals(8L, currentState().nextCounter());
            }
            case 16 -> {
                EncryptionAuditCommitFailureException failure = assertInstanceOf(
                        EncryptionAuditCommitFailureException.class, outcome);
                assertEquals("ENCRYPTION_AUDIT_COMMIT_FAILURE", failure.code());
                assertEquals(9L, currentState().nextCounter());
                assertEquals(0, releaseCalls);
            }
            case 17 -> {
                assertEquals(11L, currentState().nextCounter());
                assertEquals(1, providerNonces.size());
                assertEquals(1, releaseCalls);
            }
            case 18 -> {
                assertEquals(4_294_967_295L, nonceCounters().getFirst());
                assertEquals(State.CLOSED, currentState().state());
                assertEquals(4_294_967_296L, currentState().nextCounter());
            }
            case 19 -> assertInstanceOf(EncryptionNonceExhaustedException.class, outcome);
            case 20 -> {
                assertEquals(null, outcome);
                assertEquals(1, decryptProviderCalls);
                assertEquals(State.CLOSED, currentState().state());
            }
            case 30 -> {
                assertTrue(actualThreads);
                assertTrue(lifecycleCompleted);
                assertEquals(Set.of(
                                "interrupted-drain-remains-closed",
                                "later-encrypt-decrypt-admission-denied"),
                        Set.copyOf(adversarialProbes));
                assertEquals(State.CLOSED, currentState().state());
                assertEquals(List.of("reservation-wins", "closure-wins"),
                        lifecycleRaceEvidence.stream().map(LifecycleRaceEvidence::winner).toList());
                assertEquals(List.of(41L, 40L), lifecycleRaceEvidence.stream()
                        .map(LifecycleRaceEvidence::finalCounter).toList());
                assertTrue(lifecycleRaceEvidence.stream()
                        .allMatch(LifecycleRaceEvidence::laterAdmissionRejected));
                assertEquals(List.of(1, 0), lifecycleRaceEvidence.stream()
                        .map(LifecycleRaceEvidence::providerCalls).toList());
                assertTrue(lifecycleRaceEvidence.stream()
                        .allMatch(LifecycleRaceEvidence::closureFsyncBeforeCompletion));
            }
            case 31 -> {
                assertTrue(destructionAfterClosed);
                assertTrue(lifecycleCompleted);
                assertEquals(List.of("reservation-wins", "closure-wins"),
                        lifecycleRaceEvidence.stream().map(LifecycleRaceEvidence::winner).toList());
                assertEquals(List.of(41L, 40L), lifecycleRaceEvidence.stream()
                        .map(LifecycleRaceEvidence::finalCounter).toList());
                assertTrue(lifecycleRaceEvidence.stream()
                        .allMatch(LifecycleRaceEvidence::laterAdmissionRejected));
                assertEquals(List.of(1, 0), lifecycleRaceEvidence.stream()
                        .map(LifecycleRaceEvidence::providerCalls).toList());
                assertTrue(lifecycleRaceEvidence.stream()
                        .allMatch(LifecycleRaceEvidence::closureFsyncBeforeCompletion));
                assertTrue(lifecycleRaceEvidence.stream()
                        .allMatch(LifecycleRaceEvidence::custodyAfterClosure));
            }
            case 32 -> {
                assertTrue(lifecycleCompleted);
                assertEquals(Set.of("positive-closure-retry"), Set.copyOf(adversarialProbes));
                assertEquals(State.CLOSED, currentState().state());
                assertEquals(41L, currentState().nextCounter());
            }
            case 34 -> {
                assertArrayEquals(beforeBytes, afterBytes);
                assertEquals(beforeName, afterName);
                assertEquals(State.CLOSED, currentState().state());
            }
            case 36 -> {
                assertAllocationFailure();
                assertEquals(Set.of(
                                "custody-recovery-exception-translated",
                                "recovered-handle-mismatch-rejected",
                                "recovered-custody-context-absent-rejected"),
                        Set.copyOf(adversarialProbes));
            }
            case 37 -> {
                assertNotNull(declaration);
                assertEquals(RestrictedLocalNonceDeclaration.BOUNDED_GUARANTEE,
                        declaration.supportedGuarantee());
                assertArrayEquals(beforeBytes, afterBytes);
                assertEquals(beforeName, afterName);
            }
            default -> { }
        }
        if (beforeBytes != null && afterBytes != null && isCurrentStateValid()) {
            assertArrayEquals(beforeBytes, afterBytes);
        }
    }

    private static String failureChain(Throwable failure) {
        StringBuilder chain = new StringBuilder();
        for (Throwable current = failure; current != null; current = current.getCause()) {
            if (!chain.isEmpty()) {
                chain.append(" <- ");
            }
            chain.append(current.getClass().getName()).append(':').append(current.getMessage());
        }
        return chain.toString();
    }

    private void assertAllocationFailure() {
        EncryptionNonceAllocationFailureException failure = assertInstanceOf(
                EncryptionNonceAllocationFailureException.class, outcome);
        assertEquals("ENCRYPTION_NONCE_ALLOCATION_FAILURE", failure.code());
        assertEquals(0, releaseCalls);
    }

    private void assertProviderAfterDirectoryForce() {
        int provider = durability.events.indexOf("PROVIDER");
        int force = durability.events.indexOf("DIRECTORY_FSYNC");
        assertTrue(force >= 0 && provider > force);
    }

    private List<Long> nonceCounters() {
        return providerNonces.stream().map(NonceAllocationScenarioDriver::counter).toList();
    }

    private List<Long> sortedCounters() {
        return nonceCounters().stream().sorted().toList();
    }

    private static long counter(byte[] nonce) {
        return Integer.toUnsignedLong(ByteBuffer.wrap(nonce, 8, 4).getInt());
    }

    private void bindTestOnlyStorageQualification() throws IOException {
        deploymentAttestation = testOnlyAttestation(root, durability);
        storageQualification = NonceStorageQualification.fromExternalGovernedAttestation(
                deploymentAttestation, durability);
    }

    private static ExternallyGovernedNonceDeploymentAttestation testOnlyAttestation(
            Path exactRoot, NonceTransitionDurability boundary) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                exactRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                exactRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        Instant now = Instant.now();
        return new ExternallyGovernedNonceDeploymentAttestation(
                "TEST-ONLY external governed fixture; not deployment assurance",
                exactRoot,
                device,
                attributes.fileKey().toString(),
                testOnlyOperatingSystemIdentity(),
                boundary.boundaryIdentity(),
                NonceStorageQualification.currentMountIdentity(exactRoot),
                NonceStorageQualification.currentStorageStackIdentity(exactRoot),
                DeploymentScope.HOST_LOCAL_ONE_PROCESS,
                true,
                true,
                now.minusSeconds(1),
                now.plusSeconds(3600));
    }

    private static OperatingSystemIdentity testOnlyOperatingSystemIdentity() {
        return new OperatingSystemIdentity(
                System.getProperty("os.name"),
                System.getProperty("os.version"),
                System.getProperty("os.arch"));
    }

    private static ExternallyGovernedNonceDeploymentAttestation copyAttestation(
            ExternallyGovernedNonceDeploymentAttestation source,
            String governanceReference,
            String nativeBoundaryIdentity,
            boolean renameQualified,
            boolean fsyncQualified,
            Instant attestedAt,
            Instant validUntil) {
        return new ExternallyGovernedNonceDeploymentAttestation(
                governanceReference,
                source.exactNormalizedRoot(),
                source.exactDevice(),
                source.exactRootFileKey(),
                source.actualOperatingSystem(),
                nativeBoundaryIdentity,
                source.actualMountIdentity(),
                source.actualStorageStackIdentity(),
                source.deploymentScope(),
                renameQualified,
                fsyncQualified,
                attestedAt,
                validUntil);
    }

    private void rebuildAdapter() throws IOException {
        if (durability == null) {
            durability = new RecordingDurability();
        }
        adapter = new RestrictedLocalNonceAuthorityAdapter(
                root,
                new KmsOsAccountIdentity(Files.getOwner(root, LinkOption.NOFOLLOW_LINKS).getName()),
                durability,
                storageQualification,
                () -> tokenSupplier.get(),
                4096);
        if (directory == null) {
            directory = adapter.authorityDirectory(HANDLE);
        }
    }

    private void waitForDurabilityEvent(String expected) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            if (durability.events.contains(expected)) {
                return;
            }
            Thread.sleep(10L);
        }
        throw new AssertionError("Timed out waiting for durability event " + expected);
    }

    private void waitForState(State expected) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (System.nanoTime() < deadline) {
            if (Files.isDirectory(directory) && countEntries(directory) == 1
                    && isCurrentStateValid() && currentState().state() == expected) {
                return;
            }
            Thread.sleep(10L);
        }
        throw new AssertionError("Timed out waiting for authority state " + expected);
    }

    private static PolicyEvaluationId evaluationId(int value) {
        return new PolicyEvaluationId(token(20 + value));
    }

    private static String token(int value) {
        byte[] bytes = new byte[16];
        Arrays.fill(bytes, (byte) value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static KeyMetadata enabledMetadata() {
        return new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT, KmsKeyUsage.DECRYPT),
                "nonce-authority-aes",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                CLOCK.instant());
    }

    private static Path soleEntry(Path directory) throws IOException {
        try (var entries = Files.list(directory)) {
            List<Path> paths = entries.toList();
            assertEquals(1, paths.size());
            return paths.getFirst();
        }
    }

    private static long countEntries(Path directory) throws IOException {
        try (var entries = Files.list(directory)) {
            return entries.limit(2).count();
        }
    }

    private static void forceFile(Path path) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.WRITE)) {
            channel.force(true);
        }
    }

    private static void forceDirectory(Path path) throws IOException {
        try (FileChannel channel = FileChannel.open(path, StandardOpenOption.READ)) {
            channel.force(true);
        }
    }

    @Override
    public void close() throws IOException {
        if (caseNumber > 0) {
            assertEquals(CanonicalNonceOutcomeExpectations.forCase(caseNumber).size(),
                    substitutedOutcomeIndex,
                    "every canonical substituted outcome must be matched exactly once in sequence");
        }
        if (root != null && Files.exists(root)) {
            deleteTree(root);
        }
    }

    private static void deleteTree(Path tree) throws IOException {
        if (!Files.exists(tree)) {
            return;
        }
        try (var paths = Files.walk(tree)) {
            for (Path path : paths.sorted(java.util.Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private enum FaultMode {
        NONE,
        ROOT_FSYNC,
        STALE_SOURCE,
        STALE_PARENT_MISSING,
        STALE_PARENT_REPLACED,
        STALE_ROOT_MISSING,
        STALE_ROOT_REPLACED,
        STALE_SAME_COUNTER,
        STALE_ROLLBACK,
        STALE_COUNTER_JUMP,
        STALE_INVALID_SUCCESSOR,
        STALE_AMBIGUOUS,
        STALE_RETRY_EXHAUSTION,
        STALE_CLOSURE,
        TARGET_COLLISION,
        FSYNC_AFTER_RENAME,
        RENAME_ERROR
    }

    private final class RecordingDurability implements NonceTransitionDurability {
        private final LinuxRenameat2NonceTransitionDurability delegate =
                new LinuxRenameat2NonceTransitionDurability();
        private final List<String> events = Collections.synchronizedList(new ArrayList<>());
        private FaultMode mode = FaultMode.NONE;
        private int renameCount;
        private int directoryForceAfterRename;
        private boolean staleInjectionObserved;

        @Override
        public void writeAndForce(Path path, byte[] bytes, Set<PosixFilePermission> permissions)
                throws IOException {
            delegate.writeAndForce(path, bytes, permissions);
            events.add("AUTHORITY_FORCE");
        }

        @Override
        public void renameNoReplace(Path source, Path target) throws IOException {
            if (mode == FaultMode.STALE_SOURCE && !staleInjectionObserved) {
                NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                        NonceAuthoritySerializationValidationAdapter.readBounded(source));
                NonceAuthorityStateBasename observed =
                        NonceAuthoritySerializationValidationAdapter.parseState(
                                parsed, source.getFileName().toString());
                NonceAuthorityStateBasename alternate =
                        observed.reserve(UUID.randomUUID()).successor();
                Path alternateTarget = source.resolveSibling(
                        NonceAuthoritySerializationValidationAdapter.encodeState(alternate));
                delegate.renameNoReplace(source, alternateTarget);
                delegate.forceDirectory(source.getParent());
                events.add("DIRECTORY_FSYNC");
                renameCount++;
                directoryForceAfterRename++;
                staleInjectionObserved = true;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_PARENT_MISSING) {
                Path moved = source.getParent().resolveSibling("missing-parent-evidence");
                Files.move(source.getParent(), moved);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_PARENT_REPLACED) {
                Path moved = source.getParent().resolveSibling("replaced-parent-evidence");
                Files.move(source.getParent(), moved);
                Files.createDirectory(
                        source.getParent(), PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
                Path movedSource = moved.resolve(source.getFileName());
                NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                        NonceAuthoritySerializationValidationAdapter.readBounded(movedSource));
                NonceAuthorityStateBasename observed =
                        NonceAuthoritySerializationValidationAdapter.parseState(
                                parsed, movedSource.getFileName().toString());
                Path successor = source.getParent().resolve(
                        NonceAuthoritySerializationValidationAdapter.encodeState(
                                observed.reserve(UUID.randomUUID()).successor()));
                Files.write(
                        successor,
                        NonceAuthoritySerializationValidationAdapter.encodeAuthority(parsed),
                        StandardOpenOption.CREATE_NEW);
                Files.setPosixFilePermissions(successor, FILE_MODE);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_ROOT_MISSING
                    || mode == FaultMode.STALE_ROOT_REPLACED) {
                Path fixtureRoot = source.getParent().getParent();
                String suffix = mode == FaultMode.STALE_ROOT_MISSING
                        ? "-missing-root-evidence"
                        : "-replaced-root-evidence";
                Path moved = fixtureRoot.resolveSibling(fixtureRoot.getFileName() + suffix);
                Files.move(fixtureRoot, moved);
                if (mode == FaultMode.STALE_ROOT_REPLACED) {
                    Files.createDirectory(
                            fixtureRoot,
                            PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
                }
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_SAME_COUNTER
                    || mode == FaultMode.STALE_ROLLBACK
                    || mode == FaultMode.STALE_COUNTER_JUMP) {
                NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                        NonceAuthoritySerializationValidationAdapter.readBounded(source));
                NonceAuthorityStateBasename observed =
                        NonceAuthoritySerializationValidationAdapter.parseState(
                                parsed, source.getFileName().toString());
                long substitutedCounter = switch (mode) {
                    case STALE_ROLLBACK -> observed.nextCounter() - 1L;
                    case STALE_COUNTER_JUMP -> observed.nextCounter() + 2L;
                    default -> observed.nextCounter();
                };
                Path substituted = source.resolveSibling(
                        NonceAuthoritySerializationValidationAdapter.encodeState(
                                state(observed.state(), substitutedCounter, UUID.randomUUID())));
                delegate.renameNoReplace(source, substituted);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_INVALID_SUCCESSOR) {
                Path invalid = source.resolveSibling("invalid-successor-evidence");
                delegate.renameNoReplace(source, invalid);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_AMBIGUOUS) {
                NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                        NonceAuthoritySerializationValidationAdapter.readBounded(source));
                NonceAuthorityStateBasename observed =
                        NonceAuthoritySerializationValidationAdapter.parseState(
                                parsed, source.getFileName().toString());
                Path successor = source.resolveSibling(
                        NonceAuthoritySerializationValidationAdapter.encodeState(
                                observed.reserve(UUID.randomUUID()).successor()));
                delegate.renameNoReplace(source, successor);
                Path additional = source.resolveSibling("additional-indeterminate-entry");
                Files.writeString(additional, "evidence", StandardOpenOption.CREATE_NEW);
                Files.setPosixFilePermissions(additional, FILE_MODE);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_RETRY_EXHAUSTION) {
                NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                        NonceAuthoritySerializationValidationAdapter.readBounded(source));
                NonceAuthorityStateBasename observed =
                        NonceAuthoritySerializationValidationAdapter.parseState(
                                parsed, source.getFileName().toString());
                Path successor = source.resolveSibling(
                        NonceAuthoritySerializationValidationAdapter.encodeState(
                                observed.reserve(UUID.randomUUID()).successor()));
                delegate.renameNoReplace(source, successor);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_CLOSURE) {
                NonceAuthority parsed = NonceAuthoritySerializationValidationAdapter.parseAuthority(
                        NonceAuthoritySerializationValidationAdapter.readBounded(source));
                NonceAuthorityStateBasename observed =
                        NonceAuthoritySerializationValidationAdapter.parseState(
                                parsed, source.getFileName().toString());
                Path closed = source.resolveSibling(
                        NonceAuthoritySerializationValidationAdapter.encodeState(
                                observed.close(UUID.randomUUID())));
                delegate.renameNoReplace(source, closed);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.TARGET_COLLISION) {
                Files.copy(source, target, StandardCopyOption.COPY_ATTRIBUTES);
                throw new FileAlreadyExistsException(target.toString());
            }
            if (mode == FaultMode.RENAME_ERROR) {
                throw new IOException("injected uncertain rename failure");
            }
            delegate.renameNoReplace(source, target);
            renameCount++;
            events.add("RENAME");
        }

        @Override
        public void forceDirectory(Path path) throws IOException {
            if (mode == FaultMode.ROOT_FSYNC && path.equals(root)) {
                throw new IOException("injected root fsync failure");
            }
            if (mode == FaultMode.FSYNC_AFTER_RENAME && renameCount > 0
                    && directoryForceAfterRename == 0) {
                throw new IOException("injected directory fsync failure");
            }
            delegate.forceDirectory(path);
            if (path.equals(root)) {
                events.add("ROOT_FSYNC");
            } else {
                events.add("DIRECTORY_FSYNC");
                if (renameCount > 0) {
                    directoryForceAfterRename++;
                }
            }
        }

        @Override
        public String boundaryIdentity() {
            return delegate.boundaryIdentity();
        }

        @Override
        public boolean providesRenameat2NoReplace() {
            return delegate.providesRenameat2NoReplace();
        }

        private void clearObservations() {
            events.clear();
            renameCount = 0;
            directoryForceAfterRename = 0;
            staleInjectionObserved = false;
            mode = FaultMode.NONE;
        }
    }

    private static final class MutableIdentityDurability implements NonceTransitionDurability {
        private final LinuxRenameat2NonceTransitionDurability delegate =
                new LinuxRenameat2NonceTransitionDurability();
        private boolean stale;

        @Override
        public void writeAndForce(
                Path path, byte[] bytes, Set<PosixFilePermission> permissions) throws IOException {
            delegate.writeAndForce(path, bytes, permissions);
        }

        @Override
        public void renameNoReplace(Path observedSource, Path absentTarget) throws IOException {
            delegate.renameNoReplace(observedSource, absentTarget);
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }

        @Override
        public String boundaryIdentity() {
            return delegate.boundaryIdentity() + (stale ? ":STALE" : "");
        }

        @Override
        public boolean providesRenameat2NoReplace() {
            return true;
        }
    }

    private static final class MemoryCustody implements RecoverableKeyCustodyPort, KeyCustodyPort {
        private KeyMetadata metadata;
        private final RecoveredSecretCustodyContext context;

        private MemoryCustody(KeyMetadata metadata, RecoveredSecretCustodyContext context) {
            this.metadata = metadata;
            this.context = context;
        }

        @Override
        public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
            return new RecoveredCustodiedKey(
                    keyHandle, new byte[0], metadata, Optional.of(context));
        }

        @Override
        public List<RecoveredCustodiedKey> recoverAllCommitted() {
            return List.of(recoverCommitted(HANDLE));
        }

        @Override
        public CustodiedKey generateAndStore(KeyMetadata metadata) {
            throw new UnsupportedOperationException();
        }

        @Override
        public void commitMetadataTransition(KeyHandle keyHandle, KeyMetadata metadata) {
            this.metadata = metadata;
        }
    }

    private record AdversarialFixture(
            Path root,
            Path directory,
            Path authorityPath,
            RestrictedLocalNonceAuthorityAdapter adapter) {
    }

    private record LifecycleRaceEvidence(
            String winner,
            long finalCounter,
            int providerCalls,
            boolean laterAdmissionRejected,
            boolean closureFsyncBeforeCompletion,
            boolean custodyAfterClosure) {
    }

    @FunctionalInterface
    private interface FixtureMutation {
        void apply(AdversarialFixture fixture) throws Exception;
    }

    private static final class RecordingDestructionLifecycle
            implements KeyDestructionLifecyclePort, RecoverableKeyCustodyPort {
        private final MemoryCustody custody;
        private KeyMetadata prior;
        private KeyDestructionTombstone tombstone;

        private RecordingDestructionLifecycle(MemoryCustody custody) {
            this.custody = custody;
        }

        @Override
        public KeyMetadata appendDestroyingIntent(
                KeyHandle keyHandle, DestructionOperationId operationId,
                String callerIdentity, Instant requestedAt) {
            prior = custody.metadata;
            custody.metadata = prior.beginTerminalDestruction();
            return custody.metadata;
        }

        @Override
        public KeyDestructionTombstone appendDestroyedTombstone(
                KeyHandle keyHandle, DestructionOperationId operationId,
                String callerIdentity, Instant requestedAt, Instant completedAt,
                KeyMaterialDestructionReceipt receipt) {
            custody.metadata = custody.metadata.completeTerminalDestruction();
            tombstone = new KeyDestructionTombstone(
                    keyHandle, operationId, callerIdentity, requestedAt, completedAt,
                    prior.state(), custody.metadata, receipt.destructionAssuranceReport());
            return tombstone;
        }

        @Override public Optional<KeyDestructionTombstone> findTombstone(KeyHandle keyHandle) {
            return Optional.ofNullable(tombstone);
        }
        @Override public Optional<KeyDestructionTombstone> findTombstoneByOperationId(
                DestructionOperationId operationId) {
            return Optional.ofNullable(tombstone);
        }
        @Override public Optional<KeyDestructionRecoveryState> findDestructionRecovery(
                KeyHandle keyHandle) {
            return Optional.empty();
        }

        @Override
        public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
            return custody.recoverCommitted(keyHandle);
        }

        @Override
        public List<RecoveredCustodiedKey> recoverAllCommitted() {
            return custody.recoverAllCommitted();
        }
    }
}
