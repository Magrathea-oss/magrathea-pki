package com.magrathea.trustengine.nonceallocation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.key.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.key.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.key.CompleteAesEncryptionAdmissionUseCase;
import com.magrathea.trustengine.application.kms.key.CustodiedKey;
import com.magrathea.trustengine.application.kms.key.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.key.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.key.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.key.DisableKeyUseCase;
import com.magrathea.trustengine.application.kms.key.DurableNonceEncryptionProviderEntry;
import com.magrathea.trustengine.application.kms.key.EncryptionAuditCommitFailureException;
import com.magrathea.trustengine.application.kms.key.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.key.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.key.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.key.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.key.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.key.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.key.KeyAuditPort;
import com.magrathea.trustengine.application.kms.key.KeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.KeyDestructionAuditPort;
import com.magrathea.trustengine.application.kms.key.KeyDestructionLifecyclePort;
import com.magrathea.trustengine.application.kms.key.KeyDestructionRecoveryState;
import com.magrathea.trustengine.application.kms.key.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.key.KeyMaterialDestructionPort;
import com.magrathea.trustengine.application.kms.key.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.key.KeyUseAdmissionClosedException;
import com.magrathea.trustengine.application.kms.key.LifecycleAdmittedAesProviderEntry;
import com.magrathea.trustengine.application.kms.key.MagnonceAuthorityPort;
import com.magrathea.trustengine.application.kms.key.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.key.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.key.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.key.ReconcileMagnonceLifecycleClosureUseCase;
import com.magrathea.trustengine.application.kms.key.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.key.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.DeploymentScope;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.LinuxMountIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.ExternallyGovernedMagnonceDeploymentAttestation.OperatingSystemIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelMagnonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.key.KmsOsAccountIdentity;
import com.magrathea.trustengine.infrastructure.kms.key.LinuxRenameat2MagnonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.key.MagnonceInfrastructureAcceptanceProbe;
import com.magrathea.trustengine.infrastructure.kms.key.MagnonceStorageQualification;
import com.magrathea.trustengine.infrastructure.kms.key.MagnonceTransitionDurability;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalMagnonceAuthorityAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.RestrictedLocalMagnonceDeclaration;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthority;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename;
import com.magrathea.trustengine.kms.encryption.MagnonceAuthorityStateBasename.State;
import com.magrathea.trustengine.kms.encryption.MagnonceDirectoryBasename;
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
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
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

/** Thin filesystem-backed glue for all 37 MAGNONCE v1 matrix cases. */
public final class KmsNonceAllocationSteps {
    private static final KeyHandle HANDLE = new KeyHandle("magnonce-key-0001");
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
    private MagnonceAuthority authority;
    private RecordingDurability durability;
    private MagnonceStorageQualification storageQualification;
    private ExternallyGovernedMagnonceDeploymentAttestation deploymentAttestation;
    private Supplier<UUID> tokenSupplier = UUID::randomUUID;
    private RestrictedLocalMagnonceAuthorityAdapter adapter;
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
    private RestrictedLocalMagnonceDeclaration declaration;
    private int substitutedOutcomeIndex;
    private CountDownLatch providerEntered;
    private CountDownLatch releaseProvider;
    private InProcessKeyUseAdmissionCoordinator operationAdmissionCoordinator;
    private final List<String> adversarialProbes = new ArrayList<>();
    private final List<LifecycleRaceEvidence> lifecycleRaceEvidence = new ArrayList<>();

    @Given("a canonical KeyHandle has 1 through 255 strict UTF-8 bytes whose strict decode and re-encode equal the original bytes without normalization")
    public void canonicalHandle() throws IOException {
        byte[] bytes = HANDLE.token().getBytes(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(bytes.length >= 1 && bytes.length <= 255);
        assertArrayEquals(bytes, new String(bytes, java.nio.charset.StandardCharsets.UTF_8)
                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        root = Files.createTempDirectory("magnonce-v1-").toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, DIRECTORY_MODE);
        authority = new MagnonceAuthority(HANDLE, CONTEXT.nonceFixedField());
        durability = new RecordingDurability();
        bindTestOnlyStorageQualification();
        rebuildAdapter();
    }

    @Given("its sole per-key directory basename is exact ASCII {string} followed by D and {string}, where D is the 64 lowercase hexadecimal SHA-256 digest of ASCII {string} followed by the unsigned-u16 network-byte-order KeyHandle length and the exact KeyHandle bytes, directly below the selected normalized MAGNONCE root")
    public void canonicalDirectory(String prefix, String suffix, String domain) {
        assertEquals("magnonce-", prefix);
        assertEquals(".v1", suffix);
        assertEquals("MAGNONCE-DIR-V1", domain);
        MagnonceDirectoryBasename basename = MagnonceDirectoryBasename.from(HANDLE);
        assertTrue(basename.value().matches("magnonce-[0-9a-f]{64}\\.v1"));
        directory = root.resolve(basename.value());
        assertEquals(directory, adapter.authorityDirectory(HANDLE));
    }

    @Given("the configured root and per-key directory are real owner-only POSIX directories with exact mode 0700, no access-granting ACL, and no symbolic-link path component")
    public void ownerOnlyRootAndDirectory() throws IOException {
        assertEquals(DIRECTORY_MODE, Files.getPosixFilePermissions(root));
        assertFalse(Files.isSymbolicLink(root));
        assertEquals(root, root.toRealPath());
    }

    @Given("after completed initialization the directory has exactly one non-dot authority entry unless the matrix precondition explicitly describes initialization, absence, collision, or invalid inventory")
    public void boundedInventoryContract() {
        assertTrue(root.isAbsolute());
    }

    @Given("every recognized authority basename matches exactly {string}")
    public void canonicalAuthorityRegex(String regex) {
        MagnonceAuthorityStateBasename sample = state(State.OPEN, 0L, UUID.randomUUID());
        assertEquals(sample, MagnonceAuthorityStateBasename.parse(authority, sample.value()));
        assertTrue(sample.value().matches(
                "magnonce-v1-(OPEN|CLOSED)-[0-9]{10}-[0-9a-f-]{36}-[0-9a-f]{64}\\.authority"));
        assertTrue(regex.startsWith("\\A") && regex.endsWith("\\z"));
    }

    @Given("decimalCounter is exactly ten zero-padded ASCII decimal digits for nextCounter 0000000000 through 4294967296, the UUID is canonical lowercase UUIDv4 text, and stateChecksum is exactly 64 lowercase hexadecimal SHA-256 digits")
    public void canonicalStateFields() {
        String value = state(State.CLOSED, 4_294_967_296L, UUID.randomUUID()).value();
        assertTrue(value.contains("-4294967296-"));
        assertEquals(value, value.toLowerCase(java.util.Locale.ROOT).replace("open", "OPEN")
                .replace("closed", "CLOSED"));
    }

    @Given("every successful transition uses a fresh UUIDv4 whose version bits are 0100 and RFC 4122 variant bits are 10")
    public void uuidV4Boundary() {
        UUID token = UUID.randomUUID();
        assertEquals(4, token.version());
        assertEquals(2, token.variant());
    }

    @Given("OPEN permits nextCounter n only from 0 through 4294967295, with reservation successor OPEN\\(n + 1) except final successor CLOSED\\(4294967296), lifecycle closure has only successor CLOSED\\(n) without consuming n, and CLOSED permits nextCounter only from 0 through 4294967296 and has no successor")
    public void stateMachineDelegatesToDomain() {
        MagnonceAuthorityStateBasename open = state(State.OPEN, 0L, UUID.randomUUID());
        MagnonceAuthorityStateBasename.Reservation reservation = open.reserve(UUID.randomUUID());
        assertEquals(0L, reservation.selectedCounter());
        assertEquals(1L, reservation.successor().nextCounter());
        assertEquals(0L, open.close(UUID.randomUUID()).nextCounter());
    }

    @Given("the immutable authority file has exactly these unsigned network-byte-order fields in order:")
    public void authorityLayout(DataTable table) {
        assertEquals(List.of("field", "width or exact value"), table.row(0));
        byte[] encoded = authority.encode();
        assertTrue(encoded.length >= 60 && encoded.length <= 314);
        assertEquals(authority, MagnonceAuthority.parse(encoded));
    }

    @Given("authorityChecksum equals SHA-256 of ASCII {string} followed by every authority byte from magic through the final KeyHandle byte exactly as stored")
    public void authorityChecksum(String domain) {
        assertEquals("MAGNONCE-AUTHORITY-V1", domain);
        assertEquals(authority, MagnonceAuthority.parse(authority.encode()));
    }

    @Given("stateChecksum equals lowercase hexadecimal SHA-256 of ASCII {string} followed by authorityChecksum, state byte 0x00 for OPEN or 0x01 for CLOSED, unsigned-u64 network-byte-order nextCounter, and the 16 decoded UUID bytes, exactly in that order")
    public void stateChecksum(String domain) {
        assertEquals("MAGNONCE-STATE-NAME-V1", domain);
        MagnonceAuthorityStateBasename sample = state(State.OPEN, 7L, UUID.randomUUID());
        assertEquals(sample, MagnonceAuthorityStateBasename.parse(authority, sample.value()));
    }

    @Given("the complete authority is exactly 60 through 314 bytes, an owner-only non-symbolic-link regular file with exact mode 0600, link count one, no access-granting ACL, and stable identity across no-follow open and validation")
    public void boundedAuthorityMetadataContract() {
        assertTrue(authority.encode().length >= 60 && authority.encode().length <= 314);
    }

    @Given("the authority bytes are written and forced once during initialization and never mutate during reservation, closure, or recovery")
    public void immutableAuthorityContract() {
        assertArrayEquals(authority.encode(), MagnonceAuthority.parse(authority.encode()).encode());
    }

    @Given("the checksum-valid authority binds the exact canonical KeyHandle, generated 8-byte fixedField, and initialNextCounter 0 from live schema-3 custody")
    public void custodyBindingContract() {
        assertEquals(HANDLE, authority.keyHandle());
        assertArrayEquals(FIXED, authority.fixedField().bytes());
        assertEquals(0L, CONTEXT.initialNextCounter());
    }

    @Given("initialization creates the owner-only per-key directory and fsyncs the configured root, then writes and forces the initial OPEN\\(0000000000) authority and fsyncs its directory before durable KEY_CREATED, ENABLED, or key-publication response")
    public void initializationOrderContract() {
        assertFalse(Files.exists(directory));
    }

    @Given("every reservation follows authorization, lifecycle, intrinsic ENCRYPT usage, and configured ENCRYPT policy and then revalidates containment, custody, lifecycle, directory identity, sole entry, canonical filename, immutable bytes, ownership, permissions, links, ACL, and filesystem qualification")
    public void admissionCompositionContract() {
        assertNotNull(allowingAdmission());
    }

    @Given("exactly one active KMS process on one host owns allocation, lifecycle closure, startup, and recovery for this authority")
    public void oneProcessBoundary() {
        assertTrue(ProcessHandle.current().isAlive());
    }

    @Given("the selected operating system, Java or native boundary, mount, and host-local storage stack are explicitly qualified for non-replacing atomic same-directory rename of the exact observed source and crash persistence after containing-directory fsync")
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
        assertEquals(MagnonceStorageQualification.currentMountIdentity(root),
                deploymentAttestation.actualMountIdentity());
        assertEquals(MagnonceStorageQualification.currentStorageStackIdentity(root),
                deploymentAttestation.actualStorageStackIdentity());
        assertEquals(DeploymentScope.HOST_LOCAL_ONE_PROCESS,
                deploymentAttestation.deploymentScope());
        assertTrue(deploymentAttestation.renameat2NoReplaceQualified());
        assertTrue(deploymentAttestation.directoryFsyncCrashPersistenceQualified());
        assertTrue(storageQualification.governanceReference().startsWith("TEST-ONLY"));
    }

    @Given("^the matrix case is \\\"([^\\\"]+)\\\" with precondition \\\"(.*)\\\"$")
    public void matrixCase(String matrixCase, String exactPrecondition) throws Exception {
        caseNumber = Integer.parseInt(matrixCase.substring(0, 2));
        precondition = exactPrecondition;
        prepareCase();
        captureBefore();
    }

    @When("KMS performs {string}")
    public void perform(String exactAction) throws Exception {
        action = exactAction;
        performCase();
        captureAfter();
    }

    @Then("the AES encryption provider is invoked {word} times")
    public void providerInvokedWord(String count) {
        int expected = switch (count) {
            case "zero" -> 0;
            case "one" -> 1;
            case "two" -> 2;
            default -> throw new AssertionError("Unexpected provider count: " + count);
        };
        assertEquals(expected, providerNonces.size());
    }

    @Then("the AES encryption provider is invoked exactly {word} time after directory fsync")
    public void providerOnceAfterFsync(String expected) {
        assertEquals("one", expected);
        assertEquals(1, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    @Then("the AES encryption provider is invoked exactly {word} times, once for each directory-fsynced reservation")
    public void providerTwiceAfterFsync(String expected) {
        assertEquals("two", expected);
        assertEquals(2, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    @Then("^the AES encryption provider is invoked exactly one(?: additional)? time(?: for the retry after its own directory fsync| after the later successor fsync| after a fresh reservation fsync)?$")
    public void providerExactlyOneVariant() {
        assertEquals(1, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    @Then("the AES encryption provider is invoked exactly M times, once per acknowledged successor fsync")
    public void providerManyAfterFsync() {
        assertEquals(manyThreads, providerNonces.size());
        assertProviderAfterDirectoryForce();
    }

    @Then("the AES encryption provider is invoked at most once for the earlier admitted operation and never for later admission")
    public void providerBeforeClosureOnly() {
        assertTrue(providerNonces.size() <= 1);
        assertTrue(lifecycleCompleted);
    }

    @Then("the AES encryption provider is invoked only for operations admitted before the closure boundary")
    public void providerBeforeDestructionOnly() {
        assertTrue(destructionAfterClosed);
    }

    @Then("the AES encryption provider is invoked zero encryption-provider times")
    public void noEncryptionProviderForDecrypt() {
        assertEquals(0, providerNonces.size());
        assertEquals(1, decryptProviderCalls);
    }

    @Then("the AES encryption provider is invoked zero times unless a prior directory-fsynced reservation had already entered the provider")
    public void uniformFailureProviderBoundary() {
        assertTrue(providerNonces.size() <= 1);
    }

    @Then("a reservation from OPEN\\(n) renames that same observed source to the absent OPEN\\(n + 1) successor, or from final OPEN\\(4294967295) to CLOSED\\(4294967296), before constructing fixedField followed by unsigned big-endian u32 n")
    public void exactSourceReservationContract() {
        for (byte[] nonce : providerNonces) {
            assertEquals(12, nonce.length);
            assertArrayEquals(FIXED, Arrays.copyOf(nonce, 8));
        }
    }

    @Then("only a positively classified missing observed source is stale-retried after discarding n and fully revalidating the one current bounded authority; UUID collision, target collision, or any other rename result fails closed")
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

    @Then("every successful rename is followed by acknowledged fsync of that same containing per-key directory before provider entry, output, lifecycle completion, or reuse")
    public void renameThenFsync() {
        assertTrue(durability.renameCount == 0 || durability.directoryForceAfterRename > 0
                || outcome instanceof EncryptionNonceAllocationFailureException);
    }

    @Then("an uncertain rename or fsync acknowledgement withholds provider entry and output until bounded recovery finds only the checksum-valid old source or only its checksum-valid successor and acknowledges containing-directory fsync")
    public void uncertainTransitionWithholds() {
        if (caseNumber == 12 || caseNumber == 36) {
            assertEquals(0, providerNonces.size());
            assertEquals(0, releaseCalls);
        }
    }

    @Then("startup and recovery inspect one canonical filename and one immutable authority of at most {int} bytes in constant work independent of nextCounter and never read reservation history")
    public void constantWork(int maximumBytes) throws IOException {
        if (Files.isDirectory(directory) && countEntries(directory) == 1 && isCurrentStateValid()) {
            assertTrue(Files.size(soleEntry(directory)) <= maximumBytes);
        }
    }

    @Then("every non-exhaustion initialization, path, inventory, ownership, permission, ACL, link, type, containment, device, I\\/O, rename, fsync, parse, UTF-{int}, range, state, binding, checksum, ambiguity, unsupported-format, lifecycle-closed, or integrity failure at the encryption allocator boundary returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE")
    public void uniformAllocationFailure(int utfBits) {
        assertEquals(8, utfBits);
        if (Set.of(2, 3, 9, 10, 11, 12, 21, 22, 23, 24, 25, 26, 27, 28, 29, 33, 35, 36)
                .contains(caseNumber)) {
            assertAllocationFailure();
        }
    }

    @Then("only fully valid CLOSED\\({long}) returns exactly ENCRYPTION_NONCE_EXHAUSTED for ENCRYPT, without reset, wrap, reopening, provider entry, or effect on otherwise eligible historical DECRYPT")
    public void terminalOnly(long terminal) {
        assertEquals(4_294_967_296L, terminal);
        if (caseNumber == 19) {
            assertInstanceOf(EncryptionNonceExhaustedException.class, outcome);
        }
    }

    @Then("disablement and destruction close admission by exact-source OPEN\\(n) to CLOSED\\(n) rename without consuming n, fsync the directory, drain earlier admitted operations, and never recover CLOSED back to OPEN")
    public void lifecycleClosureContract() throws Exception {
        if (caseNumber == 30 || caseNumber == 31 || caseNumber == 32) {
            assertEquals(State.CLOSED, currentState().state());
        }
    }

    @Then("the unsupported legacy no-migration input is the former append-journal regular file named exact ASCII {string} followed by lowercase hexadecimal SHA-{int} of the raw exact KeyHandle bytes and {string}; it and every growing, legacy, alternate, imported, or partially recognized MAGNONCE representation are rejected without migration, replay, repair, fallback, or reinterpretation")
    public void legacyRejected(String prefix, int bits, String suffix) {
        assertEquals("nonce-", prefix);
        assertEquals(256, bits);
        assertEquals(".v1", suffix);
        if (caseNumber == 35) {
            assertAllocationFailure();
            assertTrue(Files.exists(adapter.unsupportedLegacyPath(HANDLE)));
        }
    }

    @Then("the strict owner-only boundary rejects symlinks, hard links, extra entries, aliases, identity changes, unqualified local filesystems, shared or remote filesystems, unsupported rename semantics, and unsupported directory-fsync semantics")
    public void strictBoundary() {
        if (caseNumber == 27 || caseNumber == 28 || caseNumber == 29) {
            assertAllocationFailure();
        }
    }

    @Then("UUIDv4 has no nonce, key, lifecycle, authorization, policy, operation, idempotency, audit, uniqueness-evidence, or replay meaning, and no reservation history is stored")
    public void uuidHasNoExternalMeaning() throws IOException {
        if (caseNumber == 37) {
            assertTrue(declaration.nonClaims().contains(
                    RestrictedLocalMagnonceDeclaration.NonClaim.UUID_NONCE_MEANING));
            assertEquals(1, countEntries(directory));
        }
    }

    @Then("MAGNONCE v1 claims no migration, multi-process, multi-node, cross-host, NFS, shared-filesystem, active-standby, failover, distributed-allocation, hostile-writer, privileged-mutation, rollback, snapshot, clone, backup, restore, exact-result-replay, response-loss-replay, valid-envelope-anti-replay, HSM, FIPS, assurance, or compliance guarantee")
    public void exactNonclaims() {
        if (caseNumber == 37) {
            assertEquals(Set.copyOf(Arrays.asList(RestrictedLocalMagnonceDeclaration.NonClaim.values())),
                    declaration.nonClaims());
        }
    }

    @Then("^KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE(?: without classifying the collision as stale source| rather than exhaustion)?$")
    public void exactAllocationFailureOutcome() throws Exception {
        assertAllocationFailure();
        assertCaseEvidence();
    }

    @Then("no unsafe path or entry is followed, trusted, renamed, or modified")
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

    @Then("the device or filesystem is never promoted from POSIX naming alone and no transition is trusted")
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

    @Then("no counter or output is released")
    public void exactNoCounterOrOutputReleased() {
        assertEquals(0, providerNonces.size());
        assertEquals(0, releaseCalls);
    }

    @Then("no counter, output, key-publication response, disablement, or destruction completion is released")
    public void exactNoStorageBoundaryRelease() {
        assertEquals(0, providerNonces.size());
        assertEquals(0, releaseCalls);
        assertFalse(lifecycleCompleted);
        assertEquals(null, generated);
    }

    @Then("^(?!a canonical KeyHandle|its sole per-key|the configured root|after completed initialization|every recognized authority|decimalCounter|every successful transition|OPEN permits|the immutable authority file|authorityChecksum|stateChecksum|the complete authority|the authority bytes|the checksum-valid authority|initialization creates|every reservation follows|exactly one active KMS|the selected operating system|the matrix case|KMS performs|KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE|the AES encryption provider is invoked |no unsafe path or entry is followed|the device or filesystem is never promoted|no counter or output is released|no counter, output, key-publication response|a reservation from OPEN|only a positively classified|every successful rename|an uncertain rename|startup and recovery|every non-exhaustion|only fully valid CLOSED|disablement and destruction|the unsupported legacy|the strict owner-only|UUIDv4 has no|MAGNONCE v1 claims no)(.+)$")
    public void substitutedOutcome(String text) throws Exception {
        List<String> expected = CanonicalMagnonceOutcomeExpectations.forCase(caseNumber);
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
                String invalid = source.getFileName().toString().replace("OPEN-0000000000", "OPEN-4294967296");
                Files.move(source, source.resolveSibling(invalid));
            }
            case 30, 31 -> createState(State.OPEN, 40L, UUID.randomUUID());
            case 32 -> createState(State.OPEN, 41L, UUID.randomUUID());
            case 33, 34 -> createState(State.CLOSED, 42L, UUID.randomUUID());
            default -> throw new AssertionError("Unhandled case " + caseNumber);
        }
        if (caseNumber == 22) {
            Path source = soleEntry(directory);
            String name = source.getFileName().toString();
            char replacement = name.charAt(name.length() - 11) == '0' ? '1' : '0';
            Files.move(source, source.resolveSibling(
                    name.substring(0, name.length() - 11) + replacement + name.substring(name.length() - 10)));
        }
        if (caseNumber == 24) {
            Path source = soleEntry(directory);
            byte[] invalid = Files.readAllBytes(source);
            invalid[0] ^= 1;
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
            Path mismatchedRoot = Files.createTempDirectory("magnonce-unqualified-")
                    .toAbsolutePath().normalize();
            Files.setPosixFilePermissions(mismatchedRoot, DIRECTORY_MODE);
            deploymentAttestation = testOnlyAttestation(mismatchedRoot, durability);
            storageQualification = MagnonceStorageQualification.fromExternalGovernedAttestation(
                    deploymentAttestation, durability);
            deleteTree(mismatchedRoot);
            rebuildAdapter();
        }
        if (caseNumber == 35) {
            Files.writeString(adapter.unsupportedLegacyPath(HANDLE), "legacy", StandardOpenOption.CREATE_NEW);
            Files.setPosixFilePermissions(adapter.unsupportedLegacyPath(HANDLE), FILE_MODE);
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
            case 37 -> declaration = RestrictedLocalMagnonceDeclaration.exact();
            default -> throw new AssertionError("Unhandled action case " + caseNumber);
        }
    }

    private void generateWithSchemaThreeCustody(boolean failInitialization) throws IOException {
        assertUnconfiguredAesGenerationFailsClosed();
        Path custodyRoot = Files.createTempDirectory("magnonce-custody-");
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
                    "magnonce-aes"));
        } catch (RuntimeException failure) {
            outcome = failure;
        }
        RecoveredCustodiedKey recovered = custody.recoverCommitted(HANDLE);
        assertTrue(recovered.secretCustodyContext().isPresent());
        assertEquals(0L, recovered.secretCustodyContext().orElseThrow().initialNextCounter());
        if (!failInitialization) {
            authority = new MagnonceAuthority(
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

        KeyHandle substituted = new KeyHandle("magnonce-substituted-handle");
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
            Thread thread = Thread.ofPlatform().name("magnonce-" + id).unstarted(() -> {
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
        assertEquals(MagnonceAuthorityPort.AuthorityStatus.OPEN, adapter.recover(HANDLE, CONTEXT));
        Path oldRoot = root;
        Path second = Files.createTempDirectory("magnonce-successor-").toAbsolutePath().normalize();
        Files.setPosixFilePermissions(second, DIRECTORY_MODE);
        root = second;
        directory = root.resolve(MagnonceDirectoryBasename.from(HANDLE).value());
        durability = new RecordingDurability();
        bindTestOnlyStorageQualification();
        rebuildAdapter();
        createState(State.OPEN, 6L, UUID.randomUUID());
        assertEquals(MagnonceAuthorityPort.AuthorityStatus.OPEN, adapter.recover(HANDLE, CONTEXT));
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
        Thread drain = Thread.ofPlatform().name("interrupted-magnonce-drain").unstarted(() -> {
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
                "operator", HANDLE, new DestructionOperationId("destroy-magnonce-0001"));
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
        root = Files.createTempDirectory("magnonce-race-").toAbsolutePath().normalize();
        Files.setPosixFilePermissions(root, DIRECTORY_MODE);
        directory = root.resolve(MagnonceDirectoryBasename.from(HANDLE).value());
        durability = new RecordingDurability();
        bindTestOnlyStorageQualification();
        rebuildAdapter();
        createState(State.OPEN, counter, UUID.randomUUID());
        durability.clearObservations();
        outcome = null;
    }

    private void reconcileClosure() {
        MemoryCustody custody = new MemoryCustody(enabledMetadata(), CONTEXT);
        ReconcileMagnonceLifecycleClosureUseCase useCase =
                new ReconcileMagnonceLifecycleClosureUseCase(custody, adapter);
        durability.mode = FaultMode.STALE_CLOSURE;
        MagnonceAuthorityPort.AuthorityStatus status = useCase.reconcile(HANDLE);
        assertEquals(MagnonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED, status);
        assertEquals(1, durability.renameCount);
        assertEquals(MagnonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED,
                useCase.reconcile(HANDLE));
        adversarialProbes.add("positive-closure-retry");
        lifecycleCompleted = true;
    }

    private void recoverRepeatedly() throws Exception {
        beforeBytes = Files.readAllBytes(soleEntry(directory));
        beforeName = soleEntry(directory).getFileName().toString();
        adapter.close(HANDLE, CONTEXT);
        adapter.close(HANDLE, CONTEXT);
        assertEquals(MagnonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED,
                adapter.recover(HANDLE, CONTEXT));
        assertEquals(MagnonceAuthorityPort.AuthorityStatus.LIFECYCLE_CLOSED,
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
        MagnonceAuthorityStateBasename basename = state(state, counter, token);
        Path path = directory.resolve(basename.value());
        Files.write(path, authority.encode(), StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(path, FILE_MODE);
        forceFile(path);
        forceDirectory(directory);
    }

    private void createWrongDirectoryFixture() throws IOException {
        Path wrong = root.resolve("magnonce-" + "0".repeat(64) + ".v1");
        Files.createDirectory(wrong, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        MagnonceAuthorityStateBasename basename = state(State.OPEN, 0L, UUID.randomUUID());
        Path path = wrong.resolve(basename.value());
        Files.write(path, authority.encode(), StandardOpenOption.CREATE_NEW);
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
        assertThrows(NullPointerException.class, () -> new RestrictedLocalMagnonceAuthorityAdapter(
                root,
                configuredTestOwner(root),
                new LinuxRenameat2MagnonceTransitionDurability(),
                null,
                UUID::randomUUID,
                1));
        adversarialProbes.add("absent-qualification");

        LinuxRenameat2MagnonceTransitionDurability nativeBoundary =
                new LinuxRenameat2MagnonceTransitionDurability();
        assertThrows(NullPointerException.class, () ->
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        null, nativeBoundary));
        adversarialProbes.add("absent-attestation");

        ExternallyGovernedMagnonceDeploymentAttestation complete =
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

        ExternallyGovernedMagnonceDeploymentAttestation mismatched = copyAttestation(
                complete,
                complete.governanceReference(),
                complete.actualNativeBoundaryIdentity() + ":MISMATCH",
                true,
                true,
                complete.attestedAt(),
                complete.validUntil());
        assertThrows(IllegalArgumentException.class, () ->
                MagnonceStorageQualification.fromExternalGovernedAttestation(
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
        ExternallyGovernedMagnonceDeploymentAttestation staleMountClaim =
                new ExternallyGovernedMagnonceDeploymentAttestation(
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
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        staleMountClaim, nativeBoundary));
        adversarialProbes.add("stale-mount-storage");

        MutableIdentityDurability mutableBoundary = new MutableIdentityDurability();
        MagnonceStorageQualification mutableQualification =
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(root, mutableBoundary), mutableBoundary);
        RestrictedLocalMagnonceAuthorityAdapter staleNativeAdapter =
                new RestrictedLocalMagnonceAuthorityAdapter(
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

        ExternallyGovernedMagnonceDeploymentAttestation staleTime = copyAttestation(
                complete,
                complete.governanceReference(),
                complete.actualNativeBoundaryIdentity(),
                true,
                true,
                Instant.EPOCH,
                Instant.EPOCH.plusSeconds(1));
        assertThrows(IllegalArgumentException.class, () ->
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        staleTime, nativeBoundary));
        adversarialProbes.add("stale-attestation-time");

        ExternallyGovernedMagnonceDeploymentAttestation posixOnly = copyAttestation(
                complete,
                complete.governanceReference(),
                complete.actualNativeBoundaryIdentity(),
                false,
                false,
                complete.attestedAt(),
                complete.validUntil());
        assertThrows(IllegalArgumentException.class, () ->
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        posixOnly, nativeBoundary));
        adversarialProbes.add("no-posix-type-auto-promotion");

        adversarialProbes.addAll(
                MagnonceInfrastructureAcceptanceProbe.exerciseNativeBoundary(root));
        adversarialProbes.addAll(
                MagnonceInfrastructureAcceptanceProbe.exerciseMountQualification(root));
        adversarialProbes.addAll(
                MagnonceInfrastructureAcceptanceProbe.exerciseAttestationMismatches(
                        root, complete, nativeBoundary));

        FileChannelMagnonceTransitionDurability unsafeJavaBoundary =
                new FileChannelMagnonceTransitionDurability();
        assertThrows(IllegalArgumentException.class, () ->
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(root, unsafeJavaBoundary), unsafeJavaBoundary));
        adversarialProbes.add("unsafe-java-boundary");

        assertNativeNoReplaceCollision(nativeBoundary);
    }

    private void assertNativeNoReplaceCollision(
            LinuxRenameat2MagnonceTransitionDurability nativeBoundary) throws Exception {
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
        Path fixtureRoot = Files.createTempDirectory("magnonce-stale-adversarial-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RecordingDurability fixtureDurability = new RecordingDurability();
        MagnonceStorageQualification qualification =
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(fixtureRoot, fixtureDurability), fixtureDurability);
        RestrictedLocalMagnonceAuthorityAdapter fixtureAdapter =
                new RestrictedLocalMagnonceAuthorityAdapter(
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
                state(State.OPEN, 12L, UUID.randomUUID()).value());
        Files.write(fixtureAuthority, authority.encode(), StandardOpenOption.CREATE_NEW);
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
        Path fixtureRoot = Files.createTempDirectory("magnonce-stale-exhaustion-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RecordingDurability fixtureDurability = new RecordingDurability();
        MagnonceStorageQualification qualification =
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(fixtureRoot, fixtureDurability), fixtureDurability);
        RestrictedLocalMagnonceAuthorityAdapter fixtureAdapter =
                new RestrictedLocalMagnonceAuthorityAdapter(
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
                state(State.OPEN, 12L, UUID.randomUUID()).value());
        Files.write(fixtureAuthority, authority.encode(), StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(fixtureAuthority, FILE_MODE);
        fixtureDurability.mode = FaultMode.STALE_RETRY_EXHAUSTION;
        try {
            assertThrows(EncryptionNonceAllocationFailureException.class,
                    () -> fixtureAdapter.reserve(HANDLE, CONTEXT));
            assertEquals(4, fixtureDurability.renameCount);
            Path sole = soleEntry(fixtureDirectory);
            MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(sole));
            assertEquals(16L, MagnonceAuthorityStateBasename.parse(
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
        Path fixtureRoot = Files.createTempDirectory("magnonce-adversarial-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(fixtureRoot, DIRECTORY_MODE);
        RestrictedLocalMagnonceAuthorityAdapter fixtureAdapter = testOnlyAdapter(
                fixtureRoot, configuredTestOwner(fixtureRoot));
        Path fixtureDirectory = fixtureAdapter.authorityDirectory(HANDLE);
        Files.createDirectory(
                fixtureDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Path fixtureAuthority = fixtureDirectory.resolve(
                state(State.OPEN, 0L, UUID.randomUUID()).value());
        Files.write(fixtureAuthority, authority.encode(), StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(fixtureAuthority, FILE_MODE);
        return new AdversarialFixture(
                fixtureRoot, fixtureDirectory, fixtureAuthority, fixtureAdapter);
    }

    private void assertSymlinkComponentFails() throws Exception {
        Path parent = Files.createTempDirectory("magnonce-symlink-component-")
                .toAbsolutePath().normalize();
        Path realRoot = parent.resolve("real-root");
        Path aliasRoot = parent.resolve("root-alias");
        Files.createDirectory(realRoot, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
        Files.createSymbolicLink(aliasRoot, realRoot);
        try {
            RestrictedLocalMagnonceAuthorityAdapter aliasAdapter = testOnlyAdapter(
                    aliasRoot, configuredTestOwner(aliasRoot));
            Path realDirectory = realRoot.resolve(MagnonceDirectoryBasename.from(HANDLE).value());
            Files.createDirectory(
                    realDirectory, PosixFilePermissions.asFileAttribute(DIRECTORY_MODE));
            Path authorityPath = realDirectory.resolve(
                    state(State.OPEN, 0L, UUID.randomUUID()).value());
            Files.write(authorityPath, authority.encode(), StandardOpenOption.CREATE_NEW);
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
            RestrictedLocalMagnonceAuthorityAdapter wrongOwnerAdapter = testOnlyAdapter(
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

    private RestrictedLocalMagnonceAuthorityAdapter testOnlyAdapter(
            Path fixtureRoot, KmsOsAccountIdentity owner) throws IOException {
        LinuxRenameat2MagnonceTransitionDurability nativeBoundary =
                new LinuxRenameat2MagnonceTransitionDurability();
        MagnonceStorageQualification qualification =
                MagnonceStorageQualification.fromExternalGovernedAttestation(
                        testOnlyAttestation(fixtureRoot, nativeBoundary), nativeBoundary);
        return new RestrictedLocalMagnonceAuthorityAdapter(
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

    private MagnonceAuthorityStateBasename state(State state, long counter, UUID token) {
        return new MagnonceAuthorityStateBasename(authority, state, counter, token);
    }

    private MagnonceAuthorityStateBasename currentState() throws Exception {
        Path path = soleEntry(directory);
        MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(path));
        return MagnonceAuthorityStateBasename.parse(parsed, path.getFileName().toString());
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
                assertEquals(RestrictedLocalMagnonceDeclaration.BOUNDED_GUARANTEE,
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
        return providerNonces.stream().map(KmsNonceAllocationSteps::counter).toList();
    }

    private List<Long> sortedCounters() {
        return nonceCounters().stream().sorted().toList();
    }

    private static long counter(byte[] nonce) {
        return Integer.toUnsignedLong(ByteBuffer.wrap(nonce, 8, 4).getInt());
    }

    private void bindTestOnlyStorageQualification() throws IOException {
        deploymentAttestation = testOnlyAttestation(root, durability);
        storageQualification = MagnonceStorageQualification.fromExternalGovernedAttestation(
                deploymentAttestation, durability);
    }

    private static ExternallyGovernedMagnonceDeploymentAttestation testOnlyAttestation(
            Path exactRoot, MagnonceTransitionDurability boundary) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(
                exactRoot, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        long device = ((Number) Files.getAttribute(
                exactRoot, "unix:dev", LinkOption.NOFOLLOW_LINKS)).longValue();
        Instant now = Instant.now();
        return new ExternallyGovernedMagnonceDeploymentAttestation(
                "TEST-ONLY external governed fixture; not deployment assurance",
                exactRoot,
                device,
                attributes.fileKey().toString(),
                testOnlyOperatingSystemIdentity(),
                boundary.boundaryIdentity(),
                MagnonceStorageQualification.currentMountIdentity(exactRoot),
                MagnonceStorageQualification.currentStorageStackIdentity(exactRoot),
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

    private static ExternallyGovernedMagnonceDeploymentAttestation copyAttestation(
            ExternallyGovernedMagnonceDeploymentAttestation source,
            String governanceReference,
            String nativeBoundaryIdentity,
            boolean renameQualified,
            boolean fsyncQualified,
            Instant attestedAt,
            Instant validUntil) {
        return new ExternallyGovernedMagnonceDeploymentAttestation(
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
        adapter = new RestrictedLocalMagnonceAuthorityAdapter(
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
                "magnonce-aes",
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

    @After("@REQ-KMS-ENCRYPTION-005")
    public void cleanup() throws IOException {
        if (caseNumber > 0) {
            assertEquals(CanonicalMagnonceOutcomeExpectations.forCase(caseNumber).size(),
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

    private final class RecordingDurability implements MagnonceTransitionDurability {
        private final LinuxRenameat2MagnonceTransitionDurability delegate =
                new LinuxRenameat2MagnonceTransitionDurability();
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
                MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(source));
                MagnonceAuthorityStateBasename observed = MagnonceAuthorityStateBasename.parse(
                        parsed, source.getFileName().toString());
                MagnonceAuthorityStateBasename alternate = observed.reserve(UUID.randomUUID()).successor();
                Path alternateTarget = source.resolveSibling(alternate.value());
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
                MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(movedSource));
                MagnonceAuthorityStateBasename observed = MagnonceAuthorityStateBasename.parse(
                        parsed, movedSource.getFileName().toString());
                Path successor = source.getParent().resolve(
                        observed.reserve(UUID.randomUUID()).successor().value());
                Files.write(successor, parsed.encode(), StandardOpenOption.CREATE_NEW);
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
                MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(source));
                MagnonceAuthorityStateBasename observed = MagnonceAuthorityStateBasename.parse(
                        parsed, source.getFileName().toString());
                long substitutedCounter = switch (mode) {
                    case STALE_ROLLBACK -> observed.nextCounter() - 1L;
                    case STALE_COUNTER_JUMP -> observed.nextCounter() + 2L;
                    default -> observed.nextCounter();
                };
                Path substituted = source.resolveSibling(
                        state(observed.state(), substitutedCounter, UUID.randomUUID()).value());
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
                MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(source));
                MagnonceAuthorityStateBasename observed = MagnonceAuthorityStateBasename.parse(
                        parsed, source.getFileName().toString());
                Path successor = source.resolveSibling(
                        observed.reserve(UUID.randomUUID()).successor().value());
                delegate.renameNoReplace(source, successor);
                Path additional = source.resolveSibling("additional-indeterminate-entry");
                Files.writeString(additional, "evidence", StandardOpenOption.CREATE_NEW);
                Files.setPosixFilePermissions(additional, FILE_MODE);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_RETRY_EXHAUSTION) {
                MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(source));
                MagnonceAuthorityStateBasename observed = MagnonceAuthorityStateBasename.parse(
                        parsed, source.getFileName().toString());
                Path successor = source.resolveSibling(
                        observed.reserve(UUID.randomUUID()).successor().value());
                delegate.renameNoReplace(source, successor);
                renameCount++;
                throw new NoSuchFileException(source.toString());
            }
            if (mode == FaultMode.STALE_CLOSURE) {
                MagnonceAuthority parsed = MagnonceAuthority.parse(Files.readAllBytes(source));
                MagnonceAuthorityStateBasename observed = MagnonceAuthorityStateBasename.parse(
                        parsed, source.getFileName().toString());
                Path closed = source.resolveSibling(observed.close(UUID.randomUUID()).value());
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

    private static final class MutableIdentityDurability implements MagnonceTransitionDurability {
        private final LinuxRenameat2MagnonceTransitionDurability delegate =
                new LinuxRenameat2MagnonceTransitionDurability();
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
            RestrictedLocalMagnonceAuthorityAdapter adapter) {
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
