package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.signing.AuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.AuditedSigningAuthorizationPort;
import com.magrathea.trustengine.application.kms.signing.PolicyEnforcedAuditedSignContentUseCase;
import com.magrathea.trustengine.application.kms.signing.SigningOperationIdConflictException;
import com.magrathea.trustengine.application.kms.signing.profile.ContentProfileException;
import com.magrathea.trustengine.application.kms.signing.profile.SelectContentSigningProfileUseCase;
import com.magrathea.trustengine.application.kms.signing.profile.SignedContent;
import com.magrathea.trustengine.application.kms.signing.profile.audited.ProfiledAuditedContentUseCase;
import com.magrathea.trustengine.kms.signing.journal.SigningJournalEvent;
import com.magrathea.trustengine.application.kms.signing.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.signing.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GeneratedAsymmetricKey;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.application.kms.custody.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.audit.SigningAuditEvent;
import com.magrathea.trustengine.application.kms.audit.SigningIntentAuditEvent;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeyProvider;
import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.application.kms.audit.SigningSuccessAuditEvent;
import com.magrathea.trustengine.apiadapter.kms.KmsKeyLifecycleCucumberConfiguration.TrustedCallerContext;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelCustodyPublicationDurability;
import com.magrathea.trustengine.infrastructure.kms.custody.FileChannelRecoveryIndexDurability;
import com.magrathea.trustengine.infrastructure.kms.profile.SnakeYamlContentSigningProfiles;
import com.magrathea.trustengine.infrastructure.kms.signing.FixedWidthSigningRequestFingerprintCodecAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaContentSigningAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalSigningAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.FileChannelSigningResultJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalAuditedSigningProtocolLockAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.RestrictedLocalSigningResultJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.signing.journal.SigningResultJournalDurability;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import com.magrathea.trustengine.kms.signing.SigningAuditEventId;
import com.magrathea.trustengine.kms.signing.SigningAuditEventPhase;
import com.magrathea.trustengine.kms.signing.SigningAuditEventType;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import com.magrathea.trustengine.kms.signing.SigningOperationKind;
import com.magrathea.trustengine.kms.signing.SigningScheme;
import com.magrathea.trustengine.application.kms.signing.SigningSuccessResult;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;

import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

public class KmsAuditedSignContentSteps {
    private static final KeyHandle ACCEPTANCE_KEY_HANDLE =
            new KeyHandle("YXVkaXRlZC1zaWduLWtleQ");
    private static final Instant CREATED_AT = Instant.parse("2026-02-03T04:05:06Z");
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:07Z");
    private static final List<String> FORBIDDEN_TEXT = List.of(
            "PRIVATE KEY",
            "SECRET KEY",
            "PROVIDER-SECRET-FIXTURE",
            "CREDENTIAL-FIXTURE",
            "TRANSPORT-CORRELATION-FIXTURE");

    private final TrustedCallerContext trustedCallerContext;
    private final Path fixtureRoot = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-audited-sign-content-" + UUID.randomUUID());
    private final Path custodyDirectory = fixtureRoot.resolve("restricted-custody");
    private final Path generationOutboxDirectory = fixtureRoot.resolve("generation-audit-outbox");
    private final Path signingOutboxDirectory = fixtureRoot.resolve("signing-audit-outbox");
    private final Path journalDirectory = fixtureRoot.resolve("signing-result-journal");
    private final Path externalKeyDirectory = fixtureRoot.resolve("external-journal-keys");
    private final List<String> protocolOrder = new ArrayList<>();

    private SigningOperationId operationId;
    private final byte[] content = "hello-world".getBytes(StandardCharsets.UTF_8);
    private GenerateKeyResult generatedKey;
    private PlainFileKeyStoreAdapter custody;
    private SigningResultJournalKeys expectedKeys;
    private SigningResultJournalKeyProvider keyProvider;
    private RestrictedLocalSigningResultJournalAdapter journal;
    private RestrictedLocalSigningAuditOutboxAdapter signingOutbox;
    private byte[] releasedSignature;
    private byte[] privateKeyBytes;
    private Map<String, byte[]> journalBytesAfterSuccess = Map.of();
    private byte[] outboxBytesAfterSuccess;
    private List<SigningAuditEvent> signingEvents = List.of();
    private SigningJournalEvent.SigningCommitted committedOperation;
    private int providerInvocations;
    private int journalProtocolForces;
    private int auditProtocolForces;
    private boolean protocolActive;
    private boolean authorizationObserved;
    private static final PolicyEvaluationId PROFILE_EVALUATION = new PolicyEvaluationId("ZXZhbHVhdGlvbi0wMDAwMQ");
    private static final PolicySnapshot PROFILE_POLICY = new PolicySnapshot(
            new PolicyId("cG9saWN5LTAwMDAwMDAwMQ"), new PolicyVersion(1), List.of(
                    new PolicyRule(new PolicyRuleId("cnVsZS1hbGxvdy0wMDAwMg"),
                            PolicyEffect.ALLOW, PolicyOperation.SIGN_CONTENT)));
    private byte[] selectedYaml;
    private String selectedRevision;
    private SignedContent profiledSignature;
    private ContentProfileException profileRefusal;

    public KmsAuditedSignContentSteps(TrustedCallerContext trustedCallerContext) {
        this.trustedCallerContext = trustedCallerContext;
    }

    @Given("SigningOperationId {string} identifies this logical signing command")
    public void signingOperationIdentifiesLogicalCommand(String token) {
        operationId = new SigningOperationId(token);
    }

    @Given("an ENABLED key exists with algorithm EC_P256 and usage SIGN")
    public void enabledEcP256SigningKeyExists() throws IOException {
        Files.createDirectory(fixtureRoot);
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                configuration,
                ACCEPTANCE_KEY_HANDLE::token,
                new FileChannelCustodyPublicationDurability(),
                new FileChannelRecoveryIndexDurability());
        RestrictedLocalKeyAuditOutboxAdapter generationOutbox =
                new RestrictedLocalKeyAuditOutboxAdapter(generationOutboxDirectory);
        generatedKey = new GenerateKeyUseCase(
                        custody,
                        generationOutbox,
                        Clock.fixed(CREATED_AT, ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "acceptance-key-generator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "audited-content-signing-key"));
        assertEquals(ACCEPTANCE_KEY_HANDLE, generatedKey.keyHandle());
        assertEquals(KeyLifecycleState.ENABLED, generatedKey.metadata().state());
        assertEquals(KmsKeyAlgorithm.EC_P256, generatedKey.metadata().algorithm());
        assertEquals(Set.of(KmsKeyUsage.SIGN), generatedKey.metadata().usages());
        privateKeyBytes = Files.readAllBytes(
                custodyDirectory.resolve(ACCEPTANCE_KEY_HANDLE.token() + ".pk8"));
    }

    @Given("a new durable local audit outbox and a new encrypted signing-result journal")
    public void durableSigningStoresExist() throws IOException {
        Files.createDirectory(
                externalKeyDirectory,
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        byte[] encryptionKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        byte[] requestBindingKey = new byte[SigningResultJournalKeys.KEY_BYTES];
        for (int index = 0; index < SigningResultJournalKeys.KEY_BYTES; index++) {
            encryptionKey[index] = (byte) (0x20 + index);
            requestBindingKey[index] = (byte) (0x70 + index);
        }
        Path encryptionKeyPath = externalKeyDirectory.resolve("journal-aes.key");
        Path requestBindingKeyPath = externalKeyDirectory.resolve("request-binding-hmac.key");
        Files.write(encryptionKeyPath, encryptionKey, StandardOpenOption.CREATE_NEW);
        Files.write(requestBindingKeyPath, requestBindingKey, StandardOpenOption.CREATE_NEW);
        Files.setPosixFilePermissions(encryptionKeyPath, PosixFilePermissions.fromString("rw-------"));
        Files.setPosixFilePermissions(requestBindingKeyPath, PosixFilePermissions.fromString("rw-------"));
        expectedKeys = new SigningResultJournalKeys(
                "audited-sign-content-key-v1", encryptionKey, requestBindingKey);
        keyProvider = new ExternalAcceptanceKeyProvider(
                expectedKeys.keyIdentifier(), encryptionKeyPath, requestBindingKeyPath);
        journal = new RestrictedLocalSigningResultJournalAdapter(
                journalDirectory, keyProvider, new ObservingJournalDurability());
        signingOutbox = new RestrictedLocalSigningAuditOutboxAdapter(
                signingOutboxDirectory, new ObservingAuditDurability());
        journalProtocolForces = 0;
        auditProtocolForces = 0;
        protocolOrder.clear();
    }

    @When("the operator submits the managed audited request without a selected profile")
    public void requestWithoutSelectedAuditedProfile() {
        profileRefusal = assertThrows(ContentProfileException.class, () -> signWith(profiledSigner()));
    }

    @Then("audited signing refuses the missing profile before journal reservation, audit, or provider use")
    public void refusedAuditedProfile() {
        assertEquals(ContentProfileException.Reason.PROFILE_UNAVAILABLE, profileRefusal.reason());
        assertEquals(0, providerInvocations, "The unprofiled audited request reached the provider");
        assertTrue(journal.retainedKeyIdentifier(operationId).isEmpty());
        assertTrue(signingOutbox.readSigningCommitted().isEmpty());
    }

    @Given("the key has the following profile selected for audited content signing:")
    public void selectAuditedProfile(String document) throws Exception {
        selectedYaml = document.getBytes(StandardCharsets.UTF_8);
        selectedRevision = "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(selectedYaml));
    }

    @When("the operator signs with the selected profile and reopens the durable signing stores")
    public void signAndReopen() throws IOException {
        profiledSignature = signWith(profiledSigner());
        journalBytesAfterSuccess = LogicalSigningJournalEvidence.snapshot(journal);
        outboxBytesAfterSuccess = Files.readAllBytes(signingOutbox.outboxPath());
        journal = new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        signingOutbox = new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
    }

    @Then("replay and recovery return the exact signature with the original profile revision")
    public void profiledReplayAndRecovery() throws IOException {
        var signer = profiledSigner();
        var replay = signWith(signer);
        var recovered = signer.recover(trustedCallerContext.requireCallerIdentity(), operationId, ACCEPTANCE_KEY_HANDLE,
                selectedRevision, content).orElseThrow();
        assertEquals(selectedRevision, profiledSignature.profileRevision());
        assertEquals(selectedRevision, replay.profileRevision());
        assertEquals(selectedRevision, recovered.profileRevision());
        assertArrayEquals(profiledSignature.signature(), replay.signature());
        assertArrayEquals(profiledSignature.signature(),
                assertInstanceOf(SigningSuccessResult.class, recovered.terminalResult()).derSignature());
        assertProfiledStoresUnchanged();
    }

    @When("the configured YAML changes to another revision with the same signature suite")
    public void changeSelectedRevision() throws Exception {
        selectAuditedProfile(new String(selectedYaml, StandardCharsets.UTF_8) + "\n# Revised policy document\n");
        assertNotEquals(profiledSignature.profileRevision(), selectedRevision);
    }

    @Then("replay and recovery cannot rebind the operation or invoke the signing provider again")
    public void refusedRebinding() throws IOException {
        var signer = profiledSigner();
        assertThrows(SigningOperationIdConflictException.class, () -> signWith(signer));
        assertThrows(SigningOperationIdConflictException.class, () -> signer.recover(
                trustedCallerContext.requireCallerIdentity(), operationId, ACCEPTANCE_KEY_HANDLE, selectedRevision, content));
        assertProfiledStoresUnchanged();
    }

    private SignedContent signWith(ProfiledAuditedContentUseCase signer) {
        return signer.sign(trustedCallerContext.requireCallerIdentity(), PROFILE_EVALUATION, operationId,
                ACCEPTANCE_KEY_HANDLE, selectedRevision, content);
    }

    private ProfiledAuditedContentUseCase profiledSigner() {
        var provider = new JcaContentSigningAdapter(custody);
        var lock = new RestrictedLocalAuditedSigningProtocolLockAdapter(journalDirectory.resolveSibling("signing-journal-lock"));
        AuditedSigningAuthorizationPort authorize = (caller, key) -> {
            assertEquals(trustedCallerContext.requireCallerIdentity(), caller);
            assertEquals(ACCEPTANCE_KEY_HANDLE, key);
        };
        var clock = Clock.fixed(COMPLETED_AT, ZoneOffset.UTC);
        var audited = KmsAcceptanceUseCaseFactory.auditedSigning(authorize, custody, keyProvider, journal, signingOutbox,
                (key, algorithm, bytes) -> {
                    assertEquals(1, signingOutbox.readSigningCommitted().size());
                    providerInvocations++;
                    return provider.signContent(key, algorithm, bytes);
                }, lock, clock);
        var recovery = KmsAcceptanceUseCaseFactory.recovery(authorize, custody, keyProvider, journal, signingOutbox, lock, clock);
        Map<KeyHandle, byte[]> yaml = selectedYaml == null ? Map.of() : Map.of(ACCEPTANCE_KEY_HANDLE, selectedYaml);
        var selection = new SelectContentSigningProfileUseCase(new SnakeYamlContentSigningProfiles(yaml),
                (caller, key, operation, profile) -> caller.equals(trustedCallerContext.requireCallerIdentity())
                        && ACCEPTANCE_KEY_HANDLE.equals(key) && selectedRevision.equals(profile.revision()));
        return new ProfiledAuditedContentUseCase(selection,
                new PolicyEnforcedAuditedSignContentUseCase(audited, () -> PROFILE_POLICY), recovery);
    }

    private void assertProfiledStoresUnchanged() throws IOException {
        assertEquals(1, providerInvocations);
        assertEquals(2, signingOutbox.readSigningCommitted().size());
        LogicalSigningJournalEvidence.assertUnchanged(journalBytesAfterSuccess, journal);
        assertArrayEquals(outboxBytesAfterSuccess, Files.readAllBytes(signingOutbox.outboxPath()));
    }

    @When("the caller invokes signContent with the key's KeyHandle and SHA_256_WITH_ECDSA")
    public void callerInvokesAuditedSignContent() {
        RecoverableKeyCustodyPort observedCustody = new RecoverableKeyCustodyPort() {
            @Override
            public com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey recoverCommitted(
                    KeyHandle keyHandle) {
                var recovered = custody.recoverCommitted(keyHandle);
                protocolOrder.add("eligibility-validated");
                return recovered;
            }

            @Override
            public List<com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey>
                    recoverAllCommitted() {
                return custody.recoverAllCommitted();
            }
        };
        JcaContentSigningAdapter realJcaProvider = new JcaContentSigningAdapter(custody);
        ContentSigningProviderPort observedProvider = (keyHandle, algorithm, exactContent) -> {
            assertOrdered("journal-reservation-durable", "key-signing-intent-durable");
            assertEquals(1, signingOutbox.readSigningCommitted().size());
            assertInstanceOf(SigningIntentAuditEvent.class,
                    signingOutbox.readSigningCommitted().getFirst());
            providerInvocations++;
            protocolOrder.add("provider-invoked");
            return realJcaProvider.signContent(keyHandle, algorithm, exactContent);
        };
        AuditedSignContentUseCase useCase = KmsAcceptanceUseCaseFactory.auditedSigning(
                (caller, keyHandle) -> {
                    assertEquals(trustedCallerContext.requireCallerIdentity(), caller);
                    assertEquals(ACCEPTANCE_KEY_HANDLE, keyHandle);
                    authorizationObserved = true;
                    protocolOrder.add("authorized");
                },
                observedCustody,
                keyProvider,
                journal,
                signingOutbox,
                observedProvider,
                new RestrictedLocalAuditedSigningProtocolLockAdapter(
                        journalDirectory.resolveSibling("signing-journal-lock")),
                Clock.fixed(COMPLETED_AT, ZoneOffset.UTC));

        protocolActive = true;
        releasedSignature = useCase.signContent(
                trustedCallerContext.requireCallerIdentity(),
                operationId,
                ACCEPTANCE_KEY_HANDLE,
                ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                content);
        protocolOrder.add("signature-released");
        protocolActive = false;
        signingEvents = signingOutbox.readSigningCommitted();
        committedOperation = journal.findCommittedAuditedOperation(operationId).orElseThrow();
        assertTrue(authorizationObserved);
        assertOrdered("authorized", "eligibility-validated", "journal-reservation-durable");
    }

    @Then("the encrypted journal durably reserves the complete operation binding and bounded terminal-result capacity")
    public void journalReservesCompleteBindingAndCapacity() {
        assertEquals(operationId, committedOperation.binding().operationId());
        assertEquals(trustedCallerContext.requireCallerIdentity(),
                committedOperation.binding().callerIdentity());
        assertEquals(ACCEPTANCE_KEY_HANDLE, committedOperation.binding().keyHandle());
        assertEquals(SigningOperationKind.SIGN_CONTENT,
                committedOperation.binding().operationKind());
        assertEquals(SigningScheme.SHA_256_WITH_ECDSA,
                committedOperation.binding().signingScheme());
        FixedWidthSigningRequestFingerprintCodecAdapter fingerprintCodec =
                new FixedWidthSigningRequestFingerprintCodecAdapter();
        assertEquals(32, fingerprintCodec.encode(
                committedOperation.binding().fingerprint()).length);
        assertNotEquals(
                fingerprintCodec.decode(sha256(content)),
                committedOperation.binding().fingerprint(),
                "the externally keyed versioned fingerprint must not be a raw content digest");
        assertEquals(2, journalProtocolForces);
        assertTrue(committedOperation.reservationCommitment().matches("[0-9a-f]{64}"));
    }

    @Then("exactly one durable KEY_SIGNING_INTENT identifies the SigningOperationId, caller, KeyHandle, SIGN_CONTENT, and SHA_256_WITH_ECDSA")
    public void exactlyOneSigningIntentIdentifiesBinding() {
        List<SigningIntentAuditEvent> intents = signingEvents.stream()
                .filter(SigningIntentAuditEvent.class::isInstance)
                .map(SigningIntentAuditEvent.class::cast)
                .toList();
        assertEquals(1, intents.size());
        SigningIntentAuditEvent intent = intents.getFirst();
        assertEquals(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.INTENT),
                intent.eventId());
        assertEquals(SigningAuditEventType.KEY_SIGNING_INTENT, intent.type());
        assertEquals(trustedCallerContext.requireCallerIdentity(), intent.callerIdentity());
        assertEquals(ACCEPTANCE_KEY_HANDLE, intent.keyHandle());
        assertEquals(SigningOperationKind.SIGN_CONTENT, intent.operationKind());
        assertEquals(SigningScheme.SHA_256_WITH_ECDSA, intent.signingScheme());
        assertEquals(committedOperation.binding().fingerprint(), intent.requestFingerprint());
        assertEquals(committedOperation.reservationCommitment(), intent.reservationCommitment());
        assertEquals(
                committedOperation.intentCommitment(),
                signingOutbox.committedFrameCommitment(intent.eventId()));
    }

    @Then("the journal reservation is durably committed before KEY_SIGNING_INTENT")
    public void reservationPrecedesIntent() {
        assertOrdered("journal-reservation-durable", "key-signing-intent-durable");
    }

    @Then("KEY_SIGNING_INTENT is durably committed before the signing provider is invoked")
    public void intentPrecedesProvider() {
        assertOrdered("key-signing-intent-durable", "provider-invoked");
    }

    @Then("the signing provider is invoked exactly once")
    public void providerIsInvokedExactlyOnce() {
        assertEquals(1, providerInvocations);
    }

    @Then("the exact DER-encoded ECDSA-Sig-Value is durably committed in the encrypted journal")
    public void exactDerSignatureIsDurable() throws Exception {
        SigningSuccessResult exactResult = assertInstanceOf(
                SigningSuccessResult.class, committedOperation.terminalResult());
        assertArrayEquals(releasedSignature, exactResult.derSignature());
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(
                new X509EncodedKeySpec(
                        ((GeneratedAsymmetricKey) generatedKey).subjectPublicKeyInfo())));
        verifier.update(content);
        assertTrue(verifier.verify(exactResult.derSignature()));
        assertTrue(committedOperation.terminalResultCommitment().matches("[0-9a-f]{64}"));
    }

    @Then("exactly one durable KEY_USED_FOR_SIGN identifies the same SigningOperationId and records SUCCESS and the completion timestamp")
    public void exactlyOneSuccessfulTerminalEventExists() {
        List<SigningSuccessAuditEvent> successes = signingEvents.stream()
                .filter(SigningSuccessAuditEvent.class::isInstance)
                .map(SigningSuccessAuditEvent.class::cast)
                .toList();
        assertEquals(1, successes.size());
        SigningSuccessAuditEvent success = successes.getFirst();
        assertEquals(
                new SigningAuditEventId(operationId, SigningAuditEventPhase.TERMINAL),
                success.eventId());
        assertEquals(SigningAuditEventType.KEY_USED_FOR_SIGN, success.type());
        assertEquals(SigningTerminalOutcome.SUCCESS, success.outcome());
        assertEquals(COMPLETED_AT, success.occurredAt());
        assertEquals(committedOperation.terminalResultCommitment(),
                success.terminalResultCommitment());
        assertEquals(committedOperation.binding().fingerprint(), success.requestFingerprint());
        assertEquals(2, signingEvents.size());
    }

    @Then("the terminal result is durably committed before KEY_USED_FOR_SIGN")
    public void terminalResultPrecedesTerminalAudit() {
        assertOrdered("terminal-result-durable", "key-used-for-sign-durable");
        assertEquals(2, auditProtocolForces);
    }

    @Then("the exact signature is released only after KEY_USED_FOR_SIGN is durably committed")
    public void signatureReleaseFollowsTerminalAudit() {
        assertOrdered("key-used-for-sign-durable", "signature-released");
        assertArrayEquals(
                assertInstanceOf(SigningSuccessResult.class, committedOperation.terminalResult())
                        .derSignature(),
                releasedSignature);
    }

    @Then("neither audit event contains content, digest, signature, private material, provider secret, credential, or transport correlation data")
    public void auditEventsAndRawOutboxExcludeForbiddenData() throws IOException {
        assertTrue(Arrays.stream(SigningIntentAuditEvent.class.getRecordComponents())
                .map(component -> component.getName().toLowerCase(Locale.ROOT))
                .noneMatch(KmsAuditedSignContentSteps::forbiddenAuditField));
        assertTrue(Arrays.stream(SigningSuccessAuditEvent.class.getRecordComponents())
                .map(component -> component.getName().toLowerCase(Locale.ROOT))
                .noneMatch(KmsAuditedSignContentSteps::forbiddenAuditField));
        byte[] rawOutbox = Files.readAllBytes(signingOutbox.outboxPath());
        byte[] rawJournal = LogicalSigningJournalEvidence.allBytes(journal);
        for (byte[] rawStore : List.of(rawOutbox, rawJournal)) {
            assertFalse(contains(rawStore, content));
            assertFalse(contains(rawStore, sha256(content)));
            assertFalse(contains(rawStore, releasedSignature));
            assertFalse(contains(rawStore, privateKeyBytes));
            assertFalse(contains(rawStore, expectedKeys.encryptionKey()));
            assertFalse(contains(rawStore, expectedKeys.requestBindingKey()));
        }
        String rawText = new String(rawOutbox, StandardCharsets.ISO_8859_1)
                .toUpperCase(Locale.ROOT);
        FORBIDDEN_TEXT.forEach(forbidden -> assertFalse(rawText.contains(forbidden)));
    }

    @Then("reopening both durable stores yields the same operation, exact signature result, and two audit events unchanged")
    public void reopeningStoresPreservesBindingResultAndEvents() throws IOException {
        journalBytesAfterSuccess = LogicalSigningJournalEvidence.snapshot(journal);
        outboxBytesAfterSuccess = Files.readAllBytes(signingOutbox.outboxPath());
        RestrictedLocalSigningResultJournalAdapter reopenedJournal =
                new RestrictedLocalSigningResultJournalAdapter(journalDirectory, keyProvider);
        RestrictedLocalSigningAuditOutboxAdapter reopenedOutbox =
                new RestrictedLocalSigningAuditOutboxAdapter(signingOutboxDirectory);
        SigningJournalEvent.SigningCommitted reopened =
                reopenedJournal.findCommittedAuditedOperation(operationId).orElseThrow();
        assertEquals(committedOperation, reopened);
        assertArrayEquals(
                releasedSignature,
                assertInstanceOf(SigningSuccessResult.class, reopened.terminalResult()).derSignature());
        assertEquals(signingEvents, reopenedOutbox.readSigningCommitted());
        assertEquals(2, reopenedOutbox.readSigningCommitted().size());
        SigningIntentAuditEvent reopenedIntent = assertInstanceOf(
                SigningIntentAuditEvent.class, reopenedOutbox.readSigningCommitted().getFirst());
        SigningSuccessAuditEvent reopenedSuccess = assertInstanceOf(
                SigningSuccessAuditEvent.class, reopenedOutbox.readSigningCommitted().getLast());
        assertEquals(reopened.reservationCommitment(), reopenedIntent.reservationCommitment());
        assertEquals(
                reopened.intentCommitment(),
                reopenedOutbox.committedFrameCommitment(reopenedIntent.eventId()));
        assertEquals(reopened.terminalResultCommitment(), reopenedSuccess.terminalResultCommitment());
        LogicalSigningJournalEvidence.assertUnchanged(journalBytesAfterSuccess, reopenedJournal);
        assertArrayEquals(outboxBytesAfterSuccess, Files.readAllBytes(reopenedOutbox.outboxPath()));
    }

    private void assertOrdered(String... events) {
        int previous = -1;
        for (String event : events) {
            int current = protocolOrder.indexOf(event);
            assertTrue(current > previous,
                    "Expected " + event + " after index " + previous + ": " + protocolOrder);
            previous = current;
        }
    }

    private static boolean forbiddenAuditField(String name) {
        return name.contains("content")
                || name.contains("digest")
                || name.contains("signature")
                || name.contains("private")
                || name.contains("provider")
                || name.contains("credential")
                || name.contains("transport");
    }

    private static byte[] sha256(byte[] value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value);
        } catch (java.security.NoSuchAlgorithmException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
        outer:
        for (int offset = 0; offset <= haystack.length - needle.length; offset++) {
            for (int index = 0; index < needle.length; index++) {
                if (haystack[offset + index] != needle[index]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    @After("@REQ-KMS-KEY-AUDIT-002")
    public void removeFixture() throws IOException {
        if (Files.exists(fixtureRoot, LinkOption.NOFOLLOW_LINKS)) {
            try (var files = Files.walk(fixtureRoot)) {
                for (Path path : files.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private final class ObservingJournalDurability implements SigningResultJournalDurability {
        private final FileChannelSigningResultJournalDurability delegate =
                new FileChannelSigningResultJournalDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceReservedCapacity(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
        }

        @Override
        public void forceReservationCommit(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                journalProtocolForces++;
                protocolOrder.add("journal-reservation-durable");
            }
        }

        @Override
        public void forceTerminalCommit(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                journalProtocolForces++;
                protocolOrder.add("terminal-result-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private final class ObservingAuditDurability implements AuditOutboxDurability {
        private final FileChannelAuditOutboxDurability delegate =
                new FileChannelAuditOutboxDurability();

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            if (protocolActive) {
                auditProtocolForces++;
                protocolOrder.add(auditProtocolForces == 1
                        ? "key-signing-intent-durable"
                        : "key-used-for-sign-durable");
            }
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }

    private record ExternalAcceptanceKeyProvider(
            String keyIdentifier,
            Path encryptionKeyPath,
            Path requestBindingKeyPath) implements SigningResultJournalKeyProvider {
        @Override
        public SigningResultJournalKeys currentKeys() {
            return load(keyIdentifier);
        }

        @Override
        public SigningResultJournalKeys keysFor(String requestedKeyIdentifier) {
            return keyIdentifier.equals(requestedKeyIdentifier) ? load(requestedKeyIdentifier) : null;
        }

        private SigningResultJournalKeys load(String requestedKeyIdentifier) {
            try {
                return new SigningResultJournalKeys(
                        requestedKeyIdentifier,
                        Files.readAllBytes(encryptionKeyPath),
                        Files.readAllBytes(requestBindingKeyPath));
            } catch (IOException failure) {
                throw new IllegalStateException("External acceptance signing keys are unavailable", failure);
            }
        }
    }
}
