package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport;
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport.AchievedAssurance;
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport.NonClaim;
import com.magrathea.trustengine.application.kms.destruction.DestructionAssuranceReport.OperatorGuidance;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyCommand;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyResult;
import com.magrathea.trustengine.application.kms.destruction.DestroyKeyUseCase;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyCommand;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyResult;
import com.magrathea.trustengine.application.kms.lifecycle.GenerateKeyUseCase;
import com.magrathea.trustengine.application.kms.audit.InProcessKeyUseAdmissionCoordinator;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.application.kms.custody.PlaintextPrivateKeyCustodyConstraint;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.PlainFileKeyStoreAdapter;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.UUID;

public class RestrictedPlaintextDestructionAssuranceSteps {
    private static final String PROVIDER = "PlainFileKeyStoreAdapter";
    private static final String SCOPE =
            "logical KMS destruction and provider-scoped namespace removal";
    private static final Instant REQUESTED_AT = Instant.parse("2026-02-03T04:05:05Z");
    private static final Instant COMPLETED_AT = Instant.parse("2026-02-03T04:05:06Z");

    private final Path custodyDirectory = Path.of(
            System.getProperty("java.io.tmpdir"), "magrathea-destruction-assurance-" + UUID.randomUUID());
    private final Path outboxDirectory = custodyDirectory.resolveSibling(
            custodyDirectory.getFileName() + "-outbox");
    private final DestructionOperationId operationId = new DestructionOperationId("assurance-report-001");

    private PlainFileKeyStoreAdapter custody;
    private RestrictedLocalKeyAuditOutboxAdapter outbox;
    private GenerateKeyResult generated;
    private Path finalPrivateKeyPath;
    private byte[] originalPrivateKey;
    private DestroyKeyResult completedResult;
    private DestroyKeyResult replayedResult;
    private KeyDestructionTombstone tombstone;
    private DestructionAssuranceReport report;

    @Given("restricted plaintext custody has logically destroyed a key")
    public void restrictedPlaintextCustodyHasLogicallyDestroyedAKey() throws IOException {
        PlainFileKeyStoreConfiguration configuration = new PlainFileKeyStoreConfiguration(
                custodyDirectory,
                true,
                PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                ProcessHandle.current().info().user().orElseThrow());
        Queue<String> handles = new ArrayDeque<>(List.of("assurance-report-key"));
        custody = PlainFileKeyStoreAdapter.selectedForAcceptance(configuration, handles::remove);
        outbox = new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory);
        generated = new GenerateKeyUseCase(
                custody,
                outbox,
                Clock.fixed(REQUESTED_AT.minusSeconds(30), ZoneOffset.UTC))
                .generate(new GenerateKeyCommand(
                        "kms-operator",
                        KmsKeyAlgorithm.EC_P256,
                        Set.of(KmsKeyUsage.SIGN),
                        "destruction assurance report"));
        finalPrivateKeyPath = custodyDirectory.resolve(generated.keyHandle().token() + ".pk8");
        originalPrivateKey = Files.readAllBytes(finalPrivateKeyPath);

        DestroyKeyUseCase destroyKey = new DestroyKeyUseCase(
                (caller, handle) -> { },
                custody,
                custody,
                outbox,
                new InProcessKeyUseAdmissionCoordinator(),
                new SequenceClock(REQUESTED_AT, COMPLETED_AT));
        completedResult = destroyKey.destroy(new DestroyKeyCommand(
                "kms-operator", generated.keyHandle(), operationId, "initial-request"));
        tombstone = custody.findTombstone(generated.keyHandle()).orElseThrow();

        assertEquals(KeyLifecycleState.DESTROYED, completedResult.terminalState());
        assertEquals(KeyLifecycleState.DESTROYED, tombstone.terminalState());
    }

    @Given("its live private-key path has been durably removed from the provider namespace")
    public void livePrivateKeyPathHasBeenDurablyRemoved() {
        assertFalse(Files.exists(finalPrivateKeyPath, LinkOption.NOFOLLOW_LINKS));
        assertEquals(PROVIDER, tombstone.providerIdentity());
        assertEquals(SCOPE, tombstone.assuranceScope());
    }

    @When("the KMS reports the achieved destruction assurance")
    public void kmsReportsAchievedDestructionAssurance() {
        PlainFileKeyStoreAdapter restartedCustody = PlainFileKeyStoreAdapter.selectedForAcceptance(
                new PlainFileKeyStoreConfiguration(
                        custodyDirectory,
                        true,
                        PlaintextPrivateKeyCustodyConstraint.PERMITTED,
                        ProcessHandle.current().info().user().orElseThrow()),
                () -> "unused-handle");
        RestrictedLocalKeyAuditOutboxAdapter restartedOutbox =
                new RestrictedLocalKeyAuditOutboxAdapter(outboxDirectory);
        DestroyKeyUseCase replayUseCase = new DestroyKeyUseCase(
                (caller, handle) -> { throw new AssertionError("replay must bypass authorization"); },
                restartedCustody,
                (handle, stableOperationId) -> {
                    throw new AssertionError("replay must bypass provider destruction");
                },
                restartedOutbox,
                new InProcessKeyUseAdmissionCoordinator(),
                Clock.fixed(COMPLETED_AT.plusSeconds(1), ZoneOffset.UTC));
        replayedResult = replayUseCase.destroy(new DestroyKeyCommand(
                "kms-operator", generated.keyHandle(), operationId, "replay-request"));
        report = completedResult.destructionAssuranceReport();

        assertEquals(report, tombstone.destructionAssuranceReport());
        assertEquals(report, replayedResult.destructionAssuranceReport());
        assertEquals(completedResult, replayedResult);
        assertTrue(Arrays.stream(DestructionAssuranceReport.class.getRecordComponents())
                .noneMatch(component -> component.getType() == byte[].class));
        assertFalse(report.toString().contains("PRIVATE KEY"));
    }

    @Then("the assurance is limited to logical KMS destruction and provider-scoped namespace removal")
    public void assuranceIsLimitedToAchievedRestrictedPlaintextOutcomes() {
        assertEquals(PROVIDER, report.providerIdentity());
        assertEquals(SCOPE, report.assuranceScope());
        assertEquals(List.of(
                AchievedAssurance.LOGICAL_KMS_DESTRUCTION,
                AchievedAssurance.RESTRICTED_PLAINTEXT_FINAL_PKCS8_NAMESPACE_UNLINK,
                AchievedAssurance.RESTRICTED_PLAINTEXT_CUSTODY_DIRECTORY_FSYNC),
                report.achievedAssurances());
        assertAssuranceWording(
                AchievedAssurance.LOGICAL_KMS_DESTRUCTION,
                "logical-kms-destruction",
                "logical KMS destruction");
        assertAssuranceWording(
                AchievedAssurance.RESTRICTED_PLAINTEXT_FINAL_PKCS8_NAMESPACE_UNLINK,
                "restricted-plaintext-final-pkcs8-namespace-unlink",
                "restricted plaintext final PKCS#8 namespace unlink");
        assertAssuranceWording(
                AchievedAssurance.RESTRICTED_PLAINTEXT_CUSTODY_DIRECTORY_FSYNC,
                "restricted-plaintext-custody-directory-fsync",
                "restricted plaintext custody-directory fsync");
    }

    @Then("it does not claim NIST SP 800-88 clear, purge, destroy, or cryptographic erase")
    public void noNistSp80088Claims() {
        assertNonClaim(
                NonClaim.NIST_SP_800_88_CLEAR,
                "nist-sp-800-88-clear",
                "NIST SP 800-88 clear");
        assertNonClaim(
                NonClaim.NIST_SP_800_88_PURGE,
                "nist-sp-800-88-purge",
                "NIST SP 800-88 purge");
        assertNonClaim(
                NonClaim.NIST_SP_800_88_DESTROY,
                "nist-sp-800-88-destroy",
                "NIST SP 800-88 destroy");
        assertNonClaim(
                NonClaim.NIST_SP_800_88_CRYPTOGRAPHIC_ERASE,
                "nist-sp-800-88-cryptographic-erase",
                "NIST SP 800-88 cryptographic erase");
    }

    @Then("it does not claim NIST SP 800-57 removal of all physical or electronic traces")
    public void noNistSp80057AllTracesClaim() {
        assertNonClaim(
                NonClaim.NIST_SP_800_57_ALL_PHYSICAL_OR_ELECTRONIC_TRACES,
                "nist-sp-800-57-all-physical-or-electronic-traces",
                "NIST SP 800-57 removal of all physical or electronic traces");
    }

    @Then("it does not claim FIPS 140-3 validated zeroization, ETSI conformity, or forensic irrecoverability")
    public void noFipsEtsiOrForensicClaims() {
        assertNonClaim(
                NonClaim.FIPS_140_3_VALIDATED_ZEROIZATION,
                "fips-140-3-validated-zeroization",
                "FIPS 140-3 validated zeroization");
        assertNonClaim(NonClaim.ETSI_CONFORMITY, "etsi-conformity", "ETSI conformity");
        assertNonClaim(
                NonClaim.FORENSIC_IRRECOVERABILITY,
                "forensic-irrecoverability",
                "forensic irrecoverability");
    }

    @Then("it does not claim removal from filesystem journals, remapped or overprovisioned storage cells, snapshots, replicas, backups, escrow, swap, crash dumps, or process memory")
    public void noUnmanagedStorageOrMemoryClaims() {
        assertNonClaim(
                NonClaim.FILESYSTEM_JOURNALS,
                "filesystem-journals",
                "removal from filesystem journals");
        assertNonClaim(
                NonClaim.REMAPPED_STORAGE_CELLS,
                "remapped-storage-cells",
                "removal from remapped storage cells");
        assertNonClaim(
                NonClaim.OVERPROVISIONED_STORAGE_CELLS,
                "overprovisioned-storage-cells",
                "removal from overprovisioned storage cells");
        assertNonClaim(NonClaim.SNAPSHOTS, "snapshots", "removal from snapshots");
        assertNonClaim(NonClaim.REPLICAS, "replicas", "removal from replicas");
        assertNonClaim(NonClaim.BACKUPS, "backups", "removal from backups");
        assertNonClaim(NonClaim.ESCROW, "escrow", "removal from escrow");
        assertNonClaim(NonClaim.SWAP, "swap", "removal from swap");
        assertNonClaim(NonClaim.CRASH_DUMPS, "crash-dumps", "removal from crash dumps");
        assertNonClaim(NonClaim.PROCESS_MEMORY, "process-memory", "removal from process memory");
        assertEquals(List.of(NonClaim.values()), report.nonClaims());
    }

    @Then("operators are directed to separate media-sanitization and managed-copy disposition policies")
    public void operatorsReceiveBoundedDispositionGuidance() {
        assertEquals(List.of(
                OperatorGuidance.SEPARATE_MEDIA_SANITIZATION_POLICY,
                OperatorGuidance.SEPARATE_MANAGED_COPY_DISPOSITION_POLICY),
                report.operatorGuidance());
        assertGuidance(
                OperatorGuidance.SEPARATE_MEDIA_SANITIZATION_POLICY,
                "separate-media-sanitization-policy",
                "Use a separate media-sanitization policy; this report does not claim that such a policy or process exists.");
        assertGuidance(
                OperatorGuidance.SEPARATE_MANAGED_COPY_DISPOSITION_POLICY,
                "separate-managed-copy-disposition-policy",
                "Use a separate managed-copy disposition policy; this report does not claim that such a policy or process exists.");
    }

    private void assertAssuranceWording(
            AchievedAssurance assurance, String identifier, String wording) {
        assertEquals(identifier, assurance.identifier());
        assertEquals(wording, assurance.wording());
    }

    private void assertNonClaim(NonClaim nonClaim, String identifier, String wording) {
        assertTrue(report.nonClaims().contains(nonClaim));
        assertEquals(identifier, nonClaim.identifier());
        assertEquals(wording, nonClaim.wording());
    }

    private static void assertGuidance(
            OperatorGuidance guidance, String identifier, String wording) {
        assertEquals(identifier, guidance.identifier());
        assertEquals(wording, guidance.wording());
    }

    @After
    public void removeAssuranceFixtures() throws IOException {
        removeFixture(custodyDirectory);
        removeFixture(outboxDirectory);
        if (originalPrivateKey != null) {
            Arrays.fill(originalPrivateKey, (byte) 0);
        }
    }

    private static void removeFixture(Path directory) throws IOException {
        if (Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            try (var paths = Files.walk(directory)) {
                for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static final class SequenceClock extends Clock {
        private final Queue<Instant> instants;

        private SequenceClock(Instant... instants) {
            this.instants = new ArrayDeque<>(List.of(instants));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instants.remove();
        }
    }
}
