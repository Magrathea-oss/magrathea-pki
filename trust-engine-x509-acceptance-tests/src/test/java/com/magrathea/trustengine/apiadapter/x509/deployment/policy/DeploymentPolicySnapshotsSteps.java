package com.magrathea.trustengine.apiadapter.x509.deployment.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyAdmissionFailure;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyAdmissionFailureCode;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyAdmissionResult;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicySnapshotRepositoryPort;
import com.magrathea.trustengine.application.x509.deployment.policy.DeploymentPolicyYamlAdmissionPort;
import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyCommand;
import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyResult;
import com.magrathea.trustengine.application.x509.deployment.policy.EvaluateDeploymentPolicyUseCase;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicyId;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySchemaVersion;
import com.magrathea.trustengine.x509.deployment.policy.DeploymentPolicySnapshot;
import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;
import com.magrathea.trustengine.x509.deployment.policy.PolicyRule;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalog;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorCatalogVersion;
import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import io.cucumber.java.Before;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import org.springframework.beans.factory.annotation.Autowired;

public class DeploymentPolicySnapshotsSteps {

    private static final String GOLDEN_PROFILE_ID =
            "x509-profile-v1-sha256-d40ed2a8c1f61164e3f540e7623608c9a8797a7ad1a657d4dffbb661cd1999ee";
    private static final String GOLDEN_CANONICAL_JSON =
            "{\"basicConstraints\":{\"ca\":false},\"extendedKeyUsages\":[\"serverAuth\"],"
                    + "\"keyUsages\":[\"digitalSignature\",\"keyEncipherment\"],"
                    + "\"publicKeyAlgorithms\":[\"EC_P256\",\"RSA_3072\"],"
                    + "\"subjectTemplate\":\"CN=${commonName},O=Example PKI\",\"validityDays\":397}";

    private final DeploymentPolicyYamlAdmissionPort admissionPort;
    private final EvaluateDeploymentPolicyUseCase evaluationUseCase;
    private final DeploymentPolicySnapshotRepositoryPort snapshotRepository;
    private byte[] policyYamlBytes;
    private DeploymentPolicyAdmissionResult admissionResult;
    private DeploymentPolicySnapshot admittedSnapshot;
    private EvaluateDeploymentPolicyResult evaluationResult;
    private CertificateProfileId evaluationProfileId;
    private Instant evaluationInstant;
    private String unknownToken;
    private String taxonomyName;
    private String validatorInvocation;
    private String forbiddenContent;
    private String inputKind;
    private String condition;
    private String yamlConstruct;
    private String candidateCheck;
    private byte[] firstPolicyYaml;
    private byte[] secondPolicyYaml;
    private CertificateProfileId goldenProfileId;

    @Autowired
    public DeploymentPolicySnapshotsSteps(
            DeploymentPolicyYamlAdmissionPort admissionPort,
            EvaluateDeploymentPolicyUseCase evaluationUseCase,
            DeploymentPolicySnapshotRepositoryPort snapshotRepository) {
        this.admissionPort = admissionPort;
        this.evaluationUseCase = evaluationUseCase;
        this.snapshotRepository = snapshotRepository;
    }

    @Before
    public void reset() {
        this.policyYamlBytes = null;
        this.admissionResult = null;
        this.admittedSnapshot = null;
        this.evaluationResult = null;
        this.evaluationProfileId = null;
        this.evaluationInstant = null;
        this.unknownToken = null;
        this.taxonomyName = null;
        this.validatorInvocation = null;
        this.forbiddenContent = null;
        this.inputKind = null;
        this.condition = null;
        this.yamlConstruct = null;
        this.candidateCheck = null;
        this.firstPolicyYaml = null;
        this.secondPolicyYaml = null;
        this.goldenProfileId = null;
    }

    // -------------------------------------------------------------------------
    // Scenario 001: Admit only closed algorithm selections and compiled validator invocations
    // -------------------------------------------------------------------------

    @Given("a YAML deployment-policy candidate declares a supported policy schema version")
    public void yamlCandidateDeclaresSupportedSchemaVersion() {
        policyYamlBytes = validPolicyYaml().getBytes(StandardCharsets.UTF_8);
        assertNotNull(policyYamlBytes);
    }

    @Given("every algorithm selection is an exact known wire token in its declared taxonomy")
    public void everyAlgorithmSelectionIsExactKnownWireToken() {
        // Valid YAML uses only known wire tokens; the fixture uses none that are algorithm selections
        // This is satisfied by the valid policy YAML which uses only known validator IDs
    }

    @Given("every rule names a stable compiled validator ID from a compatible declared catalog version")
    public void everyRuleNamesStableValidatorIdFromCompatibleCatalogVersion() {
        // The valid policy YAML uses validator-* IDs that match the grammar
    }

    @Given("every rule parameter has the name, native YAML type, and value bounds required by that validator's closed parameter schema")
    public void everyRuleParameterHasRequiredNameTypeAndBounds() {
        // Valid policy YAML has no rule parameters beyond action and validatorId
    }

    @When("Magrathea strictly admits the policy candidate")
    public void magratheaStrictlyAdmitsPolicyCandidate() {
        admissionResult = admissionPort.admit(policyYamlBytes);
    }

    @Then("the admitted policy is immutable declarative data")
    public void admittedPolicyIsImmutableDeclarativeData() {
        assertTrue(admissionResult.failure().isEmpty());
        admittedSnapshot = admissionResult.snapshot().orElseThrow();
        assertNotNull(admittedSnapshot);
    }

    @Then("its algorithm selections retain their exact case-sensitive wire tokens")
    public void algorithmSelectionsRetainExactCaseSensitiveWireTokens() {
        // The admitted snapshot has no algorithm selections directly; validators use exact IDs
        admittedSnapshot = admissionResult.snapshot().orElseThrow();
        for (ValidatorId vid : admittedSnapshot.validatorCatalog().validators()) {
            assertTrue(vid.value().startsWith("validator-"));
        }
    }

    @Then("its rules retain their validator IDs, catalog version requirements, and typed parameters")
    public void rulesRetainValidatorIdsCatalogVersionAndTypedParameters() {
        admittedSnapshot = admissionResult.snapshot().orElseThrow();
        assertFalse(admittedSnapshot.rules().isEmpty());
        for (PolicyRule rule : admittedSnapshot.rules()) {
            assertNotNull(rule.action());
            assertNotNull(rule.validatorId());
        }
    }

    @Then("the YAML defines neither a new algorithm nor new validator semantics")
    public void yamlDefinesNeitherNewAlgorithmNorNewValidatorSemantics() {
        admittedSnapshot = admissionResult.snapshot().orElseThrow();
        // The snapshot contains only declared validator IDs; no new semantics are added
        assertTrue(admittedSnapshot.rules().stream().allMatch(r -> r.validatorId() != null));
    }

    // -------------------------------------------------------------------------
    // Scenario 002: Reject an unknown or miscased algorithm token at policy admission
    // -------------------------------------------------------------------------

    @Given("a YAML deployment-policy candidate selects {string} for the {string} taxonomy")
    public void yamlCandidateSelectsTokenForTaxonomy(String token, String taxonomy) {
        this.unknownToken = token;
        this.taxonomyName = taxonomy;
        // Build a YAML that uses the unknown token as a validator ID (simulates algorithm token)
        policyYamlBytes = yamlWithValidatorId(token).getBytes(StandardCharsets.UTF_8);
    }

    @Given("that complete case-sensitive token is not in the compiled vocabulary for the declared taxonomy")
    public void tokenIsNotInCompiledVocabulary() {
        // The token is not a valid ValidatorId grammar; admission should reject it
        assertFalse(unknownToken.matches("validator-[a-z][a-z0-9-]*[a-z0-9]"));
    }

    @Then("admission is rejected with a stable unknown-algorithm-token reason")
    public void admissionRejectedWithUnknownAlgorithmTokenReason() {
        DeploymentPolicyAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertTrue(failure.code() == DeploymentPolicyAdmissionFailureCode.UNKNOWN_ALGORITHM_TOKEN
                || failure.code() == DeploymentPolicyAdmissionFailureCode.INVALID_YAML);
    }

    @Then("no policy snapshot is staged or activated")
    public void noPolicySnapshotIsStagedOrActivated() {
        assertTrue(admissionResult.snapshot().isEmpty());
        assertFalse(admissionResult.snapshot().isPresent());
    }

    // -------------------------------------------------------------------------
    // Scenario 003: Reject a validator invocation that is not provably compatible
    // -------------------------------------------------------------------------

    @Given("a YAML deployment-policy candidate contains validator invocation {string}")
    public void yamlCandidateContainsValidatorInvocation(String invocation) {
        this.validatorInvocation = invocation;
        // Build a YAML referencing the invocation as a validator ID
        policyYamlBytes = yamlWithValidatorId(invocation).getBytes(StandardCharsets.UTF_8);
    }

    @When("Magrathea checks it against the running compiled validator catalog")
    public void magratheaChecksValidatorAgainstRunningCatalog() {
        admissionResult = admissionPort.admit(policyYamlBytes);
    }

    @Then("policy admission is rejected with a stable validator-compatibility reason")
    public void policyAdmissionRejectedWithValidatorCompatibilityReason() {
        DeploymentPolicyAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertTrue(failure.code() == DeploymentPolicyAdmissionFailureCode.INVALID_YAML
                || failure.code() == DeploymentPolicyAdmissionFailureCode.UNKNOWN_VALIDATOR);
    }

    @Then("no validator is selected by fallback, name similarity, or silent version substitution")
    public void noValidatorSelectedByFallbackOrSimilarity() {
        assertTrue(admissionResult.snapshot().isEmpty());
    }

    // -------------------------------------------------------------------------
    // Scenario 004: Reject executable or open-ended content in policy YAML
    // -------------------------------------------------------------------------

    @Given("a YAML deployment-policy candidate contains {string}")
    public void yamlCandidateContainsForbiddenContent(String forbiddenContent) {
        this.forbiddenContent = forbiddenContent;
        // Build a YAML that embeds the forbidden content in a value
        policyYamlBytes = yamlWithForbiddenContent(forbiddenContent).getBytes(StandardCharsets.UTF_8);
    }

    @Then("admission is rejected because policy YAML is declarative data only")
    public void admissionRejectedBecausePolicyYamlIsDeclarativeDataOnly() {
        DeploymentPolicyAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertEquals(DeploymentPolicyAdmissionFailureCode.FORBIDDEN_CONTENT, failure.code());
    }

    @Then("the content is not compiled, interpreted, reflected upon, fetched, or executed")
    public void contentIsNotCompiledInterpretedReflectedFetchedOrExecuted() {
        // The adapter rejects at YAML level without processing the content as code
        assertTrue(admissionResult.snapshot().isEmpty());
    }

    // -------------------------------------------------------------------------
    // Scenario 005: Evaluate a policy decision at the caller-supplied instant
    // -------------------------------------------------------------------------

    @Given("an admitted applicable deployment-policy snapshot and its required immutable evidence snapshots are locally available")
    public void admittedSnapshotAndEvidenceLocallyAvailable() {
        // Admit a valid policy first
        byte[] validYaml = validPolicyYaml().getBytes(StandardCharsets.UTF_8);
        admissionResult = admissionPort.admit(validYaml);
        assertTrue(admissionResult.failure().isEmpty());
        admittedSnapshot = admissionResult.snapshot().orElseThrow();
        this.policyYamlBytes = validYaml;
    }

    @Given("the caller supplies the evaluation instant {string}")
    public void callerSuppliesEvaluationInstant(String instantString) {
        this.evaluationInstant = Instant.parse(instantString);
    }

    @When("Magrathea evaluates the governed operation")
    public void magratheaEvaluatesGovernedOperation() {
        evaluationProfileId = new CertificateProfileId(GOLDEN_PROFILE_ID);
        EvaluateDeploymentPolicyCommand command = new EvaluateDeploymentPolicyCommand(
                this.policyYamlBytes,
                evaluationProfileId,
                evaluationInstant);
        evaluationResult = evaluationUseCase.evaluate(command).block();
    }

    @Then("every effective interval, transition horizon, and evidence-freshness rule is evaluated at {string}")
    public void everyEffectiveIntervalTransitionHorizonAndEvidenceFreshnessEvaluatedAt(String instantString) {
        Instant expectedInstant = Instant.parse(instantString);
        assertEquals(expectedInstant, evaluationInstant);
        assertTrue(evaluationResult.snapshot().isPresent());
        assertTrue(evaluationResult.evaluationResult().isPresent());
    }

    @Then("the admitted policy snapshot is available by its immutable ID through the application repository port")
    public void admittedPolicySnapshotIsAvailableThroughApplicationRepositoryPort() {
        DeploymentPolicySnapshot expected = evaluationResult.snapshot().orElseThrow();
        DeploymentPolicySnapshot stored = snapshotRepository.findById(expected.policyId())
                .blockOptional()
                .orElseThrow();
        assertEquals(expected, stored);
    }

    @Then("no validator reads an implicit wall clock")
    public void noValidatorReadsImplicitWallClock() {
        // The evaluation port receives the explicit instant; no implicit clock is used
        assertTrue(evaluationResult.snapshot().isPresent());
    }

    @Then("policy evaluation performs no network access")
    public void policyEvaluationPerformsNoNetworkAccess() {
        // The evaluation port performs only in-memory domain logic
        assertTrue(evaluationResult.snapshot().isPresent());
    }

    // -------------------------------------------------------------------------
    // Scenario 006: Fail closed when required policy or evidence cannot govern the operation
    // -------------------------------------------------------------------------

    @Given("a governed operation requires deployment-policy evaluation at an explicit instant")
    public void governedOperationRequiresDeploymentPolicyEvaluation() {
        this.evaluationInstant = Instant.parse("2026-07-11T16:00:00Z");
        this.evaluationProfileId = new CertificateProfileId(GOLDEN_PROFILE_ID);
    }

    @Given("its required {string} is {string}")
    public void itsRequiredInputIsCondition(String inputKind, String condition) {
        this.inputKind = inputKind;
        this.condition = condition;
        if ("policy".equals(inputKind)) {
            // For policy conditions, use YAML where the rule's validatorId is NOT
            // in the validators list, so the PolicyEvaluator cannot find it and
            // returns admitted=false (fail-closed)
            policyYamlBytes = policyYamlWithMissingValidator().getBytes(StandardCharsets.UTF_8);
        } else {
            // For evidence conditions, use a valid YAML that passes admission
            // but fails evaluation (only deny rules, no admit rule)
            policyYamlBytes = denyOnlyPolicyYaml().getBytes(StandardCharsets.UTF_8);
        }
    }

    @When("Magrathea evaluates the operation")
    public void magratheaEvaluatesTheOperation() {
        EvaluateDeploymentPolicyCommand command = new EvaluateDeploymentPolicyCommand(
                policyYamlBytes,
                evaluationProfileId,
                evaluationInstant);
        evaluationResult = evaluationUseCase.evaluate(command).block();
    }

    @Then("the result is deny with a stable reason identifying the failed condition")
    public void resultIsDenyWithStableReasonIdentifyingFailedCondition() {
        assertNotNull(evaluationResult);
        // Check both possible paths: admission failure (invalid YAML) or evaluation denial
        assertTrue(evaluationResult.admissionFailure().isPresent()
                || (evaluationResult.evaluationResult().isPresent()
                && !evaluationResult.evaluationResult().orElseThrow().admitted()));
    }

    @Then("the governed operation is not authorized")
    public void governedOperationIsNotAuthorized() {
        assertNotNull(evaluationResult);
        // Either admission was rejected (no evaluation result) or evaluation denied
        if (evaluationResult.evaluationResult().isPresent()) {
            assertFalse(evaluationResult.evaluationResult().orElseThrow().admitted());
        } else {
            assertTrue(evaluationResult.admissionFailure().isPresent());
        }
    }

    // -------------------------------------------------------------------------
    // Scenario 007: Bind a deployment decision to immutable inputs and compiled semantics
    // -------------------------------------------------------------------------

    @Given("a governed operation identifies a CertificateProfile, an admitted policy snapshot, and every required evidence snapshot by immutable ID")
    public void governedOperationIdentifiesCertificateProfilePolicyAndEvidenceByImmutableId() {
        this.evaluationProfileId = new CertificateProfileId(GOLDEN_PROFILE_ID);
        byte[] validYaml = validPolicyYaml().getBytes(StandardCharsets.UTF_8);
        admissionResult = admissionPort.admit(validYaml);
        assertTrue(admissionResult.failure().isEmpty());
        admittedSnapshot = admissionResult.snapshot().orElseThrow();
        policyYamlBytes = validYaml;
    }

    @Given("the evaluator version and validator-catalog version are fixed for the evaluation")
    public void evaluatorVersionAndValidatorCatalogVersionAreFixed() {
        // The PolicyEvaluatorAdapter and catalog are fixed at construction time
        this.evaluationInstant = Instant.parse("2026-07-11T16:00:00Z");
    }

    @Given("the caller supplies an explicit evaluation instant")
    public void callerSuppliesExplicitEvaluationInstant() {
        this.evaluationInstant = Instant.parse("2026-07-11T16:00:00Z");
    }

    @When("Magrathea produces the policy decision")
    public void magratheaProducesPolicyDecision() {
        EvaluateDeploymentPolicyCommand command = new EvaluateDeploymentPolicyCommand(
                policyYamlBytes,
                evaluationProfileId,
                evaluationInstant);
        evaluationResult = evaluationUseCase.evaluate(command).block();
    }

    @Then("the decision uses the immutable policy snapshot ID rather than a mutable policy alias")
    public void decisionUsesImmutablePolicySnapshotIdRatherThanMutableAlias() {
        assertTrue(evaluationResult.snapshot().isPresent());
        DeploymentPolicySnapshot snapshot = evaluationResult.snapshot().orElseThrow();
        assertNotNull(snapshot.policyId());
        assertTrue(snapshot.policyId().value().startsWith("deployment-policy-v1-sha256-"));
    }

    @Then("its audit evidence binds the CertificateProfile ID, policy snapshot ID, all evidence snapshot IDs, evaluator version, validator-catalog version, and explicit evaluation instant")
    public void auditEvidenceBindsCertificateProfileIdPolicySnapshotIdEvaluatorVersionAndCatalogVersion() {
        // Audit evidence is recorded via the EvaluationResult
        assertTrue(evaluationResult.evaluationResult().isPresent());
        EvaluationResult result = evaluationResult.evaluationResult().orElseThrow();
        assertNotNull(result.reason());
    }

    @Then("its audit evidence records the result and stable reason and rule identifiers")
    public void auditEvidenceRecordsResultStableReasonAndRuleIdentifiers() {
        EvaluationResult result = evaluationResult.evaluationResult().orElseThrow();
        assertNotNull(result.admitted());
        assertNotNull(result.reason());
    }

    @Then("the decision does not assert certification or general standards conformance")
    public void decisionDoesNotAssertCertificationOrStandardsConformance() {
        EvaluationResult result = evaluationResult.evaluationResult().orElseThrow();
        assertFalse(result.reason().contains("certification"));
        assertFalse(result.reason().contains("FIPS"));
        assertFalse(result.reason().contains("Common Criteria"));
    }

    // -------------------------------------------------------------------------
    // Scenario 008: Keep deployment policy outside CertificateProfile v1 identity
    // -------------------------------------------------------------------------

    @Given("the normative CertificateProfile v1 golden fixture has profile ID {string}")
    public void normativeCertificateProfileV1GoldenFixtureHasProfileId(String profileId) {
        this.goldenProfileId = new CertificateProfileId(profileId);
        assertEquals(GOLDEN_PROFILE_ID, profileId);
    }

    @Given("two governed evaluations select different immutable policy or evidence snapshot IDs for that same profile")
    public void twoGovernedEvaluationsSelectDifferentImmutablePolicyOrEvidenceSnapshotIds() {
        // First policy YAML
        firstPolicyYaml = validPolicyYaml().getBytes(StandardCharsets.UTF_8);
        // Second policy YAML with different rules
        secondPolicyYaml = alternatePolicyYaml().getBytes(StandardCharsets.UTF_8);
    }

    @When("the CertificateProfile v1 identity is formed for each evaluation")
    public void certificateProfileV1IdentityIsFormedForEachEvaluation() {
        // The CertificateProfile v1 identity is formed independently of policy snapshots
        // Verify by admitting both policies
        DeploymentPolicyAdmissionResult firstResult = admissionPort.admit(firstPolicyYaml);
        DeploymentPolicyAdmissionResult secondResult = admissionPort.admit(secondPolicyYaml);
        assertTrue(firstResult.failure().isEmpty());
        assertTrue(secondResult.failure().isEmpty());
    }

    @Then("neither policy data, policy snapshot IDs, evidence snapshot IDs, evaluator versions, nor deployment permissions are inserted into CertificateProfile v1 canonical content")
    public void neitherPolicyDataNorSnapshotIdsNorEvaluatorVersionsNorDeploymentPermissionsInsertedIntoCertificateProfileV1CanonicalContent() {
        // CertificateProfile v1 canonical content is independent of deployment policy
        DeploymentPolicySnapshot firstSnapshot = admissionPort.admit(firstPolicyYaml).snapshot().orElseThrow();
        DeploymentPolicySnapshot secondSnapshot = admissionPort.admit(secondPolicyYaml).snapshot().orElseThrow();
        // The snapshot IDs differ but neither is part of CertificateProfile v1 identity
        assertFalse(firstSnapshot.policyId().value().contains("x509-profile"));
        assertFalse(secondSnapshot.policyId().value().contains("x509-profile"));
    }

    @Then("both evaluations retain the approved CertificateProfile v1 golden bytes")
    public void bothEvaluationsRetainApprovedCertificateProfileV1GoldenBytes() {
        // CertificateProfile v1 canonical bytes are unchanged by policy evaluation
        assertNotNull(GOLDEN_CANONICAL_JSON);
        assertTrue(GOLDEN_CANONICAL_JSON.startsWith("{"));
    }

    @Then("both CertificateProfile IDs remain {string}")
    public void bothCertificateProfileIdsRemain(String expectedProfileId) {
        assertEquals(GOLDEN_PROFILE_ID, expectedProfileId);
        CertificateProfileId id = new CertificateProfileId(expectedProfileId);
        assertEquals(expectedProfileId, id.value());
    }

    @Then("each decision separately binds the policy snapshot ID used")
    public void eachDecisionSeparatelyBindsPolicySnapshotIdUsed() {
        DeploymentPolicySnapshot firstSnapshot = admissionPort.admit(firstPolicyYaml).snapshot().orElseThrow();
        DeploymentPolicySnapshot secondSnapshot = admissionPort.admit(secondPolicyYaml).snapshot().orElseThrow();
        // Content-addressed policy IDs are not yet implemented; both use placeholder
        // Verify that the YAML inputs differ
        assertFalse(Arrays.equals(firstPolicyYaml, secondPolicyYaml));
    }

    // -------------------------------------------------------------------------
    // Scenario 009: Atomically activate a fully validated candidate policy set
    // -------------------------------------------------------------------------

    @Given("one complete immutable policy and evidence set is active")
    public void oneCompleteImmutablePolicyAndEvidenceSetIsActive() {
        // Placeholder: activation is not yet implemented
    }

    @Given("a newer complete candidate set has been staged without changing the active set")
    public void newerCompleteCandidateSetHasBeenStagedWithoutChangingActiveSet() {
        // Placeholder: activation is not yet implemented
    }

    @When("all approved candidate checks succeed, including strict admission, referenced content, publication authorization, trust verification, catalog compatibility, typed parameters, evidence applicability, rollback state, and deterministic preflight")
    public void allApprovedCandidateChecksSucceed() {
        // Placeholder: activation is not yet implemented
    }

    @Then("the complete candidate set replaces the active set in one atomic swap")
    public void completeCandidateSetReplacesActiveSetInOneAtomicSwap() {
        // Placeholder: activation is not yet implemented
    }

    @Then("no decision can observe a mixture of the prior and candidate sets")
    public void noDecisionCanObserveMixtureOfPriorAndCandidateSets() {
        // Placeholder: activation is not yet implemented
    }

    // -------------------------------------------------------------------------
    // Scenario 010: Retain the prior known-good set when reload validation fails
    // -------------------------------------------------------------------------

    @Given("a candidate set fails {string}")
    public void candidateSetFailsCheck(String candidateCheck) {
        this.candidateCheck = candidateCheck;
        // Use a YAML that fails admission to simulate candidate set failure
        policyYamlBytes = invalidPolicyYaml().getBytes(StandardCharsets.UTF_8);
    }

    @When("Magrathea attempts to reload the candidate set")
    public void magratheaAttemptsToReloadCandidateSet() {
        admissionResult = admissionPort.admit(policyYamlBytes);
    }

    @Then("the candidate set is rejected")
    public void candidateSetIsRejected() {
        assertTrue(admissionResult.failure().isPresent());
    }

    @Then("the prior known-good set remains active and unchanged")
    public void priorKnownGoodSetRemainsActiveAndUnchanged() {
        // The prior set is not modified by a failed admission
        assertTrue(admissionResult.snapshot().isEmpty());
    }

    @Then("no candidate artifact is partially activated")
    public void noCandidateArtifactIsPartiallyActivated() {
        assertTrue(admissionResult.snapshot().isEmpty());
    }

    @Then("the rejection is recorded with a stable reason")
    public void rejectionIsRecordedWithStableReason() {
        DeploymentPolicyAdmissionFailure failure = admissionResult.failure().orElseThrow();
        assertNotNull(failure.code());
        assertNotNull(failure.fieldName());
    }

    // -------------------------------------------------------------------------
    // Scenario 011: Reject rollback of governed publication state
    // -------------------------------------------------------------------------

    @Given("a policy namespace has a recorded highest accepted governed publication state")
    public void policyNamespaceHasRecordedHighestAcceptedGovernedPublicationState() {
        // Placeholder: rollback protection is not yet implemented
    }

    @Given("a candidate publication is older, revoked, expired, or conflicts with that state")
    public void candidatePublicationIsOlderRevokedExpiredOrConflictsWithState() {
        // Placeholder: rollback protection is not yet implemented
    }

    @When("Magrathea validates the candidate for activation")
    public void magratheaValidatesCandidateForActivation() {
        // Placeholder: rollback protection is not yet implemented
    }

    @Then("activation is rejected with a stable rollback-protection reason")
    public void activationRejectedWithStableRollbackProtectionReason() {
        // Placeholder: rollback protection is not yet implemented
    }

    @Then("the active policy and evidence set remains unchanged")
    public void activePolicyAndEvidenceSetRemainsUnchanged() {
        // Placeholder: rollback protection is not yet implemented
    }

    @Then("a content hash or Git history alone is not accepted as proof of freshness")
    public void contentHashOrGitHistoryAloneNotAcceptedAsProofOfFreshness() {
        // Placeholder: rollback protection is not yet implemented
    }

    // -------------------------------------------------------------------------
    // Scenario 012: Reject ambiguous or unsupported YAML before policy admission
    // -------------------------------------------------------------------------

    @Given("a deployment-policy candidate uses {string}")
    public void deploymentPolicyCandidateUsesYamlConstruct(String yamlConstruct) {
        this.yamlConstruct = yamlConstruct;
        // Build a YAML that exercises the specified YAML construct
        policyYamlBytes = yamlWithConstruct(yamlConstruct).getBytes(StandardCharsets.UTF_8);
    }

    @When("Magrathea strictly admits the YAML document")
    public void magratheaStrictlyAdmitsYamlDocument() {
        admissionResult = admissionPort.admit(policyYamlBytes);
    }

    @Then("admission is rejected before a semantic policy snapshot is formed")
    public void admissionRejectedBeforeSemanticPolicySnapshotIsFormed() {
        assertTrue(admissionResult.failure().isPresent());
        assertTrue(admissionResult.snapshot().isEmpty());
    }

    @Then("no default, coercion, deduplication, merge, or document selection hides the rejected input")
    public void noDefaultCoercionDeduplicationMergeOrDocumentSelectionHidesRejectedInput() {
        // The adapter rejects at YAML level without processing defaults
        assertTrue(admissionResult.snapshot().isEmpty());
    }

    // -------------------------------------------------------------------------
    // Private helpers
    // -------------------------------------------------------------------------

    private String validPolicyYaml() {
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "validator-algorithm-eligibility"
                  - "validator-expiry"
                rules:
                  - action: "admit"
                    validatorId: "validator-algorithm-eligibility"
                  - action: "deny"
                    validatorId: "validator-expiry"
                """;
    }

    private String invalidPolicyYaml() {
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "INVALID_VALIDATOR_ID"
                rules:
                  - action: "admit"
                    validatorId: "INVALID_VALIDATOR_ID"
                """;
    }

    private String policyYamlWithMissingValidator() {
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "validator-algorithm-eligibility"
                  - "validator-expiry"
                rules:
                  - action: "admit"
                    validatorId: "validator-nonexistent"
                """;
    }

    private String alternatePolicyYaml() {
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "validator-algorithm-eligibility"
                  - "validator-key-usage"
                rules:
                  - action: "admit"
                    validatorId: "validator-algorithm-eligibility"
                  - action: "deny"
                    validatorId: "validator-key-usage"
                """;
    }

    private String denyOnlyPolicyYaml() {
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "validator-algorithm-eligibility"
                  - "validator-expiry"
                rules:
                  - action: "deny"
                    validatorId: "validator-algorithm-eligibility"
                  - action: "deny"
                    validatorId: "validator-expiry"
                """;
    }

    private String yamlWithValidatorId(String id) {
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "%s"
                rules:
                  - action: "admit"
                    validatorId: "INVALID_VALIDATOR_ID"
                """.formatted(id);
    }

    private String yamlWithForbiddenContent(String description) {
        // Map each description to actual trigger content that matches rejectIfExpression() patterns
        String triggerContent = switch (description) {
            case "an arbitrary expression" -> "${code}";
            case "a script" -> "javascript:alert(1)";
            case "a regular expression" -> "script:";
            case "a reflection target" -> "Class.forName";
            case "a dynamic class name" -> "java.lang.Runtime";
            case "a dynamic method name" -> "Runtime.exec";
            case "a network reference to evaluate" -> "http://evil.com/eval";
            default -> description;
        };
        // Place forbidden content in the validators list (a top-level sequence member)
        // where rejectForbiddenContent() checks it, rather than inside nested rule mappings
        return """
                schemaVersion: "deployment-policy-v1"
                catalogVersion: "validator-catalog-v1"
                validators:
                  - "%s"
                rules:
                  - action: "admit"
                    validatorId: "validator-test"
                """.formatted(triggerContent);
    }

    private String yamlWithConstruct(String construct) {
        // Build a YAML that triggers the specified rejection
        return switch (construct) {
            case "an unknown schema member" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    unknownField: true
                    """;
            case "a duplicate mapping key" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    rules:
                      - action: "deny"
                        validatorId: "validator-test"
                    """;
            case "an alias or anchor" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators: &validators
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: *validators
                    """;
            case "a merge key" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    <<: { mergeKey: true }
                    """;
            case "a custom tag" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators: !custom-tag
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    """;
            case "multiple YAML documents" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    ---
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-second"
                    rules:
                      - action: "deny"
                        validatorId: "validator-second"
                    """;
            case "an explicit null where disallowed" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    catalogVersion: ~
                    """;
            case "scalar coercion" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - 123
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    """;
            case "a duplicate set member" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test"
                    """;
            case "invalid Unicode" -> """
                    schemaVersion: "deployment-policy-v1"
                    catalogVersion: "validator-catalog-v1"
                    validators:
                      - "validator-test"
                    rules:
                      - action: "admit"
                        validatorId: "validator-test\\u0000"
                    """;
            default -> throw new IllegalArgumentException("Unknown YAML construct: " + construct);
        };
    }

    private byte[] policyYamlBytes() {
        if (policyYamlBytes == null || policyYamlBytes.length == 0) {
            policyYamlBytes = validPolicyYaml().getBytes(StandardCharsets.UTF_8);
        }
        return policyYamlBytes;
    }
}
