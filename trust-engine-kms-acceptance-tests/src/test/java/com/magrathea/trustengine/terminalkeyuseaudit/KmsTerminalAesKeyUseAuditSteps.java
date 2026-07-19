package com.magrathea.trustengine.terminalkeyuseaudit;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.List;

/** Thin isolated glue for the canonical REQ-KMS-ENCRYPTION-007 scenario outline. */
public final class KmsTerminalAesKeyUseAuditSteps {
    private final TerminalAesKeyUseAuditScenarioDriver driver =
            new TerminalAesKeyUseAuditScenarioDriver();

    @Given("authorization, lifecycle, intrinsic usage, configured policy, nonce allocation when applicable, and provider processing permit {string}")
    public void operationIsPermitted(String matrixCase) {
        driver.prepare(matrixCase);
    }

    @When("KMS applies the terminal audit release boundary")
    public void kmsAppliesTerminalAuditBoundary() {
        driver.applyTerminalBoundary();
    }

    @Then("^(the MAGRAEAD envelope is released only after the terminal boundary succeeds|the complete plaintext is released only after the terminal boundary succeeds|exactly ENCRYPTION_AUDIT_COMMIT_FAILURE is returned and the envelope is withheld|exactly DECRYPTION_AUDIT_COMMIT_FAILURE is returned and all plaintext is withheld|the retry is a new operation and may return a different valid envelope|the retry is a fresh admission that may return the same authenticated plaintext|the request is freshly admitted and may decrypt successfully again)$")
    public void callerOutcome(String expected) {
        driver.assertCallerOutcome(expected);
    }

    @Then("^(durable KEY_USED_FOR_ENCRYPT precedes envelope release|durable KEY_USED_FOR_DECRYPT precedes plaintext release|no encryption success is reported without the required durable terminal event|no decryption success is reported without the required durable terminal event|a new successful operation requires its own terminal KEY_USED_FOR_ENCRYPT commitment|a new successful operation requires its own terminal KEY_USED_FOR_DECRYPT commitment|every successful decryption independently requires terminal KEY_USED_FOR_DECRYPT before plaintext release)$")
    public void auditOutcome(String expected) {
        driver.assertAuditOutcome(expected);
    }

    @Then("^(the consumed nonce reservation remains committed|the valid envelope is not marked as consumed|the already reserved nonce remains burned|retry requires fresh authorization, lifecycle, intrinsic usage, configured policy, provider, and audit work|the retry consumes a new durable nonce reservation and receives no exact-result replay or idempotency|no exact-result replay or operation idempotency is implied|successful GCM authentication provides no KMS-level valid-envelope anti-replay)$")
    public void retryOrReplayOutcome(String expected) {
        driver.assertRetryOutcome(expected);
    }

    @Then("the terminal event is a key-audit frame version 4 while the existing 8-byte format-1 outbox header and frame versions 1 through 3 remain byte-for-byte unchanged")
    public void frameCompatibilityIsPreserved() {
        driver.assertFrameCompatibility();
    }

    @Then("KEY_USED_FOR_ENCRYPT has operation ENCRYPT and KEY_USED_FOR_DECRYPT has operation DECRYPT")
    public void eventAndOperationArePaired() {
        driver.assertEventOperationPairing();
    }

    @Then("frame version 4 uses a separate typed key-use event without adding nullable destruction fields to KeyAuditEvent")
    public void keyUseEventIsSeparatelyTyped() {
        driver.assertSeparateTypedEvent();
    }

    @Then("each version-4 terminal key-use event payload contains exactly these minimal fields:")
    public void keyUsePayloadIsMinimal(DataTable fields) {
        assertEquals(
                List.of("handle", "caller", "operation", "scheme", "outcome", "timestamp"),
                fields.asMaps().stream().map(row -> row.get("field")).toList());
        driver.assertMinimalFields();
    }

    @Then("no terminal key-use event contains plaintext, ciphertext, envelope, nonce, tag, secret key, provider detail, exception, credential, transport identifier, AEAD operation identity, or replay identity")
    public void forbiddenFieldsAreAbsent() {
        driver.assertForbiddenFieldsAbsent();
    }

    @Then("PolicyEvaluationId remains only configured-policy evaluation and denial identity")
    public void policyEvaluationIdentityRemainsPolicyOnly() {
        driver.assertPolicyEvaluationIdentityBoundary();
    }

    @After
    public void cleanUp() throws Exception {
        driver.close();
    }
}
