package com.magrathea.trustengine.canonicalencryption001;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.List;

/** Thin isolated glue for the canonical REQ-KMS-ENCRYPTION-001 scenario outline. */
public final class KmsCanonicalEncryptionSteps {
    private final CanonicalEncryptionScenarioDriver driver =
            new CanonicalEncryptionScenarioDriver();

    @Given("caller {string} is authorized to use an ENABLED AES_{int} key with intrinsic usage ENCRYPT")
    public void callerIsAuthorized(String caller, int keyBits) {
        assertEquals("data-service", caller);
        assertEquals(256, keyBits);
        driver.authorizeEnabledEncrypt();
    }

    @Given("configured ENCRYPT policy allows the operation under the ADR 0012 admission protocol")
    public void configuredPolicyAllows() {
        driver.allowConfiguredPolicy();
    }

    @Given("the opaque KeyHandle has from 1 through 255 strict UTF-8 bytes whose strict decode and UTF-8 re-encode equal the original bytes exactly")
    public void keyHandleIsStrictAndBounded() {
        driver.assertHandleContract();
    }

    @Given("the KeyHandle bytes undergo no Unicode normalization, case folding, trimming, alias resolution, substitution, or replacement")
    public void keyHandleIsUnchanged() {
        driver.assertNoHandleTransformation();
    }

    @Given("the caller supplies no additional authenticated data")
    public void callerSuppliesNoAad() {
        driver.noCallerAad();
    }

    @Given("the caller supplies {string} containing exactly {int} bytes")
    public void callerSuppliesPlaintext(String description, int length) {
        driver.supplyPlaintext(description, length);
    }

    @When("KMS encrypts with provider-neutral scheme AES_{int}_GCM")
    public void kmsEncrypts(int keyBits) throws Exception {
        assertEquals(256, keyBits);
        driver.encrypt();
    }

    @Then("the provider uses a KMS-allocated nonce of exactly 12 bytes and a GCM authentication tag of exactly 16 bytes")
    public void providerUsesExactNonceAndTag() {
        driver.assertProviderShape();
    }

    @Then("the returned envelope contains these fields in exact order:")
    public void envelopeHasExactFields(DataTable fields) {
        assertEquals(List.of(
                "magic",
                "formatVersion",
                "schemeId",
                "flags",
                "keyHandleLength",
                "keyHandle",
                "nonce",
                "ciphertextLength",
                "ciphertext",
                "tag"),
                fields.asMaps().stream().map(row -> row.get("field")).toList());
        driver.assertExactFraming();
    }

    @Then("ciphertextLength excludes the tag and equals the plaintext length for this no-padding GCM profile")
    public void ciphertextLengthEqualsPlaintextLength() {
        driver.assertCiphertextLength();
    }

    @Then("the complete envelope is no larger than 1,048,877 bytes")
    public void envelopeIsBounded() {
        driver.assertEnvelopeBound();
    }

    @Then("the exact internal AAD is magic || formatVersion || schemeId || flags || keyHandleLength || exact keyHandle bytes || ciphertextLength using the envelope widths and network byte order")
    public void aadIsExact() {
        driver.assertCanonicalAad();
    }

    @Then("neither the nonce nor any caller AAD is appended to that canonical internal AAD")
    public void nonceAndCallerAadAreExcluded() {
        driver.assertNonceAndCallerAadExcluded();
    }

    @Then("no secret key byte is returned")
    public void secretKeyIsNotReturned() {
        driver.assertNoSecretReturned();
    }

    @Then("a plaintext input of 1,048,577 bytes is rejected before nonce reservation, terminal audit, or provider invocation")
    public void oversizedPlaintextHasNoDownstreamEffects() throws Exception {
        driver.assertOversizedRejectedWithoutEffects();
        driver.assertDurableOrderAndLease();
        driver.assertCorrectedSecurityBoundaries();
    }

    @After
    public void cleanUp() throws Exception {
        driver.close();
    }
}
