package com.magrathea.trustengine.terminalkeyuseaudit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.magrathea.trustengine.application.kms.encryption.profile.AesContentReceipt;
import com.magrathea.trustengine.application.kms.encryption.profile.AesProfileException;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;

public final class KmsAesProfileSteps {
    private final TerminalAesKeyUseAuditScenarioDriver driver = new TerminalAesKeyUseAuditScenarioDriver();
    private byte[] document;
    private String expectedRevision;
    private AesContentReceipt encrypted;
    private AesContentReceipt decrypted;
    private AesProfileException refusal;

    @Given("a managed AES key is authorized by the active key policy")
    public void start() throws Exception {
        driver.initializeManagedProfileFixture();
    }

    @Given("the key has the following selected AES profile:")
    public void selectedProfile(String yaml) {
        document = yaml.getBytes(StandardCharsets.UTF_8);
    }

    @Given("^the AES profile selection has (.*)$")
    public void requestWithCondition(String condition) {
        String yaml = """
                schemaVersion: kms-content-encryption-v1
                encryptionScheme: AES_256_GCM
                operations: [ENCRYPT, DECRYPT]
                """;
        String selected = switch (condition) {
            case "a stale revision pin" -> {
                expectedRevision = "sha256:" + "0".repeat(64);
                yield yaml;
            }
            case "a decryption-only profile" -> yaml.replace("ENCRYPT, DECRYPT", "DECRYPT");
            case "an unknown scheme" -> yaml.replace("AES_256_GCM", "AES_128_GCM");
            case "an extra parameter" -> yaml + "nonceBytes: 8\n";
            case "a duplicate operation" -> yaml.replace("ENCRYPT, DECRYPT", "ENCRYPT, ENCRYPT");
            case "an empty operation set" -> yaml.replace("ENCRYPT, DECRYPT", "");
            default -> throw new IllegalArgumentException(condition);
        };
        selectedProfile(selected);
    }

    @When("the client requests AES encryption and decryption without a configured profile")
    public void requestUnprofiledOperations() {
        driver.requestUnprofiledOperations();
    }

    @When("the client encrypts and decrypts using the selected AES profile")
    public void roundTrip() {
        encrypted = driver.encryptWithProfile(document, null);
        decrypted = driver.decryptWithProfile(document, encrypted.profileRevision(), encrypted.content());
    }

    @When("the client submits the bound AES profile request")
    public void submit() {
        refusal = assertThrows(AesProfileException.class,
                () -> driver.encryptWithProfile(document, expectedRevision));
    }

    @Then("AES refuses both operations before reserving a nonce, invoking a provider, or committing terminal audit")
    @Then("there is no AES nonce reservation, provider invocation, terminal audit, or output")
    public void assertNoEffects() {
        driver.assertNoProfileEffects();
    }

    @Then("the resulting envelope and plaintext carry receipts identifying that exact AES profile")
    public void assertReceipts() throws Exception {
        driver.assertProfileReceipt(document, encrypted, decrypted);
    }

    @Then("the existing AES nonce and terminal audit boundaries apply to the profiled operations")
    public void assertState() {
        driver.assertProfiledAuditAndNonce();
    }

    @Then("^the AES profile operation is refused with (.*)$")
    public void assertRefusal(String reason) {
        assertEquals(AesProfileException.Reason.valueOf(reason), refusal.reason());
    }

    @When("the active policy denies encryption and the client requests encryption using the selected profile")
    public void requestAgainstDenyingPolicy() {
        driver.denyProfileEncryption(document);
    }

    @Then("the configured denial is committed before refusal")
    public void assertAuditedDenial() {
        driver.assertProfilePolicyDenial();
    }

    @After("@kms-aes-profile")
    public void cleanup() throws Exception {
        driver.close();
    }
}
