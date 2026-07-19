package com.magrathea.trustengine.canonicaldecryption;

import static org.junit.jupiter.api.Assertions.fail;

/** RED scenario driver: production authenticated-decryption orchestration is not yet present. */
final class CanonicalDecryptionScenarioDriver {
    void authorizeEnabledDecrypt() {
    }

    void allowConfiguredPolicy() {
    }

    void buildValidEnvelope(String plaintext) {
    }

    void selectProvisionalProviderCapability() {
    }

    void decrypt() {
        fail("REQ-KMS-ENCRYPTION-002 authenticated-decryption behavior is absent");
    }

    void assertStrictParsingAndCanonicalAad() {
    }

    void assertProvisionalPlaintextWithheld() {
    }

    void assertFinalAuthenticationBeforeRelease() {
    }

    void assertExactPlaintext(String plaintext) {
    }
}
