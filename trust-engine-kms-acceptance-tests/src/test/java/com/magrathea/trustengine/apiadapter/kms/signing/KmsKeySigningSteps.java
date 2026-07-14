package com.magrathea.trustengine.apiadapter.kms.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.magrathea.trustengine.application.kms.key.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.key.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.key.KeyUsageDeniedException;
import com.magrathea.trustengine.application.kms.key.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.key.SignContentUseCase;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Set;

public class KmsKeySigningSteps {
    private KeyHandle keyHandle;
    private KeyMetadata metadata;
    private byte[] content;
    private KeyUsageDeniedException denial;
    private int providerCalls;

    @Given("an ENABLED EC_P256 key is available to the signing use case")
    public void enabledEcP256KeyIsAvailable() {
        keyHandle = new KeyHandle("usage-denied-signing-key");
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(),
                "usage-denied-signing-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z"));
    }

    @Given("the key's effective allowed usages do not contain SIGN")
    public void signUsageIsAbsent() {
        assertFalse(metadata.usages().contains(KmsKeyUsage.SIGN));
    }

    @Given("the client content is the UTF-8 bytes of {string}")
    public void clientContentIsUtf8(String value) {
        content = value.getBytes(StandardCharsets.UTF_8);
    }

    @When("the client attempts to call signContent using the key's KeyHandle and SHA-256-with-ECDSA")
    public void clientAttemptsContentSigning() {
        RecoveredCustodiedKey recovered = new RecoveredCustodiedKey(keyHandle, new byte[] {1}, metadata);
        RecoverableKeyCustodyPort metadataPort = new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle requestedHandle) {
                assertEquals(keyHandle, requestedHandle);
                return recovered;
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                return List.of(recovered);
            }
        };
        ContentSigningProviderPort providerPort = (requestedHandle, algorithm, requestedContent) -> {
            providerCalls++;
            return new byte[] {1};
        };

        SignContentUseCase useCase = new SignContentUseCase(metadataPort, providerPort);
        denial = assertThrows(
                KeyUsageDeniedException.class,
                () -> useCase.signContent(
                        keyHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        content));
    }

    @Then("the KMS returns a typed key-usage denial")
    public void kmsReturnsTypedKeyUsageDenial() {
        assertEquals(keyHandle, denial.keyHandle());
        assertEquals(KmsKeyUsage.SIGN, denial.requiredUsage());
    }

    @Then("no signing provider operation is attempted")
    public void noSigningProviderOperationIsAttempted() {
        assertEquals(0, providerCalls);
    }
}
