package com.magrathea.trustengine.apiadapter.kms.signing;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.magrathea.trustengine.application.kms.key.ContentSigningAlgorithm;
import com.magrathea.trustengine.application.kms.key.ContentSigningProviderPort;
import com.magrathea.trustengine.application.kms.key.KeyNotUsableException;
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
    private RuntimeException denial;
    private Class<? extends RuntimeException> expectedDenialType;
    private KeyLifecycleState expectedLifecycleState;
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
        expectedDenialType = KeyUsageDeniedException.class;
    }

    @Given("an EC_P256 key with usages SIGN is in lifecycle state {word}")
    public void signingKeyIsInLifecycleState(String stateToken) {
        expectedLifecycleState = KeyLifecycleState.findByWireToken(stateToken).orElseThrow();
        keyHandle = new KeyHandle("lifecycle-denied-signing-key-" + stateToken);
        metadata = new KeyMetadata(
                KmsKeyAlgorithm.EC_P256,
                Set.of(KmsKeyUsage.SIGN),
                "lifecycle-denied-signing-key",
                expectedLifecycleState,
                KeyOrigin.GENERATED,
                Instant.parse("2026-07-14T00:00:00Z"));
        expectedDenialType = KeyNotUsableException.class;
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
                expectedDenialType,
                () -> useCase.signContent(
                        keyHandle,
                        ContentSigningAlgorithm.SHA_256_WITH_ECDSA,
                        content));
    }

    @Then("the KMS returns a typed key-usage denial")
    public void kmsReturnsTypedKeyUsageDenial() {
        KeyUsageDeniedException usageDenial = assertInstanceOf(KeyUsageDeniedException.class, denial);
        assertEquals(keyHandle, usageDenial.keyHandle());
        assertEquals(KmsKeyUsage.SIGN, usageDenial.requiredUsage());
    }

    @Then("the KMS returns a typed key-lifecycle denial for state {word}")
    public void kmsReturnsTypedKeyLifecycleDenial(String stateToken) {
        KeyNotUsableException lifecycleDenial = assertInstanceOf(KeyNotUsableException.class, denial);
        KeyLifecycleState assertedState = KeyLifecycleState.findByWireToken(stateToken).orElseThrow();
        assertSame(expectedLifecycleState, assertedState);
        assertEquals(keyHandle, lifecycleDenial.keyHandle());
        assertSame(assertedState, lifecycleDenial.lifecycleState());
    }

    @Then("no signing provider operation is attempted")
    public void noSigningProviderOperationIsAttempted() {
        assertEquals(0, providerCalls);
    }
}
