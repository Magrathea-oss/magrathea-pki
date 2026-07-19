package com.magrathea.trustengine.lifecycle008;

import static org.junit.jupiter.api.Assertions.assertEquals;

import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public final class KmsAesLifecycleBoundariesSteps {
    private final AesLifecycleBoundariesScenarioDriver scenario =
            new AesLifecycleBoundariesScenarioDriver();

    @Given("restricted-local custody contains separate AES_{int} keys in ENABLED, DISABLED, DESTROYING, and nonce-exhausted conditions")
    public void actualSeparateAesKeysExist(int keyBits) throws Exception {
        assertEquals(256, keyBits);
        scenario.initializeActualLifecycleConditions();
    }

    @Given("historical MAGRAEAD version {int} envelopes exist for those keys")
    public void historicalVersionOneEnvelopesExist(int version) {
        assertEquals(1, version);
        scenario.assertHistoricalVersionOneEnvelopes();
    }

    @When("KMS evaluates AES_{int}_GCM operation and destruction eligibility")
    public void evaluateOperationAndDestructionEligibility(int keyBits) throws Exception {
        assertEquals(256, keyBits);
        scenario.evaluateAllBoundaries();
    }

    @Then("DISABLED blocks both new ENCRYPT and new DECRYPT operations")
    public void disabledBlocksBothOperations() {
        scenario.assertDisabledDeniesBothOperations();
    }

    @Then("^DESTROYING closes admission of both new operations and drains operations admitted before that durable boundary according to ADR (\\d+)$")
    public void destroyingClosesAndDrains(String adrNumber) {
        scenario.assertDestroyingClosureAndDrain(adrNumber);
    }

    @Then("restricted-local destruction unlinks the exact {int}-byte secret custody object and fsyncs its containing directory before DESTROYED is committed")
    public void exactSecretObjectIsDurablyUnlinked(int expectedBytes) throws Exception {
        scenario.assertExactSecretUnlinkAndDirectoryFsync(expectedBytes);
    }

    @Then("the terminal tombstone permanently reserves the opaque KeyHandle and retains no secret key, plaintext, ciphertext, envelope, nonce, or authentication tag")
    public void tombstoneIsMinimalAndPermanent() throws Exception {
        scenario.assertMinimalPermanentTombstone();
    }

    @Then("DESTROYED makes historical envelopes for that key permanently undecryptable unless an independently governed copy exists")
    public void destroyedEnvelopeIsPermanentlyUndecryptable() {
        scenario.assertDestroyedHistoricalEnvelopeIsUndecryptable();
    }

    @Then("nonce exhaustion blocks only new ENCRYPT without disabling or destroying the key, resetting its counter, or blocking otherwise eligible historical DECRYPT")
    public void exhaustionOnlyBlocksNewEncrypt() throws Exception {
        scenario.assertExhaustionOnlyBlocksEncrypt();
    }

    @Then("these lifecycle outcomes make no backup, restore, escrow, physical erasure, memory-zeroization, HSM, regulatory, or compliance claim")
    public void lifecycleOutcomesPreserveExplicitNonClaims() {
        scenario.assertExplicitNonClaims();
    }

    @After
    public void closeScenario() throws Exception {
        scenario.close();
    }
}
