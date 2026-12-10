package com.magrathea.trustengine.apiadapter.kms;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.magrathea.trustengine.infrastructure.kms.audit.SigningTerminalOutcomeTokenCodec;
import com.magrathea.trustengine.kms.signing.SigningTerminalOutcome;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.util.Optional;

/** Verifies stable signing terminal outcome tokens at the infrastructure persistence edge. */
public final class SigningTerminalOutcomeTokenSteps {
    private static final SigningTerminalOutcomeTokenCodec CODEC =
            new SigningTerminalOutcomeTokenCodec();
    private SigningTerminalOutcome outcome;
    private String encodedToken;
    private String inputToken;
    private Optional<SigningTerminalOutcome> decoded = Optional.empty();

    @Given("the semantic signing terminal outcome is {string}")
    public void semanticOutcome(String value) {
        outcome = SigningTerminalOutcome.valueOf(value);
    }

    @When("infrastructure encodes and decodes the signing audit outcome")
    public void encodeAndDecodeOutcome() {
        encodedToken = CODEC.encode(outcome);
        decoded = CODEC.decode(encodedToken);
    }

    @Then("the exact wire token is {string} and resolves to the same semantic outcome")
    public void stableTokenRoundTrips(String expectedToken) {
        assertEquals(expectedToken, encodedToken);
        assertSame(outcome, decoded.orElseThrow());
    }

    @Given("the signing audit outcome token is {string}")
    public void outcomeToken(String value) {
        inputToken = switch (value) {
            case "LEADING_SPACE" -> " SUCCESS";
            case "TRAILING_SPACE" -> "FAILURE ";
            case "SPACED_UNCERTAIN" -> " OUTCOME_UNCERTAIN ";
            case "NULL" -> null;
            default -> value;
        };
    }

    @When("infrastructure decodes the signing audit outcome")
    public void decodeOutcome() {
        decoded = CODEC.decode(inputToken);
    }

    @Then("the token is not recognized as a semantic signing terminal outcome")
    public void unknownTokenRejected() {
        assertTrueEmpty(decoded);
        assertNull(outcome);
    }

    private static void assertTrueEmpty(Optional<?> value) {
        assertEquals(Optional.empty(), value);
    }
}
