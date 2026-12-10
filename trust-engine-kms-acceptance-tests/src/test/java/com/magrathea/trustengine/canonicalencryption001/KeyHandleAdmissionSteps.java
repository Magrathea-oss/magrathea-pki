package com.magrathea.trustengine.canonicalencryption001;

import org.junit.jupiter.api.Assertions;

import com.magrathea.trustengine.application.kms.key.KeyHandleAdmissionException;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.StrictUtf8KeyHandleAdmissionAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

public final class KeyHandleAdmissionSteps {
    private final StrictUtf8KeyHandleAdmissionAdapter admission =
            new StrictUtf8KeyHandleAdmissionAdapter();
    private String token;
    private KeyHandle admitted;
    private KeyHandleAdmissionException failure;

    @Given("a raw KeyHandle token with exactly 255 strict UTF-8 bytes")
    public void exactUtf8LimitToken() {
        token = "€".repeat(85);
    }

    @Given("a raw KeyHandle token described as {string}")
    public void describedToken(String description) {
        token = switch (description) {
            case "256 strict UTF-8 bytes" -> "€".repeat(84) + "é".repeat(2);
            case "unpaired high surrogate" -> "\uD800";
            case "unpaired low surrogate" -> "\uDC00";
            case "empty token" -> "";
            default -> throw new IllegalArgumentException("Unknown KeyHandle token form");
        };
    }

    @When("the KMS application admission boundary receives the token")
    public void admitToken() {
        try {
            admitted = admission.admit(token);
        } catch (KeyHandleAdmissionException invalidToken) {
            failure = invalidToken;
        }
    }

    @Then("it admits the KeyHandle without modifying the token")
    public void exactTokenIsPreserved() {
        Assertions.assertNotNull(admitted);
        Assertions.assertEquals(token, admitted.token());
    }

    @Then("a typed KeyHandle admission error is returned")
    public void typedAdmissionFailure() {
        Assertions.assertNotNull(failure);
    }

    @Then("no KeyHandle is admitted")
    public void noHandleIsAdmitted() {
        Assertions.assertNull(admitted);
    }
}
