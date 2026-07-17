package com.magrathea.trustengine.apiadapter.kms.policy;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import io.cucumber.java.en.Given;

public class KmsAesPolicyGateCharacterizationSteps {
    private PolicyEvaluationId policyEvaluationId;

    @Given("PolicyEvaluationId {string} is supplied before evaluation and is not derived from operation data")
    public void policyEvaluationIdIsSupplied(String token) {
        policyEvaluationId = new PolicyEvaluationId(token);
        assertEquals(token, policyEvaluationId.token());
    }
}
