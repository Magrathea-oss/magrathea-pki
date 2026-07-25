package com.magrathea.trustengine.application.kms.destruction;

import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import java.util.Objects;
/** Stable configured-policy denial released only with its exact committed audit evidence. */
public final class KeyPolicyDeniedException extends RuntimeException {
    private static final String CODE = "KEY_POLICY_DENIED";

    private final PolicyDenialEvent denialEvent;

    public KeyPolicyDeniedException(PolicyDenialEvent denialEvent) {
        super(CODE);
        this.denialEvent = Objects.requireNonNull(denialEvent, "denialEvent");
    }

    public String code() {
        return CODE;
    }

    public PolicyDenialEvent denialEvent() {
        return denialEvent;
    }
}
