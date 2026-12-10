package com.magrathea.trustengine.kms.signing;

public enum SigningTerminalOutcome {
    /** The exact signature result is durably known. */
    SUCCESS,

    /** A definite provider failure produced no signature. */
    FAILURE,

    /** The provider effect and result cannot be established; retry safety cannot be inferred. */
    OUTCOME_UNCERTAIN
}
