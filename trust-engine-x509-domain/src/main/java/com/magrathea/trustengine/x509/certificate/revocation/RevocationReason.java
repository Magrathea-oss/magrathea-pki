package com.magrathea.trustengine.x509.certificate.revocation;

/**
 * RFC 5280 §5.3.1 reasonCode CRL entry extension codes.
 * CRL reason codes as defined in RFC 5280 §5.3.1.
 */
public enum RevocationReason {

    UNSPECIFIED(0),
    KEY_COMPROMISE(1),
    CODE_COMPROMISE(2),
    AFFILIATION_CHANGED(3),
    SUPERSEDED(4),
    CESSATION_OF_OPERATION(5),
    CERTIFICATE_HOLD(6),
    REMOVE_FROM_CRL(7),
    PRIVILEGE_WITHDRAWN(9),
    AA_COMPROMISE(10);

    private final int code;

    RevocationReason(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }

    public static RevocationReason fromCode(int code) {
        for (RevocationReason reason : values()) {
            if (reason.code == code) {
                return reason;
            }
        }
        throw new IllegalArgumentException("Unknown revocation reason code: " + code);
    }
}
