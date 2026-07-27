package spec.com.magrathea.trustengine.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;

public class RevocationReasonSpec extends RevocationReasonSpecSupport {

    public void it_defines_key_compromise_reason() {
        RevocationReason reason = RevocationReason.KEY_COMPROMISE;
        shouldEqual(reason.name(), "KEY_COMPROMISE");
    }

    public void it_defines_affiliation_changed_reason() {
        RevocationReason reason = RevocationReason.AFFILIATION_CHANGED;
        shouldEqual(reason.name(), "AFFILIATION_CHANGED");
    }

    public void it_defines_superseded_reason() {
        RevocationReason reason = RevocationReason.SUPERSEDED;
        shouldEqual(reason.name(), "SUPERSEDED");
    }

    public void it_defines_cessation_of_operation_reason() {
        RevocationReason reason = RevocationReason.CESSATION_OF_OPERATION;
        shouldEqual(reason.name(), "CESSATION_OF_OPERATION");
    }

    public void it_defines_certificate_hold_reason() {
        RevocationReason reason = RevocationReason.CERTIFICATE_HOLD;
        shouldEqual(reason.name(), "CERTIFICATE_HOLD");
    }

    public void it_defines_unused_reason() {
        RevocationReason reason = RevocationReason.UNSPECIFIED;
        shouldEqual(reason.name(), "UNSPECIFIED");
    }

    public void it_defines_remove_from_crl_reason() {
        RevocationReason reason = RevocationReason.REMOVE_FROM_CRL;
        shouldEqual(reason.name(), "REMOVE_FROM_CRL");
    }

    public void it_defines_privilege_withdrawn_reason() {
        RevocationReason reason = RevocationReason.PRIVILEGE_WITHDRAWN;
        shouldEqual(reason.name(), "PRIVILEGE_WITHDRAWN");
    }

    public void it_defines_aa_compromise_reason() {
        RevocationReason reason = RevocationReason.AA_COMPROMISE;
        shouldEqual(reason.name(), "AA_COMPROMISE");
    }

    public void it_provides_all_standard_reasons_as_enum_constants() {
        RevocationReason[] values = RevocationReason.values();
        shouldEqual(values.length, 10);
    }

    public void it_maps_reason_code_to_rfc5280_integer() {
        // RFC 5280 §5.3.1 reasonCode CRL entry extension
        shouldEqual(RevocationReason.KEY_COMPROMISE.code(), 1);
        shouldEqual(RevocationReason.CODE_COMPROMISE.code(), 2);
        shouldEqual(RevocationReason.AFFILIATION_CHANGED.code(), 3);
        shouldEqual(RevocationReason.SUPERSEDED.code(), 4);
        shouldEqual(RevocationReason.CESSATION_OF_OPERATION.code(), 5);
        shouldEqual(RevocationReason.CERTIFICATE_HOLD.code(), 6);
        shouldEqual(RevocationReason.UNSPECIFIED.code(), 0);
        shouldEqual(RevocationReason.REMOVE_FROM_CRL.code(), 7);
        shouldEqual(RevocationReason.PRIVILEGE_WITHDRAWN.code(), 9);
        shouldEqual(RevocationReason.AA_COMPROMISE.code(), 10);
    }

    public void it_parses_from_rfc5280_code() {
        shouldEqual(RevocationReason.fromCode(1), RevocationReason.KEY_COMPROMISE);
        shouldEqual(RevocationReason.fromCode(2), RevocationReason.CODE_COMPROMISE);
        shouldEqual(RevocationReason.fromCode(3), RevocationReason.AFFILIATION_CHANGED);
    }

    public void it_rejects_invalid_code() {
        try {
            RevocationReason.fromCode(99);
            throw new AssertionError("Expected IllegalArgumentException");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "Unknown revocation reason code: 99");
        }
    }
}
