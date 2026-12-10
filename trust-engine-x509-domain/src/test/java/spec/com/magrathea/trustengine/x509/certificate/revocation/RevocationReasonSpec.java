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

}
