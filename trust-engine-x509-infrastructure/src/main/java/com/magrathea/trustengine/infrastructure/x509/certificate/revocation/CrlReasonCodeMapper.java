package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import org.bouncycastle.asn1.x509.CRLReason;

/** Maps semantic revocation reasons to Bouncy Castle's RFC 5280 reasonCode values. */
final class CrlReasonCodeMapper {

    private CrlReasonCodeMapper() {}

    static int toRfc5280Value(RevocationReason reason) {
        return switch (reason) {
            case UNSPECIFIED -> CRLReason.unspecified;
            case KEY_COMPROMISE -> CRLReason.keyCompromise;
            case CA_COMPROMISE -> CRLReason.cACompromise;
            case AFFILIATION_CHANGED -> CRLReason.affiliationChanged;
            case SUPERSEDED -> CRLReason.superseded;
            case CESSATION_OF_OPERATION -> CRLReason.cessationOfOperation;
            case CERTIFICATE_HOLD -> CRLReason.certificateHold;
            case REMOVE_FROM_CRL -> CRLReason.removeFromCRL;
            case PRIVILEGE_WITHDRAWN -> CRLReason.privilegeWithdrawn;
            case AA_COMPROMISE -> CRLReason.aACompromise;
        };
    }
}
