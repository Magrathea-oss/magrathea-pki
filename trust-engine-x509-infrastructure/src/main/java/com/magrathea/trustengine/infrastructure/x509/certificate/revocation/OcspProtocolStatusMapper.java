package com.magrathea.trustengine.infrastructure.x509.certificate.revocation;

import com.magrathea.trustengine.x509.certificate.revocation.CertificateStatus;
import com.magrathea.trustengine.x509.certificate.revocation.RevocationReason;
import java.util.Date;
import org.bouncycastle.asn1.ASN1GeneralizedTime;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.ocsp.CertStatus;
import org.bouncycastle.asn1.ocsp.RevokedInfo;
import org.bouncycastle.asn1.x509.CRLReason;

final class OcspProtocolStatusMapper {
    private OcspProtocolStatusMapper() {
    }

    static CertStatus map(CertificateStatus status) {
        return switch (status.status()) {
            case GOOD -> new CertStatus();
            case UNKNOWN -> new CertStatus(2, DERNull.INSTANCE);
            case REVOKED -> new CertStatus(revoked(status));
        };
    }

    private static RevokedInfo revoked(CertificateStatus status) {
        var time = new ASN1GeneralizedTime(Date.from(status.revocationTime().orElseThrow()));
        int reason = CrlReasonCodeMapper.toRfc5280Value(status.revocationReason().orElse(RevocationReason.UNSPECIFIED));
        return new RevokedInfo(time, CRLReason.lookup(reason));
    }
}
