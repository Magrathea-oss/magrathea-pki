package com.magrathea.trustengine.x509.certificate.identity;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.math.BigInteger;

public record CertificateId(CaId issuer, BigInteger serial) {

    public CertificateId {
        if (issuer == null) {
            throw new IllegalArgumentException("issuer must not be null");
        }
        if (serial == null) {
            throw new IllegalArgumentException("serial must not be null");
        }
        if (serial.compareTo(BigInteger.ZERO) <= 0) {
            throw new IllegalArgumentException("serial must be positive");
        }
    }

    public static CertificateId of(CaId issuer, BigInteger serial) {
        return new CertificateId(issuer, serial);
    }

    @Override
    public String toString() {
        return "certificateId{issuer=" + issuer + ", serial=" + serial + "}";
    }
}
