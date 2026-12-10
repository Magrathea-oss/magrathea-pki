package com.magrathea.trustengine.x509.certificate.identity;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import java.math.BigInteger;

public record CertificateId(CaId issuer, BigInteger serial) {
    // A positive INTEGER over 159 bits needs more than RFC 5280's 20 content octets.
    private static final int MAX_POSITIVE_SERIAL_BITS = 159;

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
        if (serial.bitLength() > MAX_POSITIVE_SERIAL_BITS) {
            throw new IllegalArgumentException("serial must fit within the RFC 5280 20-octet limit");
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
