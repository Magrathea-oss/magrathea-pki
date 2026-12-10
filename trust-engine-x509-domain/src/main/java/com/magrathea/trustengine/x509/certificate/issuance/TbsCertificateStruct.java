package com.magrathea.trustengine.x509.certificate.issuance;

import java.math.BigInteger;
import java.time.Instant;
import java.util.List;

/**
 * Pure data carrier for a TBSCertificate structure.
 * Carries the structured fields needed to build a TBSCertificate DER encoding.
 *
 * <p>The issuer is the X.500 DN string of the issuing CA, and the serial is a
 * placeholder serial number: serial generation is declared out of scope by
 * REQ-X509-CERT-ISSUANCE, so the carrier carries {@link BigInteger#ONE}.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public record TbsCertificateStruct(
        String issuer,
        BigInteger serial,
        String subject,
        Instant notBefore,
        Instant notAfter,
        byte[] subjectPublicKeyInfo,
        List<ExtensionValue> extensions) {
}
