package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.ca.identity.CaId;
import com.magrathea.trustengine.x509.certificate.identity.CertificateId;

import java.time.Instant;
import java.util.List;

/**
 * Pure data carrier for a TBSCertificate structure.
 * Carries the structured fields needed to build a TBSCertificate DER encoding.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public record TbsCertificateStruct(
        CaId issuer,
        CertificateId serial,
        String subject,
        Instant notBefore,
        Instant notAfter,
        byte[] subjectPublicKeyInfo,
        List<ExtensionSpec> extensions) {
}
