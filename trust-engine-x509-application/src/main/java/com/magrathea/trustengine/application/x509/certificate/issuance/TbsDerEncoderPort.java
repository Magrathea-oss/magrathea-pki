package com.magrathea.trustengine.application.x509.certificate.issuance;

import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

import reactor.core.publisher.Mono;

import java.util.List;

/**
 * Port for DER-encoding a TBSCertificate structure into DER bytes.
 *
 * <p>The implementation delegates to an infrastructure adapter that uses
 * a proper ASN.1 library (e.g. BouncyCastle X509v3CertificateBuilder) instead
 * of manual DER tag writing.
 *
 * <p>Traceability: ADR 0016 §5 — serialization delegation to infrastructure.
 */
public interface TbsDerEncoderPort {

    /**
     * Encode the given TBSCertificate structure into DER-encoded bytes.
     *
     * @param struct the pure domain TBS certificate structure
     * @return the DER-encoded TBSCertificate bytes
     */
    Mono<byte[]> encodeTbsDer(TbsCertificateStruct struct);

    /**
     * Encode the basic constraints extension value into DER bytes.
     *
     * @param ca         whether the certificate is a CA
     * @param pathLength the path length constraint, or a non-positive value when absent
     * @return the DER-encoded BasicConstraints value
     */
    Mono<byte[]> encodeBasicConstraints(boolean ca, int pathLength);

    /**
     * Encode the key usage extension value into DER bytes.
     *
     * @param keyUsages the key usage bits to set
     * @return the DER-encoded KeyUsage value
     */
    Mono<byte[]> encodeKeyUsage(List<KeyUsage> keyUsages);

    /**
     * Encode the extended key usage extension value into DER bytes.
     *
     * @param extendedKeyUsages the extended key usage OIDs to include
     * @return the DER-encoded ExtendedKeyUsage value
     */
    Mono<byte[]> encodeExtendedKeyUsage(List<ExtendedKeyUsage> extendedKeyUsages);
}
