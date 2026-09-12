package com.magrathea.trustengine.x509.certificate.issuance;

/**
 * Domain port that encodes a {@link TbsCertificateStruct} into DER-encoded
 * TBSCertificate bytes, the signing input consumed by {@link SigningService}.
 *
 * <p>Issuance orchestration delegates TBS DER encoding to this port so the
 * pure domain produces structured data and never hand-codes wire-format
 * bytes (ADR 0020). The concrete DER encoding lives behind the
 * application-layer TBS DER port and its infrastructure adapters.
 */
public interface TbsDerEncoder {

    byte[] encodeTbsDer(TbsCertificateStruct struct);
}
