package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

import java.util.List;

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

    byte[] encodeBasicConstraints(boolean ca, int pathLength);

    byte[] encodeKeyUsage(List<KeyUsage> keyUsages);

    byte[] encodeExtendedKeyUsage(List<ExtendedKeyUsage> extendedKeyUsages);
}
