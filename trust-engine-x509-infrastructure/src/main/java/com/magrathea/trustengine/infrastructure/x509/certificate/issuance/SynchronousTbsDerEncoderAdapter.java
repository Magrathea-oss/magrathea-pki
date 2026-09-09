package com.magrathea.trustengine.infrastructure.x509.certificate.issuance;

import com.magrathea.trustengine.application.x509.certificate.issuance.TbsDerEncoderPort;
import com.magrathea.trustengine.x509.certificate.issuance.TbsCertificateStruct;
import com.magrathea.trustengine.x509.certificate.issuance.TbsDerEncoder;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

import java.util.List;
import java.util.Objects;

/**
 * Infrastructure adapter that satisfies the pure domain {@link TbsDerEncoder}
 * port by synchronously delegating to the application-boundary
 * {@link TbsDerEncoderPort} adapter.
 *
 * <p>The reactive {@code block()} call is confined to this infrastructure
 * boundary, bridging the synchronous domain port to the reactive application
 * port without leaking blocking calls into the application chain.
 *
 * <p>Traceability: UC-X509-CERT-ISSUANCE; feature
 * {@code features/x509/certificate-issuance.feature}; ARC42 requirements
 * appendix, REQ-X509-CERT-ISSUANCE-003.
 */
public final class SynchronousTbsDerEncoderAdapter implements TbsDerEncoder {
    private final TbsDerEncoderPort port;

    public SynchronousTbsDerEncoderAdapter(TbsDerEncoderPort port) {
        this.port = Objects.requireNonNull(port, "port must not be null");
    }

    @Override
    public byte[] encodeTbsDer(TbsCertificateStruct struct) {
        Objects.requireNonNull(struct, "struct must not be null");
        // Authorized blocking bridge inside the infrastructure boundary only.
        return port.encodeTbsDer(struct).block();
    }

    @Override
    public byte[] encodeBasicConstraints(boolean ca, int pathLength) {
        // Authorized blocking bridge inside the infrastructure boundary only.
        return port.encodeBasicConstraints(ca, pathLength).block();
    }

    @Override
    public byte[] encodeKeyUsage(List<KeyUsage> keyUsages) {
        Objects.requireNonNull(keyUsages, "keyUsages must not be null");
        // Authorized blocking bridge inside the infrastructure boundary only.
        return port.encodeKeyUsage(keyUsages).block();
    }

    @Override
    public byte[] encodeExtendedKeyUsage(List<ExtendedKeyUsage> extendedKeyUsages) {
        Objects.requireNonNull(extendedKeyUsages, "extendedKeyUsages must not be null");
        // Authorized blocking bridge inside the infrastructure boundary only.
        return port.encodeExtendedKeyUsage(extendedKeyUsages).block();
    }
}
