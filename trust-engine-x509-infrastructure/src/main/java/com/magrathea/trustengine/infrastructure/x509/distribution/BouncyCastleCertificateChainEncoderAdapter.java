package com.magrathea.trustengine.infrastructure.x509.distribution;

import com.magrathea.trustengine.application.x509.distribution.CertificateChainEncoderPort;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cms.CMSAbsentContent;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.util.CollectionStore;
import reactor.core.publisher.Mono;

/** Encodes certificate chains using BouncyCastle's maintained PEM and CMS encoders. */
public final class BouncyCastleCertificateChainEncoderAdapter implements CertificateChainEncoderPort {

    @Override
    public Mono<byte[]> encodePemBundle(List<byte[]> certificatesDer) {
        return Mono.fromCallable(() -> {
            StringWriter output = new StringWriter();
            try (JcaPEMWriter writer = new JcaPEMWriter(output)) {
                for (X509CertificateHolder certificate : certificates(certificatesDer)) {
                    writer.writeObject(certificate);
                }
            }
            return output.toString().getBytes(StandardCharsets.US_ASCII);
        });
    }

    @Override
    public Mono<byte[]> encodePkcs7CertificateChain(List<byte[]> certificatesDer) {
        return Mono.fromCallable(() -> {
            CMSSignedDataGenerator generator = new CMSSignedDataGenerator();
            generator.addCertificates(new CollectionStore<>(certificates(certificatesDer)));
            return generator.generate(new CMSAbsentContent()).getEncoded();
        });
    }

    private List<X509CertificateHolder> certificates(List<byte[]> encoded) throws java.io.IOException {
        List<X509CertificateHolder> certificates = new ArrayList<>(encoded.size());
        for (byte[] der : encoded) {
            certificates.add(new X509CertificateHolder(der));
        }
        return List.copyOf(certificates);
    }
}
