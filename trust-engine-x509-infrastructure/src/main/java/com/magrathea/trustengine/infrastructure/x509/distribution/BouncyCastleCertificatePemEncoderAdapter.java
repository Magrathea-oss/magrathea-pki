package com.magrathea.trustengine.infrastructure.x509.distribution;

import com.magrathea.trustengine.application.x509.distribution.CertificatePemEncoderPort;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import reactor.core.publisher.Mono;

/** Encodes single-certificate PEM output with BouncyCastle's maintained PEM writer. */
public final class BouncyCastleCertificatePemEncoderAdapter implements CertificatePemEncoderPort {

    @Override
    public Mono<byte[]> encodePemCertificate(byte[] certificateDer) {
        return Mono.fromCallable(() -> {
            StringWriter output = new StringWriter();
            try (JcaPEMWriter writer = new JcaPEMWriter(output)) {
                writer.writeObject(new X509CertificateHolder(certificateDer));
            }
            return output.toString().getBytes(StandardCharsets.US_ASCII);
        });
    }
}
