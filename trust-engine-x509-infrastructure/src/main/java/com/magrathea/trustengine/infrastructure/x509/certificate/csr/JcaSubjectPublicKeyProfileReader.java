package com.magrathea.trustengine.infrastructure.x509.certificate.csr;

import com.magrathea.trustengine.application.x509.certificate.enrollment.SubjectPublicKeyProfileReader;
import com.magrathea.trustengine.x509.profile.SubjectPublicKeyProfile;
import java.io.IOException;
import java.util.Optional;
import com.magrathea.trustengine.infrastructure.x509.certificate.PostQuantumSignatureIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.RSAPublicKey;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/** Reads the curve or modulus size from the key document independently of the CSR signature. */
public final class JcaSubjectPublicKeyProfileReader implements SubjectPublicKeyProfileReader {
    @Override
    public Optional<SubjectPublicKeyProfile> identify(byte[] subjectPublicKeyInfo) {
        try {
            var key = SubjectPublicKeyInfo.getInstance(subjectPublicKeyInfo);
            var algorithm = key.getAlgorithm();
            if (X9ObjectIdentifiers.id_ecPublicKey.equals(algorithm.getAlgorithm())
                    && X9ObjectIdentifiers.prime256v1.equals(algorithm.getParameters())) {
                return Optional.of(SubjectPublicKeyProfile.EC_P256);
            }
            if (PKCSObjectIdentifiers.rsaEncryption.equals(algorithm.getAlgorithm())
                    && RSAPublicKey.getInstance(key.parsePublicKey()).getModulus().bitLength() == 3072) {
                return Optional.of(SubjectPublicKeyProfile.RSA_3072);
            }
            return PostQuantumSignatureIdentifiers.fromOid(algorithm.getAlgorithm())
                    .filter(identifier -> algorithm.getParameters() == null
                            && key.getPublicKeyData().getPadBits() == 0
                            && key.getPublicKeyData().getBytes().length == identifier.publicKeyBytes())
                    .map(identifier -> SubjectPublicKeyProfile.valueOf(identifier.name()));
        } catch (IllegalArgumentException | IOException failure) {
            return Optional.empty();
        }
    }
}
