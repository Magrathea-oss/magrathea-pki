package com.magrathea.trustengine.infrastructure.x509.certificate.csr;

import com.magrathea.trustengine.application.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrProofProfile.Suite;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrSignatureValidationPort;
import org.bouncycastle.asn1.DERNull;
import com.magrathea.trustengine.infrastructure.x509.certificate.PostQuantumSignatureIdentifiers;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

/** JCA verification of an exact PKCS#10 proof under an independently selected suite. */
public final class JcaCsrValidatorAdapter implements CsrSignatureValidationPort {
    private static final BouncyCastleProvider POST_QUANTUM_PROVIDER = new BouncyCastleProvider();
    @Override
    public void verify(byte[] rawBytes, Suite suite) {
        try {
            var csr = new PKCS10CertificationRequest(JcaCsrParserAdapter.extractDerBytes(rawBytes));
            requireSelectedSuite(csr, suite);
            var builder = new JcaContentVerifierProviderBuilder();
            if (isPostQuantum(suite)) builder.setProvider(POST_QUANTUM_PROVIDER);
            var verifier = builder.build(csr.getSubjectPublicKeyInfo());
            if (!csr.isSignatureValid(verifier)) throw new CsrError.SignatureMismatch();
        } catch (CsrError failure) {
            throw failure;
        } catch (Exception failure) {
            throw new CsrError.SignatureMismatch();
        }
    }

    private static boolean isPostQuantum(Suite suite) {
        return switch (suite) {
            case ECDSA_WITH_SHA256, ECDSA_WITH_SHA384, ECDSA_WITH_SHA512, RSA_WITH_SHA256 -> false;
            default -> true;
        };
    }

    private static void requireSelectedSuite(PKCS10CertificationRequest csr, Suite suite) {
        var selectedOid = switch (suite) {
            case ECDSA_WITH_SHA256 -> X9ObjectIdentifiers.ecdsa_with_SHA256;
            case ECDSA_WITH_SHA384 -> X9ObjectIdentifiers.ecdsa_with_SHA384;
            case ECDSA_WITH_SHA512 -> X9ObjectIdentifiers.ecdsa_with_SHA512;
            case RSA_WITH_SHA256 -> PKCSObjectIdentifiers.sha256WithRSAEncryption;
            default -> PostQuantumSignatureIdentifiers.valueOf(suite.name()).oid();
        };
        var signature = csr.getSignatureAlgorithm();
        var parameters = signature.getParameters();
        boolean rsa = suite == Suite.RSA_WITH_SHA256;
        if (!selectedOid.equals(signature.getAlgorithm())
                || (parameters != null && (!rsa || !DERNull.INSTANCE.equals(parameters)))) {
            throw new CsrError.UnsupportedAlgorithm(signature.getAlgorithm().getId());
        }
        var keyAlgorithm = csr.getSubjectPublicKeyInfo().getAlgorithm();
        boolean postQuantum = isPostQuantum(suite);
        var selectedKeyOid = postQuantum ? selectedOid
                : rsa ? PKCSObjectIdentifiers.rsaEncryption : X9ObjectIdentifiers.id_ecPublicKey;
        if (!selectedKeyOid.equals(keyAlgorithm.getAlgorithm())
                || (postQuantum && keyAlgorithm.getParameters() != null)) {
            throw new CsrError.SignatureMismatch();
        }
    }
}
