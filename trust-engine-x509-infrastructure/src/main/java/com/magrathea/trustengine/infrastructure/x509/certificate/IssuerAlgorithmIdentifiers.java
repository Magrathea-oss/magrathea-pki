package com.magrathea.trustengine.infrastructure.x509.certificate;

import com.magrathea.trustengine.application.x509.certificate.issuance.profile.IssuerSignatureSuite;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers;

/** X.509 wire identifiers and parameters of the supported issuer signature suites. */
public final class IssuerAlgorithmIdentifiers {
    private IssuerAlgorithmIdentifiers() {
    }

    public static AlgorithmIdentifier forSuite(IssuerSignatureSuite suite) {
        return switch (suite) {
            case ECDSA_WITH_SHA256 -> new AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256);
            default -> new AlgorithmIdentifier(PostQuantumSignatureIdentifiers.valueOf(suite.name()).oid());
        };
    }
}
