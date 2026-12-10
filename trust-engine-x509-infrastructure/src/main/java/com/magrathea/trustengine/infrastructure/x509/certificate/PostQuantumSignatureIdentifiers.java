package com.magrathea.trustengine.infrastructure.x509.certificate;

import java.util.Arrays;
import java.util.Optional;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;

/** Pure signature and subject-key identifiers shared by the RFC 9881 and RFC 9909 codecs. */
public enum PostQuantumSignatureIdentifiers {
    ML_DSA_44("ML-DSA-44", NISTObjectIdentifiers.id_ml_dsa_44, 1312),
    ML_DSA_65("ML-DSA-65", NISTObjectIdentifiers.id_ml_dsa_65, 1952),
    ML_DSA_87("ML-DSA-87", NISTObjectIdentifiers.id_ml_dsa_87, 2592),
    SLH_DSA_SHA2_128S("SLH-DSA-SHA2-128s", NISTObjectIdentifiers.id_slh_dsa_sha2_128s, 32),
    SLH_DSA_SHA2_128F("SLH-DSA-SHA2-128f", NISTObjectIdentifiers.id_slh_dsa_sha2_128f, 32),
    SLH_DSA_SHA2_192S("SLH-DSA-SHA2-192s", NISTObjectIdentifiers.id_slh_dsa_sha2_192s, 48),
    SLH_DSA_SHA2_192F("SLH-DSA-SHA2-192f", NISTObjectIdentifiers.id_slh_dsa_sha2_192f, 48),
    SLH_DSA_SHA2_256S("SLH-DSA-SHA2-256s", NISTObjectIdentifiers.id_slh_dsa_sha2_256s, 64),
    SLH_DSA_SHA2_256F("SLH-DSA-SHA2-256f", NISTObjectIdentifiers.id_slh_dsa_sha2_256f, 64),
    SLH_DSA_SHAKE_128S("SLH-DSA-SHAKE-128s", NISTObjectIdentifiers.id_slh_dsa_shake_128s, 32),
    SLH_DSA_SHAKE_128F("SLH-DSA-SHAKE-128f", NISTObjectIdentifiers.id_slh_dsa_shake_128f, 32),
    SLH_DSA_SHAKE_192S("SLH-DSA-SHAKE-192s", NISTObjectIdentifiers.id_slh_dsa_shake_192s, 48),
    SLH_DSA_SHAKE_192F("SLH-DSA-SHAKE-192f", NISTObjectIdentifiers.id_slh_dsa_shake_192f, 48),
    SLH_DSA_SHAKE_256S("SLH-DSA-SHAKE-256s", NISTObjectIdentifiers.id_slh_dsa_shake_256s, 64),
    SLH_DSA_SHAKE_256F("SLH-DSA-SHAKE-256f", NISTObjectIdentifiers.id_slh_dsa_shake_256f, 64);

    private final String suite;
    private final ASN1ObjectIdentifier oid;
    private final int publicKeyBytes;

    PostQuantumSignatureIdentifiers(String suite, ASN1ObjectIdentifier oid, int publicKeyBytes) {
        this.suite = suite;
        this.oid = oid;
        this.publicKeyBytes = publicKeyBytes;
    }

    public String suite() { return suite; }

    public ASN1ObjectIdentifier oid() { return oid; }

    public int publicKeyBytes() { return publicKeyBytes; }

    public static Optional<PostQuantumSignatureIdentifiers> fromOid(ASN1ObjectIdentifier oid) {
        return Arrays.stream(values()).filter(identifier -> identifier.oid.equals(oid)).findFirst();
    }
}
