package com.magrathea.trustengine.infrastructure.x509.certificate.csr;

import com.magrathea.trustengine.application.x509.certificate.csr.CsrParserPort;
import com.magrathea.trustengine.x509.certificate.csr.CsrParseRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrParseResult;
import com.magrathea.trustengine.x509.certificate.csr.SubjectPublicKeyInfo;

import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;

import reactor.core.publisher.Mono;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Objects;

/**
 * Infrastructure adapter that parses and verifies PKCS#10 CSR using
 * BouncyCastle {@link PKCS10CertificationRequest}.
 *
 * <p>Parses DER or PEM-encoded CSR, extracts subject and public key, and
 * performs Proof-Of-Possession (POP) signature verification using the JDK
 * {@link Signature} API.
 *
 * <p>Traceability: ADR 0016 §5 — serialization delegation to infrastructure.
 */
public final class BouncyCastleCsrParser implements CsrParserPort {

    @Override
    public Mono<CsrParseResult> parseAndVerify(CsrParseRequest request) {
        Objects.requireNonNull(request, "request must not be null");

        return Mono.fromCallable(() -> {
            try {
                return parseAndVerifyInternal(request);
            } catch (Exception e) {
                throw new RuntimeException("CSR parsing failed: " + e.getMessage(), e);
            }
        });
    }

    private CsrParseResult parseAndVerifyInternal(CsrParseRequest request) throws Exception {
        byte[] rawBytes = request.rawBytes();
        byte[] derBytes = extractDerBytes(rawBytes);

        PKCS10CertificationRequest bcCsr =
                new PKCS10CertificationRequest(derBytes);

        // Extract subject
        String subject = bcCsr.getSubject().toString();
        if (subject == null || subject.isEmpty()) {
            throw new IllegalArgumentException("CSR subject is empty");
        }

        // Extract SubjectPublicKeyInfo
        var bcSpki = bcCsr.getSubjectPublicKeyInfo();
        if (bcSpki == null) {
            throw new IllegalArgumentException("CSR public key is missing");
        }
        byte[] spkiDer = bcSpki.getEncoded();
        String algorithm = mapAlgorithm(bcSpki.getAlgorithm().getAlgorithm().getId());

        // Verify POP signature
        boolean popVerified = verifyPopSignature(bcCsr, derBytes);

        return new CsrParseResult(
                subject,
                new SubjectPublicKeyInfo(algorithm, spkiDer),
                popVerified);
    }

    private static byte[] extractDerBytes(byte[] rawBytes) {
        String raw = new String(rawBytes, java.nio.charset.StandardCharsets.US_ASCII);

        if (raw.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) {
            int beginIdx = raw.indexOf("-----BEGIN CERTIFICATE REQUEST-----");
            int endIdx = raw.indexOf("-----END CERTIFICATE REQUEST-----");
            if (beginIdx < 0 || endIdx < 0) {
                throw new IllegalArgumentException("Missing PEM markers");
            }
            String base64Content = raw.substring(
                    beginIdx + "-----BEGIN CERTIFICATE REQUEST-----".length(),
                    endIdx).trim();
            base64Content = base64Content.replaceAll("\\s+", "");
            byte[] decoded = Base64.getDecoder().decode(base64Content);
            if (decoded == null || decoded.length == 0) {
                throw new IllegalArgumentException("Invalid Base64 content");
            }
            return decoded;
        }

        return rawBytes;
    }

    private static boolean verifyPopSignature(
            PKCS10CertificationRequest bcCsr, byte[] derBytes) throws Exception {
        // Extract CertificationRequestInfo DER bytes (the data that was signed)
        byte[] certReqInfoBytes = bcCsr.toASN1Structure()
                .getCertificationRequestInfo().getEncoded();

        // Extract signature bytes
        byte[] signatureBytes = bcCsr.getSignature();

        // Extract public key for verification
        var bcSpki = bcCsr.getSubjectPublicKeyInfo();
        byte[] spkiDer = bcSpki.getEncoded();
        String algorithm = mapAlgorithm(bcSpki.getAlgorithm().getAlgorithm().getId());

        // Determine JCA signature algorithm
        String jcaAlgorithm = mapToJcaAlgorithm(algorithm);
        if (jcaAlgorithm == null) {
            return false;
        }

        // Build PublicKey from SPKI DER
        String keyFactoryAlgorithm = switch (algorithm) {
            case "EC_P256", "EC_P384",
                 "SHA-256-with-ECDSA", "SHA-384-with-ECDSA",
                 "SHA-512-with-ECDSA" -> "EC";
            case "RSA", "SHA-256-with-RSA" -> "RSA";
            case "DSA" -> "DSA";
            default -> throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        };
        KeyFactory keyFactory = KeyFactory.getInstance(keyFactoryAlgorithm);
        X509EncodedKeySpec keySpec = new X509EncodedKeySpec(spkiDer);
        PublicKey publicKey = keyFactory.generatePublic(keySpec);

        // Verify signature
        Signature sig = Signature.getInstance(jcaAlgorithm);
        sig.initVerify(publicKey);
        sig.update(certReqInfoBytes);
        return sig.verify(signatureBytes);
    }

    private static String mapAlgorithm(String oid) {
        return switch (oid) {
            case "1.2.840.10045.2.1" -> "EC_P256";
            case "1.2.840.10045.4.3.2" -> "SHA-256-with-ECDSA";
            case "1.2.840.10045.4.3.3" -> "SHA-384-with-ECDSA";
            case "1.2.840.10045.4.3.4" -> "SHA-512-with-ECDSA";
            case "1.2.840.113549.1.1.1" -> "RSA";
            case "1.2.840.113549.1.1.5" -> "SHA-256-with-RSA";
            case "1.2.840.10040.4.1" -> "DSA";
            default -> "UNKNOWN_" + oid;
        };
    }

    private static String mapToJcaAlgorithm(String algorithm) {
        return switch (algorithm) {
            case "SHA-256-with-ECDSA" -> "SHA256withECDSA";
            case "SHA-384-with-ECDSA" -> "SHA384withECDSA";
            case "SHA-512-with-ECDSA" -> "SHA512withECDSA";
            case "SHA-256-with-ECDSA_P256" -> "SHA256withECDSA";
            case "SHA-256-with-ECDSA_P384" -> "SHA256withECDSA";
            case "SHA-256-with-RSA" -> "SHA256withRSA";
            case "EC_P256", "EC_P384" -> "SHA256withECDSA";
            default -> null;
        };
    }
}
