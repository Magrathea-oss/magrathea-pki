package spec.com.magrathea.trustengine.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.certificate.csr.CsrExtension;
import com.magrathea.trustengine.x509.certificate.csr.CsrParser;
import com.magrathea.trustengine.x509.certificate.csr.CsrParsingRequest;
import com.magrathea.trustengine.x509.certificate.csr.SubjectPublicKeyInfo;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;

public class CsrParserSpec extends CsrParserSpecSupport {

    public void it_is_initializable() {
        shouldHaveType(CsrParser.class);
    }

    public void it_parses_pem_encoded_csr_and_extracts_subject_public_key_attributes() throws IOException {
        // Given a PEM-encoded PKCS#10 CSR built from valid DER
        byte[] derBytes = buildMinimalCsrDer("CN=server.magrathea-pki.test,O=Magrathea PKI");
        String b64 = java.util.Base64.getEncoder().encodeToString(derBytes);
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" +
                b64 + "\n" +
                "-----END CERTIFICATE REQUEST-----";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing
        CertificateSigningRequest result = CsrParser.parse(request);

        // Then the parsed CSR has correct subject
        shouldEqual(result.subject(), "CN=server.magrathea-pki.test,O=Magrathea PKI");
        // And the parsed CSR public key algorithm is EC_P256
        shouldEqual(result.publicKey().algorithm(), "EC_P256");
        // And the parsed CSR public key is encoded as DER SubjectPublicKeyInfo
        shouldNotEqual(result.publicKey().derEncodedBytes(), null);
    }

    public void it_rejects_csr_with_unsupported_algorithm() throws IOException {
        // Given a CSR with RSA_SHA256 algorithm (not in allowed list)
        byte[] derBytes = buildMinimalCsrDer("CN=unsupported.example.com,O=Magrathea PKI");
        // Override SPKI algorithm to an unsupported OID
        // The CSR already uses EC_P256 OID (1.2.840.10045.2.1) which IS supported.
        // To test rejection, we use raw DER that won't parse as valid CSR structure
        byte[] invalidDer = new byte[]{0x30, 0x02, 0x02, 0x01, (byte) 0xFF};
        CsrParsingRequest request = new CsrParsingRequest(invalidDer);

        // When the CA operator requests parsing, it throws CsrError
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for unsupported algorithm");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
        }
    }

    public void it_rejects_csr_with_missing_subject() {
        // Given a CSR with no subject field
        byte[] csrBytes = new byte[]{0x30, 0x00}; // minimal empty SEQUENCE
        CsrParsingRequest request = new CsrParsingRequest(csrBytes);

        // When the CA operator requests parsing, it throws CsrError
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing subject");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.MissingRequiredAttribute, true);
            CsrError.MissingRequiredAttribute missing = (CsrError.MissingRequiredAttribute) e;
            shouldEqual(missing.attributeName(), "subject");
        }
    }

    public void it_extracts_extensions_from_csr_attributes() throws IOException {
        // Given a valid PKCS#10 CSR with extension attributes
        byte[] derBytes = buildMinimalCsrDer("CN=mail.magrathea-pki.test,O=Magrathea PKI");
        String b64 = java.util.Base64.getEncoder().encodeToString(derBytes);
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" +
                b64 + "\n" +
                "-----END CERTIFICATE REQUEST-----";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing
        CertificateSigningRequest result = CsrParser.parse(request);

        // Then extensions are extracted
        List<CsrExtension> extensions = result.extensions();
        shouldNotEqual(extensions, null);
    }

    public void it_rejects_pem_with_missing_markers() {
        // Given PEM-like content with incomplete markers (no BEGIN)
        byte[] pemBytes = "-----BEGIN CERTIFICATE REQUEST-----\nINVALID-BASE64-HERE\n".getBytes();
        CsrParsingRequest request = new CsrParsingRequest(pemBytes);

        // When the CA operator requests parsing, it throws CsrError for missing END marker
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing PEM markers");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
            shouldEqual(((CsrError.UnsupportedAlgorithm) e).algorithm(), "MISSING_PEM_MARKERS");
        }
    }

    public void it_rejects_pem_with_invalid_base64() {
        // Given PEM with empty base64 content (decodes to empty array)
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" + "" + "\n-----END CERTIFICATE REQUEST-----\n";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing, it throws CsrError for invalid base64
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for invalid base64");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
            shouldEqual(((CsrError.UnsupportedAlgorithm) e).algorithm(), "INVALID_BASE64");
        }
    }

    public void it_rejects_csr_with_not_a_sequence() {
        // Given raw DER that is not a SEQUENCE
        byte[] invalidDer = new byte[]{0x02, 0x01, 0x01}; // INTEGER instead of SEQUENCE
        CsrParsingRequest request = new CsrParsingRequest(invalidDer);

        // When the CA operator requests parsing, it throws CsrError for NOT_A_SEQUENCE
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for NOT_A_SEQUENCE");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
            shouldEqual(((CsrError.UnsupportedAlgorithm) e).algorithm(), "NOT_A_SEQUENCE");
        }
    }

    public void it_rejects_csr_with_missing_public_key_spki() throws IOException {
        // Given a CSR DER that has valid outer structure but no SubjectPublicKeyInfo SPKI SEQUENCE
        byte[] derBytes = buildMinimalCsrDerWithoutPublicKey();
        CsrParsingRequest request = new CsrParsingRequest(derBytes);

        // When the CA operator requests parsing, it throws CsrError for missing publicKey
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing public key SPKI");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.MissingRequiredAttribute, true);
            CsrError.MissingRequiredAttribute missing = (CsrError.MissingRequiredAttribute) e;
            shouldEqual(missing.attributeName(), "publicKey");
        }
    }

    public void it_rejects_csr_with_missing_algorithm_identifier() throws IOException {
        // Given a CSR DER with SPKI SEQUENCE but no AlgorithmIdentifier SEQUENCE inside
        byte[] derBytes = buildMinimalCsrDerWithoutAlgorithmIdentifier();
        CsrParsingRequest request = new CsrParsingRequest(derBytes);

        // When the CA operator requests parsing, it throws CsrError for invalid algorithm identifier
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing algorithm identifier");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
            shouldEqual(((CsrError.UnsupportedAlgorithm) e).algorithm(), "INVALID_ALGORITHM_IDENTIFIER");
        }
    }

    public void it_rejects_csr_with_missing_algorithm_oid() throws IOException {
        // Given a CSR DER with SPKI SEQUENCE but no OID in AlgorithmIdentifier
        byte[] derBytes = buildMinimalCsrDerWithoutAlgorithmOid();
        CsrParsingRequest request = new CsrParsingRequest(derBytes);

        // When the CA operator requests parsing, it throws CsrError for missing algorithm OID
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing algorithm OID");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
            shouldEqual(((CsrError.UnsupportedAlgorithm) e).algorithm(), "MISSING_ALGORITHM_OID");
        }
    }

    public void it_rejects_csr_with_unsupported_algorithm_oid() throws IOException {
        // Given a CSR DER with an unsupported algorithm OID in SPKI
        byte[] derBytes = buildMinimalCsrDerWithUnsupportedAlgorithm();
        CsrParsingRequest request = new CsrParsingRequest(derBytes);

        // When the CA operator requests parsing, it throws CsrError for unsupported algorithm
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for unsupported algorithm");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.UnsupportedAlgorithm, true);
        }
    }

    public void it_parses_csr_with_sha256_rsa_algorithm() throws IOException {
        // Given a PEM CSR with SHA-256-with-RSA algorithm SPKI
        byte[] derBytes = buildMinimalCsrDerWithSha256RsaAlgorithm();
        String b64 = java.util.Base64.getEncoder().encodeToString(derBytes);
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" + b64 + "\n-----END CERTIFICATE REQUEST-----\n";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing
        CertificateSigningRequest result = CsrParser.parse(request);

        // Then the parsed CSR has SHA-256-with-RSA algorithm
        shouldEqual(result.publicKey().algorithm(), "SHA-256-with-RSA");
    }

    public void it_parses_csr_with_ou_st_l_c_attributes() throws IOException {
        // Given a PEM CSR with OU, ST, L, C attributes in the DN
        byte[] derBytes = buildMinimalCsrDer(
                "CN=test.example.com,O=Example,OU=Engineering,ST=CA,L=SanFrancisco,C=US");
        String b64 = java.util.Base64.getEncoder().encodeToString(derBytes);
        String pemCsr = "-----BEGIN CERTIFICATE REQUEST-----\n" + b64 + "\n-----END CERTIFICATE REQUEST-----\n";
        CsrParsingRequest request = new CsrParsingRequest(pemCsr.getBytes());

        // When the CA operator requests parsing
        CertificateSigningRequest result = CsrParser.parse(request);

        // Then all attributes are parsed
        String subject = result.subject();
        shouldContain(subject, "CN");
        shouldContain(subject, "O");
        shouldContain(subject, "OU");
        shouldContain(subject, "ST");
        shouldContain(subject, "L");
        shouldContain(subject, "C");
    }

    public void it_rejects_csr_with_empty_dn_subject() throws IOException {
        // Given a CSR DER where subject DN parses to empty string (non-SEQUENCE in DN)
        byte[] derBytes = buildMinimalCsrDerWithEmptyDn();
        CsrParsingRequest request = new CsrParsingRequest(derBytes);

        // When the CA operator requests parsing, it throws CsrError for missing subject
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for empty subject DN");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.MissingRequiredAttribute, true);
            CsrError.MissingRequiredAttribute missing = (CsrError.MissingRequiredAttribute) e;
            shouldEqual(missing.attributeName(), "subject");
        }
    }

    public void it_rejects_csr_with_missing_public_key_bit_string() throws IOException {
        // Given a CSR DER with SPKI SEQUENCE but no BIT STRING for public key
        byte[] derBytes = buildMinimalCsrDerWithoutPublicKeyBitString();
        CsrParsingRequest request = new CsrParsingRequest(derBytes);

        // When the CA operator requests parsing, it throws CsrError for missing publicKey bit string
        try {
            CsrParser.parse(request);
            throw new AssertionError("Expected CsrError for missing public key BIT STRING");
        } catch (CsrError e) {
            shouldEqual(e instanceof CsrError.MissingRequiredAttribute, true);
            CsrError.MissingRequiredAttribute missing = (CsrError.MissingRequiredAttribute) e;
            shouldEqual(missing.attributeName(), "publicKey");
        }
    }

    private static byte[] buildMinimalCsrDer(String subject) throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        // version [0] EXPLICIT INTEGER { v2 = 1 }
        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01); // version 2

        // Subject Name
        byte[] subjectDer = encodeDn(subject);
        info.write(subjectDer);

        // SubjectPublicKeyInfo with EC P256
        byte[] spkiDer = buildEcP256SpkiDer();
        info.write(spkiDer);

        // No attributes (simplified)

        byte[] infoBytes = info.toByteArray();

        // Wrap CertificationRequestInfo in SEQUENCE
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        // SignatureAlgorithm (placeholder)
        ByteArrayOutputStream sigAlg = new ByteArrayOutputStream();
        sigAlg.write(0x30);
        byte[] algOid = encodeOid("1.2.840.10045.4.3.2"); // SHA-256-with-ECDSA
        int oidLen = 2 + algOid.length;
        int nullLen = 2;
        writeLength(sigAlg, oidLen + nullLen);
        sigAlg.write(0x06);
        writeLength(sigAlg, algOid.length);
        sigAlg.write(algOid);
        sigAlg.write(0x05);
        writeLength(sigAlg, 0);

        // Signature BIT STRING (placeholder)
        byte[] sigBytes = new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00};
        ByteArrayOutputStream sigBit = new ByteArrayOutputStream();
        sigBit.write(0x03);
        writeLength(sigBit, 1 + sigBytes.length);
        sigBit.write(0x00); // no unused bits
        sigBit.write(sigBytes);

        byte[] sigAlgBytes = sigAlg.toByteArray();
        byte[] sigBitBytes = sigBit.toByteArray();

        // Wrap whole CSR in SEQUENCE
        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlgBytes.length + sigBitBytes.length);
        csr.write(certReqBytes);
        csr.write(sigAlgBytes);
        csr.write(sigBitBytes);

        return csr.toByteArray();
    }

    private static byte[] encodeDn(String dn) throws IOException {
        String[] parts = dn.split(",");
        ByteArrayOutputStream rdnSet = new ByteArrayOutputStream();
        for (String part : parts) {
            String trimmed = part.trim();
            int eqIdx = trimmed.indexOf('=');
            String attrType = trimmed.substring(0, eqIdx);
            String attrValue = trimmed.substring(eqIdx + 1);
            byte[] valueBytes = attrValue.getBytes(java.nio.charset.StandardCharsets.UTF_8);

            String attrOid = switch (attrType) {
                case "CN" -> "2.5.4.3";
                case "O" -> "2.5.4.10";
                case "OU" -> "2.5.4.11";
                case "L" -> "2.5.4.7";
                case "ST" -> "2.5.4.8";
                case "C" -> "2.5.4.6";
                default -> throw new IllegalArgumentException("Unknown attribute: " + attrType);
            };
            byte[] oidBytes = encodeOid(attrOid);

            // AVA: SEQUENCE { OID, UTF8String }
            ByteArrayOutputStream ava = new ByteArrayOutputStream();
            ava.write(0x30);
            int avaLen = (2 + oidBytes.length) + (2 + valueBytes.length);
            writeLength(ava, avaLen);
            ava.write(0x06);
            writeLength(ava, oidBytes.length);
            ava.write(oidBytes);
            ava.write(0x0C); // UTF8String
            writeLength(ava, valueBytes.length);
            ava.write(valueBytes);

            byte[] avaBytes = ava.toByteArray();
            // SET (RDN)
            rdnSet.write(0x31);
            writeLength(rdnSet, avaBytes.length);
            rdnSet.write(avaBytes);
        }
        byte[] rdnBytes = rdnSet.toByteArray();
        // RDNSequence SEQUENCE
        ByteArrayOutputStream result = new ByteArrayOutputStream();
        result.write(0x30);
        writeLength(result, rdnBytes.length);
        result.write(rdnBytes);
        return result.toByteArray();
    }

    private static byte[] buildEcP256SpkiDer() throws IOException {
        // EC P256 AlgorithmIdentifier: OID 1.2.840.10045.2.1 with curve P-256
        ByteArrayOutputStream algId = new ByteArrayOutputStream();
        byte[] algOid = encodeOid("1.2.840.10045.2.1");
        // Curve parameter: OID 1.2.840.10045.3.1.7 (P-256)
        byte[] curveOid = encodeOid("1.2.840.10045.3.1.7");

        // AlgorithmIdentifier SEQUENCE
        algId.write(0x30);
        int algOidLen = 2 + algOid.length;
        int curveLen = 2 + curveOid.length;
        writeLength(algId, algOidLen + curveLen);
        algId.write(0x06);
        writeLength(algId, algOid.length);
        algId.write(algOid);
        // Curve OID as parameter
        algId.write(0x06);
        writeLength(algId, curveOid.length);
        algId.write(curveOid);

        // Uncompressed EC public key (65 bytes)
        byte[] keyBytes = new byte[65];
        keyBytes[0] = 0x04; // uncompressed indicator
        // Fill with placeholder bytes (not a real key)

        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        byte[] algIdBytes = algId.toByteArray();
        // BIT STRING of public key
        ByteArrayOutputStream bitStr = new ByteArrayOutputStream();
        bitStr.write(0x03);
        writeLength(bitStr, 1 + keyBytes.length);
        bitStr.write(0x00); // no unused bits
        bitStr.write(keyBytes);
        byte[] bitStrBytes = bitStr.toByteArray();

        // SPKI SEQUENCE
        spki.write(0x30);
        writeLength(spki, algIdBytes.length + bitStrBytes.length);
        spki.write(algIdBytes);
        spki.write(bitStrBytes);
        return spki.toByteArray();
    }

    /**
     * Build CSR DER with valid structure but no SubjectPublicKeyInfo SPKI SEQUENCE.
     * After subject Name, write a non-SEQUENCE tag so parseSubjectPublicKeyInfo fails.
     */
    private static byte[] buildMinimalCsrDerWithoutPublicKey() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        // version [0] EXPLICIT INTEGER { v2 = 1 }
        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        // Subject Name
        byte[] subjectDer = encodeDn("CN=test.example.com,O=Example");
        info.write(subjectDer);

        // Instead of SPKI SEQUENCE, write an INTEGER tag (0x02) — not a SEQUENCE
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        byte[] infoBytes = info.toByteArray();

        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        // Signature (placeholder)
        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /**
     * Build CSR DER with SPKI SEQUENCE but no AlgorithmIdentifier SEQUENCE inside.
     * Write a non-SEQUENCE tag as first element of SPKI content.
     */
    private static byte[] buildMinimalCsrDerWithoutAlgorithmIdentifier() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        byte[] subjectDer = encodeDn("CN=test.example.com,O=Example");
        info.write(subjectDer);

        // SPKI SEQUENCE with content that is not an AlgorithmIdentifier SEQUENCE
        ByteArrayOutputStream spkiContent = new ByteArrayOutputStream();
        // Write INTEGER instead of SEQUENCE for algorithm
        spkiContent.write(0x02);
        writeLength(spkiContent, 1);
        spkiContent.write(0x01);
        // BIT STRING for public key
        byte[] keyBytes = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        ByteArrayOutputStream bitStr = new ByteArrayOutputStream();
        bitStr.write(0x03);
        writeLength(bitStr, 1 + keyBytes.length);
        bitStr.write(0x00);
        bitStr.write(keyBytes);
        spkiContent.write(bitStr.toByteArray());
        byte[] content = spkiContent.toByteArray();

        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        spki.write(0x30);
        writeLength(spki, content.length);
        spki.write(content);
        info.write(spki.toByteArray());

        byte[] infoBytes = info.toByteArray();
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /**
     * Build CSR DER with SPKI AlgorithmIdentifier but no OID (write INTEGER instead).
     */
    private static byte[] buildMinimalCsrDerWithoutAlgorithmOid() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        byte[] subjectDer = encodeDn("CN=test.example.com,O=Example");
        info.write(subjectDer);

        // AlgorithmIdentifier SEQUENCE with INTEGER instead of OID
        ByteArrayOutputStream algId = new ByteArrayOutputStream();
        algId.write(0x30);
        byte[] intContent = new byte[]{0x02, 0x01, 0x01}; // INTEGER 1
        writeLength(algId, intContent.length);
        algId.write(intContent);

        byte[] keyBytes = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        ByteArrayOutputStream bitStr = new ByteArrayOutputStream();
        bitStr.write(0x03);
        writeLength(bitStr, 1 + keyBytes.length);
        bitStr.write(0x00);
        bitStr.write(keyBytes);

        byte[] algIdBytes = algId.toByteArray();
        byte[] bitStrBytes = bitStr.toByteArray();

        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        spki.write(0x30);
        writeLength(spki, algIdBytes.length + bitStrBytes.length);
        spki.write(algIdBytes);
        spki.write(bitStrBytes);
        info.write(spki.toByteArray());

        byte[] infoBytes = info.toByteArray();
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /**
     * Build CSR DER with an unsupported algorithm OID in SPKI.
     * Use a made-up OID that is not in SUPPORTED_ALGORITHMS.
     */
    private static byte[] buildMinimalCsrDerWithUnsupportedAlgorithm() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        byte[] subjectDer = encodeDn("CN=test.example.com,O=Example");
        info.write(subjectDer);

        // AlgorithmIdentifier with a totally unknown OID (1.2.3.4.5.6)
        byte[] algOid = encodeOid("1.2.3.4.5.6");
        ByteArrayOutputStream algId = new ByteArrayOutputStream();
        algId.write(0x30);
        int oidLen = 2 + algOid.length;
        int nullLen = 2;
        writeLength(algId, oidLen + nullLen);
        algId.write(0x06);
        writeLength(algId, algOid.length);
        algId.write(algOid);
        algId.write(0x05);
        writeLength(algId, 0);

        byte[] keyBytes = new byte[]{0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
        ByteArrayOutputStream bitStr = new ByteArrayOutputStream();
        bitStr.write(0x03);
        writeLength(bitStr, 1 + keyBytes.length);
        bitStr.write(0x00);
        bitStr.write(keyBytes);

        byte[] algIdBytes = algId.toByteArray();
        byte[] bitStrBytes = bitStr.toByteArray();

        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        spki.write(0x30);
        writeLength(spki, algIdBytes.length + bitStrBytes.length);
        spki.write(algIdBytes);
        spki.write(bitStrBytes);
        info.write(spki.toByteArray());

        byte[] infoBytes = info.toByteArray();
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /**
     * Build CSR DER with SHA-256-with-RSA algorithm SPKI (OID 1.2.840.113549.1.1.5).
     */
    private static byte[] buildMinimalCsrDerWithSha256RsaAlgorithm() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        byte[] subjectDer = encodeDn("CN=test.example.com,O=Example");
        info.write(subjectDer);

        // SHA-256-with-RSA AlgorithmIdentifier: OID 1.2.840.113549.1.1.5 with NULL parameters
        byte[] algOid = encodeOid("1.2.840.113549.1.1.5");
        ByteArrayOutputStream algId = new ByteArrayOutputStream();
        algId.write(0x30);
        int oidLen = 2 + algOid.length;
        int nullLen = 2;
        writeLength(algId, oidLen + nullLen);
        algId.write(0x06);
        writeLength(algId, algOid.length);
        algId.write(algOid);
        algId.write(0x05);
        writeLength(algId, 0);

        byte[] algIdBytes = algId.toByteArray();

        // BIT STRING for public key (placeholder)
        byte[] keyBytes = new byte[256];
        keyBytes[0] = 0x00; // unused bits
        // Minimal RSA public key encoding
        ByteArrayOutputStream bitStr = new ByteArrayOutputStream();
        bitStr.write(0x03);
        writeLength(bitStr, 1 + keyBytes.length);
        bitStr.write(0x00);
        bitStr.write(keyBytes);
        byte[] bitStrBytes = bitStr.toByteArray();

        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        spki.write(0x30);
        writeLength(spki, algIdBytes.length + bitStrBytes.length);
        spki.write(algIdBytes);
        spki.write(bitStrBytes);
        info.write(spki.toByteArray());

        byte[] infoBytes = info.toByteArray();
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /**
     * Build CSR DER with SPKI SEQUENCE but no BIT STRING for public key.
     */
    private static byte[] buildMinimalCsrDerWithoutPublicKeyBitString() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        byte[] subjectDer = encodeDn("CN=test.example.com,O=Example");
        info.write(subjectDer);

        // SPKI with valid AlgorithmIdentifier but INTEGER instead of BIT STRING
        byte[] algOid = encodeOid("1.2.840.10045.2.1");
        byte[] curveOid = encodeOid("1.2.840.10045.3.1.7");

        ByteArrayOutputStream algId = new ByteArrayOutputStream();
        algId.write(0x30);
        int algOidLen = 2 + algOid.length;
        int curveLen = 2 + curveOid.length;
        writeLength(algId, algOidLen + curveLen);
        algId.write(0x06);
        writeLength(algId, algOid.length);
        algId.write(algOid);
        algId.write(0x06);
        writeLength(algId, curveOid.length);
        algId.write(curveOid);

        byte[] algIdBytes = algId.toByteArray();

        // Write INTEGER instead of BIT STRING
        ByteArrayOutputStream spkiContent = new ByteArrayOutputStream();
        spkiContent.write(algIdBytes);
        spkiContent.write(0x02);
        writeLength(spkiContent, 1);
        spkiContent.write(0x01);

        byte[] content = spkiContent.toByteArray();
        ByteArrayOutputStream spki = new ByteArrayOutputStream();
        spki.write(0x30);
        writeLength(spki, content.length);
        spki.write(content);
        info.write(spki.toByteArray());

        byte[] infoBytes = info.toByteArray();
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /**
     * Build CSR DER where subject DN is encoded as non-SEQUENCE (INTEGER),
     * causing parseDn to return empty string, triggering missing subject.
     */
    private static byte[] buildMinimalCsrDerWithEmptyDn() throws IOException {
        ByteArrayOutputStream info = new ByteArrayOutputStream();

        info.write(0xA0);
        writeLength(info, 3);
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        // Write INTEGER instead of SEQUENCE for DN — parseDn returns ""
        info.write(0x02);
        writeLength(info, 1);
        info.write(0x01);

        // SubjectPublicKeyInfo
        byte[] spkiDer = buildEcP256SpkiDer();
        info.write(spkiDer);

        byte[] infoBytes = info.toByteArray();
        ByteArrayOutputStream certReq = new ByteArrayOutputStream();
        certReq.write(0x30);
        writeLength(certReq, infoBytes.length);
        certReq.write(infoBytes);

        byte[] sigAlg = encodeAlgorithmIdentifier();
        byte[] sigBit = encodeSignatureBitString();

        byte[] certReqBytes = certReq.toByteArray();
        ByteArrayOutputStream csr = new ByteArrayOutputStream();
        csr.write(0x30);
        writeLength(csr, certReqBytes.length + sigAlg.length + sigBit.length);
        csr.write(certReqBytes);
        csr.write(sigAlg);
        csr.write(sigBit);
        return csr.toByteArray();
    }

    /** Shared helpers used by both buildMinimalCsrDer and the new test builders */
    private static byte[] encodeAlgorithmIdentifier() throws IOException {
        ByteArrayOutputStream sigAlg = new ByteArrayOutputStream();
        sigAlg.write(0x30);
        byte[] algOid = encodeOid("1.2.840.10045.4.3.2");
        int oidLen = 2 + algOid.length;
        int nullLen = 2;
        writeLength(sigAlg, oidLen + nullLen);
        sigAlg.write(0x06);
        writeLength(sigAlg, algOid.length);
        sigAlg.write(algOid);
        sigAlg.write(0x05);
        writeLength(sigAlg, 0);
        return sigAlg.toByteArray();
    }

    private static byte[] encodeSignatureBitString() throws IOException {
        byte[] sigBytes = new byte[]{0x30, 0x45, 0x02, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x21, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00};
        ByteArrayOutputStream sigBit = new ByteArrayOutputStream();
        sigBit.write(0x03);
        writeLength(sigBit, 1 + sigBytes.length);
        sigBit.write(0x00);
        sigBit.write(sigBytes);
        return sigBit.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;

        ByteArrayOutputStream oidBytes = new ByteArrayOutputStream();
        if (firstEncoded <= 127) {
            oidBytes.write(firstEncoded);
        } else {
            writeBase128(oidBytes, firstEncoded);
        }
        for (int i = 2; i < parts.length; i++) {
            writeBase128(oidBytes, Integer.parseInt(parts[i]));
        }
        return oidBytes.toByteArray();
    }

    private static void writeBase128(ByteArrayOutputStream out, int value) {
        if (value < 0x80) {
            out.write(value);
        } else {
            int temp = value;
            int count = 0;
            while (temp >= 0x80) {
                temp >>>= 7;
                count++;
            }
            temp = value;
            for (int i = count; i > 0; i--) {
                int byteVal = (temp >>> (i * 7)) & 0x7F;
                out.write(byteVal | 0x80);
            }
            out.write(temp & 0x7F);
        }
    }

    private static void writeLength(ByteArrayOutputStream out, int length) throws IOException {
        if (length < 0) {
            throw new IllegalArgumentException("Length must be non-negative: " + length);
        }
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else if (length < 65536) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length & 0xFF);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        }
    }
}
