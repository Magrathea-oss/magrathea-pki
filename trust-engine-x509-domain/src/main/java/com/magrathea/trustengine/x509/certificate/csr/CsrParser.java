package com.magrathea.trustengine.x509.certificate.csr;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Pure domain service for parsing PKCS#10 Certificate Signing Requests.
 * Supports both DER and PEM encoding.
 *
 * // @TODO: replace with proper FORMAT parser/encoder
 */
public class CsrParser {

    /**
     * Supported signature algorithms.
     */
    private static final List<String> SUPPORTED_ALGORITHMS = List.of(
            "SHA-256-with-ECDSA", "SHA-256-with-RSA", "SHA-384-with-ECDSA", "SHA-512-with-ECDSA",
            "SHA-256-with-ECDSA_P256", "SHA-256-with-ECDSA_P384",
            "EC_P256", "EC_P384");

    private static final String EC_P256_OID = "1.2.840.10045.2.1";
    private static final String EC_P256_ALG_OID = "1.2.840.10045.4.3.2";

    /**
     * Parse a PKCS#10 CSR from raw PEM or DER bytes.
     *
     * @param request the parsing request containing raw bytes
     * @return the parsed CertificateSigningRequest
     * @throws CsrError on validation failure
     */
    public static CertificateSigningRequest parse(CsrParsingRequest request) {
        byte[] rawBytes = request.rawBytes();

        // Detect and strip PEM wrapper
        byte[] derBytes = extractDerBytes(rawBytes);

        // Parse DER structure
        try {
            return parseDer(derBytes);
        } catch (IOException e) {
            throw new RuntimeException("Failed to parse CSR DER", e);
        }
    }

    private static byte[] extractDerBytes(byte[] rawBytes) {
        String raw = new String(rawBytes, java.nio.charset.StandardCharsets.US_ASCII);

        if (raw.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) {
            // Extract Base64 content between PEM markers
            int beginIdx = raw.indexOf("-----BEGIN CERTIFICATE REQUEST-----");
            int endIdx = raw.indexOf("-----END CERTIFICATE REQUEST-----");
            if (beginIdx < 0 || endIdx < 0) {
                throw new CsrError.UnsupportedAlgorithm("MISSING_PEM_MARKERS");
            }
            String base64Content = raw.substring(
                    beginIdx + "-----BEGIN CERTIFICATE REQUEST-----".length(),
                    endIdx).trim();
            // Remove all whitespace
            base64Content = base64Content.replaceAll("\\s+", "");
            byte[] decoded = java.util.Base64.getDecoder().decode(base64Content);
            if (decoded == null || decoded.length == 0) {
                throw new CsrError.UnsupportedAlgorithm("INVALID_BASE64");
            }
            return decoded;
        }

        // Assume raw DER bytes
        return rawBytes;
    }

    private static CertificateSigningRequest parseDer(byte[] derBytes) throws IOException {
        ByteArrayInputStream in = new ByteArrayInputStream(derBytes);

        // Read outer SEQUENCE
        int tag = in.read();
        if (tag != 0x30) {
            throw new CsrError.UnsupportedAlgorithm("NOT_A_SEQUENCE");
        }
        int length = readLength(in);
        if (length <= 0) {
            throw new CsrError.MissingRequiredAttribute("subject");
        }

        // Read inner content
        byte[] content = readBytes(in, length);

        // Parse CertificationRequestInfo SEQUENCE
        ByteArrayInputStream certReq = new ByteArrayInputStream(content);

        // SEQUENCE tag
        int seqTag = certReq.read();
        if (seqTag != 0x30) {
            throw new CsrError.UnsupportedAlgorithm("INVALID_CSR_FORMAT");
        }
        int seqLen = readLength(certReq);

        // Parse the CertificationRequestInfo SEQUENCE
        // Structure: SEQUENCE {
        //   version [0] EXPLICIT INTEGER,
        //   subject Name,
        //   subjectPKInfo SubjectPublicKeyInfo,
        //   attributes [1] EXPLICIT IMPLICIT Attributes OPTIONAL
        // }
        byte[] infoContent = readBytes(certReq, seqLen);
        ByteArrayInputStream info = new ByteArrayInputStream(infoContent);

        // version [0] EXPLICIT INTEGER (usually v2 = 1)
        // Skip version
        int contextTag = info.read();
        if (contextTag == 0xA0) {
            int ctxLen = readLength(info);
            info.skip(ctxLen);
        }

        // Subject Name (SEQUENCE of RDN)
        String subject = parseDn(info);

        if (subject == null || subject.isEmpty()) {
            throw new CsrError.MissingRequiredAttribute("subject");
        }

        // SubjectPublicKeyInfo
        SubjectPublicKeyInfo publicKey = parseSubjectPublicKeyInfo(info);

        // Attributes [1] EXPLICIT (optional)
        List<CsrAttribute> attributes = new ArrayList<>();
        List<CsrExtension> extensions = new ArrayList<>();
        if (info.available() > 0) {
            int nextTag = info.read();
            if (nextTag == 0xA1) {
                int attrLen = readLength(info);
                byte[] attrContent = readBytes(info, attrLen);
                parseAttributes(attrContent, attributes, extensions);
            }
        }

        return new CertificateSigningRequest(subject, publicKey, attributes, extensions);
    }

    private static String parseDn(InputStream in) throws IOException {
        int tag = in.read();
        if (tag != 0x30) {
            return "";
        }
        int dnLen = readLength(in);
        byte[] dnContent = readBytes(in, dnLen);

        // Parse RDNSequence (SEQUENCE of SET of AttributeTypeAndValue)
        ByteArrayInputStream dn = new ByteArrayInputStream(dnContent);
        StringBuilder sb = new StringBuilder();
        boolean first = true;

        while (dn.available() > 0) {
            int setTag = dn.read();
            if (setTag != 0x31) break; // SET tag
            int setLen = readLength(dn);
            byte[] setContent = readBytes(dn, setLen);

            // Parse each AVA in the SET
            ByteArrayInputStream set = new ByteArrayInputStream(setContent);
            while (set.available() > 0) {
                int avaTag = set.read();
                if (avaTag != 0x30) break; // SEQUENCE tag for AVA
                int avaLen = readLength(set);
                byte[] avaContent = readBytes(set, avaLen);

                // Parse AVA: SEQUENCE { OID, value }
                ByteArrayInputStream ava = new ByteArrayInputStream(avaContent);
                int oidTag = ava.read();
                if (oidTag != 0x06) continue;
                int oidLen = readLength(ava);
                byte[] oidBytes = readBytes(ava, oidLen);
                String oid = decodeOid(oidBytes);

                // Attribute value
                int valTag = ava.read();
                int valLen = readLength(ava);
                byte[] valBytes = readBytes(ava, valLen);

                String attrType = switch (oid) {
                    case "2.5.4.3" -> "CN";
                    case "2.5.4.10" -> "O";
                    case "2.5.4.11" -> "OU";
                    case "2.5.4.7" -> "L";
                    case "2.5.4.8" -> "ST";
                    case "2.5.4.6" -> "C";
                    default -> "UNKNOWN";
                };

                String value = new String(valBytes, java.nio.charset.StandardCharsets.UTF_8);

                if (!first) sb.append(",");
                first = false;
                sb.append(attrType).append("=").append(value);
            }
        }

        return sb.toString();
    }

    private static SubjectPublicKeyInfo parseSubjectPublicKeyInfo(InputStream in) throws IOException {
        int tag = in.read();
        if (tag != 0x30) {
            throw new CsrError.MissingRequiredAttribute("publicKey");
        }
        int spkiLen = readLength(in);
        byte[] spkiContent = readBytes(in, spkiLen);

        // Parse AlgorithmIdentifier + BIT STRING
        ByteArrayInputStream spki = new ByteArrayInputStream(spkiContent);

        // AlgorithmIdentifier SEQUENCE
        int algTag = spki.read();
        if (algTag != 0x30) {
            throw new CsrError.UnsupportedAlgorithm("INVALID_ALGORITHM_IDENTIFIER");
        }
        int algLen = readLength(spki);
        byte[] algContent = readBytes(spki, algLen);

        // Extract algorithm OID
        ByteArrayInputStream alg = new ByteArrayInputStream(algContent);
        int oidTag = alg.read();
        if (oidTag != 0x06) {
            throw new CsrError.UnsupportedAlgorithm("MISSING_ALGORITHM_OID");
        }
        int oidLen = readLength(alg);
        byte[] oidBytes = readBytes(alg, oidLen);
        String algorithmOid = decodeOid(oidBytes);

        // Map OID to algorithm name
        String algorithm = mapAlgorithm(algorithmOid);

        // Check if algorithm is supported
        if (!SUPPORTED_ALGORITHMS.contains(algorithm)) {
            throw new CsrError.UnsupportedAlgorithm(algorithm);
        }

        // BIT STRING (public key)
        int bitTag = spki.read();
        if (bitTag != 0x03) {
            throw new CsrError.MissingRequiredAttribute("publicKey");
        }
        int bitLen = readLength(spki);
        int unusedBits = spki.read();
        byte[] keyBytes = readBytes(spki, bitLen - 1);

        // Reconstruct full DER SubjectPublicKeyInfo bytes
        byte[] fullSpkiDer = reconstructSpkiDer(spkiContent);

        return new SubjectPublicKeyInfo(algorithm, fullSpkiDer);
    }

    private static byte[] reconstructSpkiDer(byte[] spkiContent) {
        // Wrap in SEQUENCE
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        try {
            out.write(0x30);
            writeLength(out, spkiContent.length);
            out.write(spkiContent);
        } catch (IOException e) {
            throw new RuntimeException("Failed to reconstruct SPKI DER", e);
        }
        return out.toByteArray();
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

    private static void parseAttributes(
            byte[] attrContent, List<CsrAttribute> attributes, List<CsrExtension> extensions) throws IOException {
        ByteArrayInputStream attrIn = new ByteArrayInputStream(attrContent);

        while (attrIn.available() > 0) {
            int tag = attrIn.read();
            if (tag != 0x30) break;
            int attrLen = readLength(attrIn);
            byte[] attrBytes = readBytes(attrIn, attrLen);

            // Parse attribute: SEQUENCE { OID, SET/SEQUENCE of values }
            ByteArrayInputStream attr = new ByteArrayInputStream(attrBytes);
            int oidTag = attr.read();
            if (oidTag != 0x06) continue;
            int oidLen = readLength(attr);
            byte[] oidBytes = readBytes(attr, oidLen);
            String oid = decodeOid(oidBytes);

            // Values SET or SEQUENCE
            int valSetTag = attr.read();
            int valSetLen = readLength(attr);
            byte[] valSetContent = readBytes(attr, valSetLen);

            // Parse values
            List<byte[]> values = new ArrayList<>();
            ByteArrayInputStream vals = new ByteArrayInputStream(valSetContent);
            while (vals.available() > 0) {
                int valTag = vals.read();
                int valLen = readLength(vals);
                byte[] valBytes = readBytes(vals, valLen);
                values.add(valBytes);
            }

            attributes.add(new CsrAttribute(oid, values));

            // Check if this is a CertificationRequestPractices (extensionRequest) attribute
            // OID: 1.2.840.10045.4.3.2 or similar extension OIDs
            if (oid.equals("1.2.840.10045.4.3.2") || oid.equals("2.5.29.17") || oid.equals("2.5.29.37")) {
                // Extract extensions from the attribute values
                for (byte[] valBytes : values) {
                    parseExtensionValue(valBytes, extensions);
                }
            }
        }
    }

    private static void parseExtensionValue(byte[] valBytes, List<CsrExtension> extensions) throws IOException {
        ByteArrayInputStream val = new ByteArrayInputStream(valBytes);

        // Extension SEQUENCE
        int seqTag = val.read();
        if (seqTag != 0x30) return;
        int seqLen = readLength(val);
        byte[] seqContent = readBytes(val, seqLen);

        ByteArrayInputStream ext = new ByteArrayInputStream(seqContent);
        int extOidTag = ext.read();
        if (extOidTag != 0x06) return;
        int extOidLen = readLength(ext);
        byte[] extOidBytes = readBytes(ext, extOidLen);
        String extOid = decodeOid(extOidBytes);

        // Optional critical BOOLEAN
        boolean critical = false;
        if (ext.available() > 0) {
            int peek = ext.read();
            if (peek == 0x01) { // BOOLEAN tag
                int boolLen = readLength(ext);
                critical = ext.read() != 0x00;
            }
        }

        // OCTET STRING value
        byte[] remaining = readBytes(ext, ext.available());

        extensions.add(new CsrExtension(extOid, critical, remaining));
    }

    private static String decodeOid(byte[] oidBytes) {
        StringBuilder sb = new StringBuilder();
        // First byte encodes first two components: 40*first + second
        int firstEncoded = oidBytes[0] & 0xFF;
        int first = firstEncoded / 40;
        int second = firstEncoded - 40 * first;
        sb.append(first).append(".").append(second);

        int pos = 1;
        while (pos < oidBytes.length) {
            int value = 0;
            int byteVal;
            do {
                byteVal = oidBytes[pos] & 0xFF;
                value = (value << 7) | (byteVal & 0x7F);
                pos++;
            } while ((byteVal & 0x80) != 0 && pos < oidBytes.length);
            sb.append(".").append(value);
        }
        return sb.toString();
    }

    private static int readLength(InputStream in) throws IOException {
        int first = in.read();
        if (first < 0) return 0;
        if (first < 128) return first;
        int numBytes = first & 0x7F;
        int length = 0;
        for (int i = 0; i < numBytes; i++) {
            length = (length << 8) | (in.read() & 0xFF);
        }
        return length;
    }

    private static byte[] readBytes(InputStream in, int length) throws IOException {
        byte[] buf = new byte[length];
        int offset = 0;
        while (offset < length) {
            int read = in.read(buf, offset, length - offset);
            if (read < 0) throw new IOException("Unexpected end of stream");
            offset += read;
        }
        return buf;
    }

    private static void writeLength(java.io.ByteArrayOutputStream out, int length) throws IOException {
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
