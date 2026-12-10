package com.magrathea.trustengine.infrastructure.kms.key.importing;

import com.magrathea.trustengine.application.kms.key.importing.KeyImportError;
import com.magrathea.trustengine.application.kms.key.importing.KeyImportParseResult;
import com.magrathea.trustengine.application.kms.key.importing.KeyImportParserPort;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * JCA-based adapter implementing {@link KeyImportParserPort}.
 *
 * <p>Parses PKCS#8 PrivateKeyInfo (PEM or DER encoding) using JDK
 * {@code javax.crypto.spec.PKCS8EncodedKeySpec} combined with ASN.1 structure
 * inspection to detect the asymmetric key algorithm.
 *
 * <p>Supported algorithms:
 * <ul>
 *   <li>RSA (2048, 4096) — OID 1.2.840.113549.1.1.1</li>
 *   <li>EC (P-256, P-384, P-521) — OID 1.2.840.10045.2.1 with curve parameters</li>
 * </ul>
 *
 * <p>Malformed or unsupported structures are rejected with
 * {@link KeyImportError.MalformedKeyStructure}.
 *
 * <p>Traceability: UC-KMS-KEY-IMPORT; feature {@code features/kms/key-import.feature}.
 */
public final class JcaKeyImportAdapter implements KeyImportParserPort {

    // OID for RSA encryption (PKCS#1)
    private static final String RSA_OID = "1.2.840.113549.1.1.1";
    // OID for id-ecPublicKey
    private static final String EC_OID = "1.2.840.10045.2.1";

    // EC curve OIDs
    private static final String P256_OID = "1.2.840.10045.3.1.7";
    private static final String P384_OID = "1.3.132.0.34";
    private static final String P521_OID = "1.3.132.0.35";

    @Override
    public KeyImportParseResult parse(byte[] keyMaterial) {
        Objects.requireNonNull(keyMaterial, "keyMaterial");

        try {
            // Decode PEM to DER if the input is PEM-encoded
            byte[] derBytes = decodeToDer(keyMaterial);

            // Parse the PKCS#8 PrivateKeyInfo ASN.1 structure
            // PrivateKeyInfo ::= SEQUENCE { version, privateKeyAlgorithm, privateKey, ... }
            Asn1Parser parser = new Asn1Parser(derBytes);

            // Expect SEQUENCE at top level
            if (parser.readTag() != 0x30) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.MalformedKeyStructure("Expected PKCS#8 SEQUENCE"));
            }
            int pkiLength = parser.readLength();
            int pkiEnd = parser.position() + pkiLength;

            // Version INTEGER — should be 0 (two-component) or optionally 1
            if (parser.readTag() != 0x02) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.MalformedKeyStructure("Expected version INTEGER"));
            }
            int versionLen = parser.readLength();
            parser.skip(versionLen);

            // AlgorithmIdentifier SEQUENCE
            if (parser.readTag() != 0x30) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.MalformedKeyStructure("Expected AlgorithmIdentifier SEQUENCE"));
            }
            int algIdLength = parser.readLength();
            int algIdEnd = parser.position() + algIdLength;

            // Algorithm OID
            if (parser.readTag() != 0x06) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.MalformedKeyStructure("Expected algorithm OID"));
            }
            int oidLen = parser.readLength();
            String oid = decodeOid(parser.readBytes(oidLen));

            // Determine algorithm based on OID and parameters
            KmsKeyAlgorithm algorithm;
            if (RSA_OID.equals(oid)) {
                // RSA — need to determine key size from the private key
                int keySizeBits = parseRsaKeySize(parser, algIdEnd);
                if (keySizeBits == 2048) {
                    algorithm = KmsKeyAlgorithm.RSA_2048;
                } else if (keySizeBits == 4096) {
                    algorithm = KmsKeyAlgorithm.RSA_4096;
                } else {
                    return new KeyImportParseResult.Failure(
                            new KeyImportError.UnsupportedKeyAlgorithm(
                                    "Unsupported RSA key size: " + keySizeBits));
                }
            } else if (EC_OID.equals(oid)) {
                // EC — parse curve OID from AlgorithmIdentifier parameters
                String curveOid = parseEcCurveOid(parser, algIdEnd);
                algorithm = mapCurveOidToAlgorithm(curveOid);
                if (algorithm == null) {
                    return new KeyImportParseResult.Failure(
                            new KeyImportError.UnsupportedKeyAlgorithm(
                                    "Unsupported EC curve OID: " + curveOid));
                }
            } else {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm(
                                "Unknown algorithm OID: " + oid));
            }

            return new KeyImportParseResult.Success(algorithm);

        } catch (Exception e) {
            return new KeyImportParseResult.Failure(
                    new KeyImportError.MalformedKeyStructure(
                            "Failed to parse key material: " + e.getMessage()));
        }
    }

    /**
     * Decodes PEM-encoded input to DER bytes. If the input is already DER
     * (not PEM), returns it unchanged.
     */
    private static byte[] decodeToDer(byte[] keyMaterial) throws IOException {
        String ascii = new String(keyMaterial, StandardCharsets.US_ASCII);

        // Check for PEM header
        if (ascii.contains("-----BEGIN")) {
            // Extract base64 content between BEGIN and END markers
            String beginMarker = "-----BEGIN";
            String endMarker = "-----END";
            int beginIdx = ascii.indexOf(beginMarker);
            int endIdx = ascii.indexOf(endMarker, beginIdx);
            if (beginIdx < 0 || endIdx < 0) {
                throw new IOException("Malformed PEM: missing header/footer markers");
            }

            // Find the end of the BEGIN line
            int headerEnd = ascii.indexOf('\n', beginIdx);
            if (headerEnd < 0) {
                headerEnd = ascii.indexOf('\r', beginIdx);
            }
            if (headerEnd < 0) {
                throw new IOException("Malformed PEM: no line break after header");
            }

            // Find the start of the END marker line
            int footerStart = ascii.lastIndexOf('\n', endIdx);
            if (footerStart < 0) {
                footerStart = endIdx;
            }

            // Extract base64 body (between header line and footer line)
            String base64Body = ascii.substring(headerEnd + 1, footerStart).trim();
            // Remove any remaining blank lines or headers (like "Proc-Type:")
            StringBuilder clean = new StringBuilder();
            for (String line : base64Body.split("\n")) {
                String trimmed = line.trim();
                if (!trimmed.isEmpty() && !trimmed.startsWith("-----") && !trimmed.startsWith("Proc")) {
                    clean.append(trimmed);
                }
            }

            return Base64.getMimeDecoder().decode(clean.toString());
        }

        // Already DER — return as-is
        return keyMaterial;
    }

    /**
     * Parses the RSA private key size in bits by reading the modulus INTEGER
     * from the RSAPrivateKey structure inside the PKCS#8 PrivateKey OCTET STRING.
     */
    private static int parseRsaKeySize(Asn1Parser parser, int algIdEnd) throws IOException {
        // Skip AlgorithmIdentifier parameters (usually NULL for RSA)
        parser.skipRemaining(algIdEnd);

        // PrivateKey OCTET STRING [04]
        if (parser.readTag() != 0x04) {
            throw new IOException("Expected OCTET STRING for private key");
        }
        int pkLen = parser.readLength();
        byte[] privateKeyBytes = parser.readBytes(pkLen);

        // Parse RSAPrivateKey ::= SEQUENCE { version, modulus, ... }
        Asn1Parser rsaParser = new Asn1Parser(privateKeyBytes);
        if (rsaParser.readTag() != 0x30) {
            throw new IOException("Expected RSAPrivateKey SEQUENCE");
        }
        int rsaLen = rsaParser.readLength();
        int rsaEnd = rsaParser.position() + rsaLen;

        // Version INTEGER — skip
        if (rsaParser.readTag() != 0x02) {
            throw new IOException("Expected version INTEGER in RSAPrivateKey");
        }
        int verLen = rsaParser.readLength();
        rsaParser.skip(verLen);

        // Modulus INTEGER
        if (rsaParser.readTag() != 0x02) {
            throw new IOException("Expected modulus INTEGER in RSAPrivateKey");
        }
        int modLen = rsaParser.readLength();
        byte[] modulusBytes = rsaParser.readBytes(modLen);

        // Bit length: first byte of modulus is the leading byte
        // If the leading byte is 0x00 (padding), subtract 8 bits
        int bitLen = modLen * 8;
        if (modulusBytes[0] == 0x00) {
            bitLen -= 8;
        }

        return bitLen;
    }

    /**
     * Parses the EC curve OID from the AlgorithmIdentifier parameters.
     * The parameters are a single OID identifying the curve.
     */
    private static String parseEcCurveOid(Asn1Parser parser, int algIdEnd) throws IOException {
        // After the algorithm OID, the parameters may be:
        // - An OID (tag 0x06) identifying the curve
        // - NULL (tag 0x05) which is invalid for EC

        int remaining = algIdEnd - parser.position();
        if (remaining <= 0) {
            throw new IOException("EC AlgorithmIdentifier missing curve parameters");
        }

        int tag = parser.readTag();
        if (tag != 0x06) {
            throw new IOException("Expected curve OID in EC AlgorithmIdentifier parameters, got tag 0x" + Integer.toHexString(tag));
        }
        int oidLen = parser.readLength();
        return decodeOid(parser.readBytes(oidLen));
    }

    /**
     * Maps an EC curve OID to the corresponding {@link KmsKeyAlgorithm}.
     */
    private static KmsKeyAlgorithm mapCurveOidToAlgorithm(String curveOid) {
        return switch (curveOid) {
            case P256_OID -> KmsKeyAlgorithm.EC_P256;
            case P384_OID -> KmsKeyAlgorithm.EC_P384;
            case P521_OID -> KmsKeyAlgorithm.EC_P521;
            default -> null;
        };
    }

    /**
     * Decodes a DER-encoded OID to its dotted-string representation.
     */
    private static String decodeOid(byte[] oidBytes) {
        StringBuilder sb = new StringBuilder();
        if (oidBytes.length < 1) {
            throw new IllegalArgumentException("OID too short");
        }
        int first = oidBytes[0] & 0xFF;
        int firstVal = first / 40;
        int secondVal = first % 40;
        sb.append(firstVal).append('.').append(secondVal);

        int pos = 1;
        while (pos < oidBytes.length) {
            int value = 0;
            boolean more;
            do {
                int byteVal = oidBytes[pos] & 0xFF;
                value = (value << 7) | (byteVal & 0x7F);
                more = (byteVal & 0x80) != 0;
                pos++;
            } while (more && pos < oidBytes.length);
            sb.append('.').append(value);
        }
        return sb.toString();
    }

    /**
     * Minimal DER ASN.1 parser for PKCS#8 structure navigation.
     */
    private static final class Asn1Parser {
        private final byte[] data;
        private int pos;

        Asn1Parser(byte[] data) {
            this.data = Objects.requireNonNull(data, "data");
            this.pos = 0;
        }

        int position() {
            return pos;
        }

        int readTag() throws IOException {
            if (pos >= data.length) {
                throw new IOException("Unexpected end of ASN.1 data");
            }
            int tag = data[pos] & 0xFF;
            pos++;
            return tag;
        }

        int readLength() throws IOException {
            if (pos >= data.length) {
                throw new IOException("Unexpected end of ASN.1 data reading length");
            }
            int first = data[pos] & 0xFF;
            pos++;
            if (first < 128) {
                return first;
            }
            int numBytes = first & 0x7F;
            if (numBytes == 0) {
                throw new IOException("Indefinite length not supported");
            }
            int length = 0;
            for (int i = 0; i < numBytes; i++) {
                if (pos >= data.length) {
                    throw new IOException("Unexpected end of ASN.1 data reading multi-byte length");
                }
                length = (length << 8) | (data[pos] & 0xFF);
                pos++;
            }
            return length;
        }

        byte[] readBytes(int length) throws IOException {
            if (pos + length > data.length) {
                throw new IOException("Unexpected end of ASN.1 data reading " + length + " bytes");
            }
            byte[] result = java.util.Arrays.copyOfRange(data, pos, pos + length);
            pos += length;
            return result;
        }

        void skip(int count) throws IOException {
            if (pos + count > data.length) {
                throw new IOException("Unexpected end of ASN.1 data skipping " + count + " bytes");
            }
            pos += count;
        }

        /**
         * Skips remaining bytes up to the given end position.
         */
        void skipRemaining(int endPos) throws IOException {
            if (endPos < pos || endPos > data.length) {
                throw new IOException("Invalid end position for skip: " + endPos);
            }
            pos = endPos;
        }
    }
}
