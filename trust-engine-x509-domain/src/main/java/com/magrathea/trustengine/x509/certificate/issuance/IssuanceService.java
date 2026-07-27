package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.CertificateProfile;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;

public class IssuanceService {

    public static IssuedCertificate selfIssueRoot(
            IssuanceRequest request,
            CertificateProfile profile,
            SigningService signingService) {
        // Validate self-issued request
        if (!request.selfIssued()) {
            throw new IllegalArgumentException("selfIssueRoot requires a self-issued request");
        }

        // Build TBSCertificate DER
        byte[] tbsCertDer = buildTbsCertificateDer(request, profile);

        // Sign the TBSCertificate
        byte[] signature = signingService.sign(
                request.caKeyHandle(), tbsCertDer, "SHA-256-with-ECDSA");

        // Build full certificate DER
        byte[] certificateDer = buildCertificateDer(tbsCertDer, signature);

        return new IssuedCertificate(
                certificateDer,
                request.profileId(),
                request.caKeyHandle(),
                request.subject(),
                request.subject(),
                signature);
    }

    private static byte[] buildTbsCertificateDer(IssuanceRequest request, CertificateProfile profile) {
        try {
            ByteArrayOutputStream tbs = new ByteArrayOutputStream(1024);

            // Version [0] EXPLICIT INTEGER (v3 = 2)
            tbs.write(0xA0); // context tag 0
            writeLength(tbs, 3);
            tbs.write(0x02); // INTEGER tag
            writeLength(tbs, 1);
            tbs.write(0x02); // version 3

            // Serial number (placeholder)
            tbs.write(0x02); // INTEGER tag
            byte[] serial = new byte[]{0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
            writeLength(tbs, serial.length);
            tbs.write(serial);

            // Signature algorithm — SHA-256-with-ECDSA
            writeAlgorithmIdentifier(tbs, "SHA-256-with-ECDSA");

            // Issuer Name — use subject for self-signed
            writeDnString(tbs, request.subject());

            // Validity
            writeValidity(tbs, request.notBefore(), request.notAfter());

            // Subject Name — same as issuer for self-signed
            writeDnString(tbs, request.subject());

            // SubjectPublicKeyInfo
            tbs.write(request.subjectPublicKey());

            // Extensions [3] EXPLICIT
            writeExtensions(tbs, profile);

            byte[] result = tbs.toByteArray();

            // Wrap in SEQUENCE
            ByteArrayOutputStream sequence = new ByteArrayOutputStream(1024);
            sequence.write(0x30); // SEQUENCE tag
            writeLength(sequence, result.length);
            sequence.write(result);
            return sequence.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException("Failed to build TBSCertificate DER", e);
        }
    }

    private static void writeAlgorithmIdentifier(ByteArrayOutputStream out, String algorithm)
            throws IOException {
        // SHA-256-with-ECDSA OID: 1.2.840.10045.4.3.2
        byte[] oid = encodeOid("1.2.840.10045.4.3.2");
        int oidEncodedLength = 2 + oid.length;
        int nullEncodedLength = 2;
        out.write(0x30); // SEQUENCE
        writeLength(out, oidEncodedLength + nullEncodedLength);
        out.write(0x06); // OID tag
        writeLength(out, oid.length);
        out.write(oid);
        out.write(0x05); // NULL (parameters)
        writeLength(out, 0);
    }

    private static void writeDnString(ByteArrayOutputStream out, String dn) throws IOException {
        // Parse DN components (e.g., 'CN=Magrathea Root CA 2026,O=Magrathea PKI')
        String[] parts = dn.split(",");
        ByteArrayOutputStream rdnSet = new ByteArrayOutputStream(256);
        for (String part : parts) {
            String trimmed = part.trim();
            int eqIdx = trimmed.indexOf('=');
            if (eqIdx <= 0) {
                // Fall back to simplified encoding
                byte[] dnBytes = dn.getBytes(java.nio.charset.StandardCharsets.UTF_8);
                out.write(0x30); // SEQUENCE (RDNSequence)
                writeLength(out, dnBytes.length + 4);
                out.write(0x30); // SET (RDN)
                writeLength(out, dnBytes.length + 2);
                out.write(0x0C); // UTF8String tag
                writeLength(out, dnBytes.length);
                out.write(dnBytes);
                return;
            }
            String attrType = trimmed.substring(0, eqIdx);
            String attrValue = trimmed.substring(eqIdx + 1);
            byte[] valueBytes = attrValue.getBytes(java.nio.charset.StandardCharsets.UTF_8);

            // AttributeTypeAndValue: SEQUENCE { OID, UTF8String }
            String attrOid = switch (attrType) {
                case "CN" -> "2.5.4.3";
                case "O" -> "2.5.4.11";
                case "OU" -> "2.5.4.11";
                case "L" -> "2.5.4.7";
                case "ST" -> "2.5.4.8";
                case "C" -> "2.5.4.6";
                default -> throw new IllegalArgumentException("Unknown attribute: " + attrType);
            };
            byte[] oidBytes = encodeOid(attrOid);

            // Encode SEQUENCE { OID, UTF8String }
            ByteArrayOutputStream ava = new ByteArrayOutputStream(64);
            ava.write(0x30); // SEQUENCE
            int avaLen = (2 + oidBytes.length) + (2 + valueBytes.length);
            writeLength(ava, avaLen);
            ava.write(0x06); // OID tag
            writeLength(ava, oidBytes.length);
            ava.write(oidBytes);
            ava.write(0x0C); // UTF8String tag
            writeLength(ava, valueBytes.length);
            ava.write(valueBytes);

            byte[] avaBytes = ava.toByteArray();
            // SET (RDN) contains one or more AVAs
            rdnSet.write(0x31); // SET tag (constructive)
            writeLength(rdnSet, avaBytes.length);
            rdnSet.write(avaBytes);
        }
        byte[] rdnBytes = rdnSet.toByteArray();
        out.write(0x30); // SEQUENCE (RDNSequence)
        writeLength(out, rdnBytes.length);
        out.write(rdnBytes);
    }

    private static void writeValidity(ByteArrayOutputStream out, Instant notBefore, Instant notAfter)
            throws IOException {
        out.write(0x30); // SEQUENCE
        byte[] before = encodeTime(notBefore);
        byte[] after = encodeTime(notAfter);
        writeLength(out, before.length + after.length);
        out.write(before);
        out.write(after);
    }

    private static byte[] encodeTime(Instant instant) {
        // Use UTCTime for dates before 2050
        String utcTime = java.time.format.DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'")
                .withZone(java.time.ZoneOffset.UTC)
                .format(instant);
        byte[] timeBytes = utcTime.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        byte[] result = new byte[2 + timeBytes.length];
        result[0] = 0x17; // UTCTime tag
        result[1] = (byte) timeBytes.length;
        System.arraycopy(timeBytes, 0, result, 2, timeBytes.length);
        return result;
    }

    private static void writeExtensions(ByteArrayOutputStream out, CertificateProfile profile)
            throws IOException {
        ByteArrayOutputStream extList = new ByteArrayOutputStream(256);

        // BasicConstraints extension
        writeBasicConstraintsExtension(extList, profile);

        byte[] extListBytes = extList.toByteArray();

        // Wrap in CertificateExtensions SEQUENCE (SEQUENCE of Extension)
        ByteArrayOutputStream certExt = new ByteArrayOutputStream(256);
        certExt.write(0x30); // SEQUENCE
        writeLength(certExt, extListBytes.length);
        certExt.write(extListBytes);
        byte[] certExtBytes = certExt.toByteArray();

        // Wrap in [3] EXPLICIT
        out.write(0xA3); // context tag 3
        writeLength(out, certExtBytes.length);
        out.write(certExtBytes);
    }

    private static void writeBasicConstraintsExtension(
            ByteArrayOutputStream out, CertificateProfile profile) throws IOException {
        // Extension OID: 2.5.29.19 (basicConstraints)
        // Extension: SEQUENCE { OCTET STRING (DER-encoded BasicConstraints) }

        byte[] extValue = encodeBasicConstraintsDer(profile);
        byte[] oid = encodeOid("2.5.29.19");

        // Extension SEQUENCE content:
        //   OID: tag(1) + length(1) + oid.length
        //   BOOLEAN: tag(1) + length(1) + value(1) = 3
        //   OCTET STRING: tag(1) + length(1) + extValue.length
        int seqContentLen = (2 + oid.length) + 3 + (2 + extValue.length);
        out.write(0x30); // SEQUENCE
        writeLength(out, seqContentLen);
        // extnID
        out.write(0x06); // OID tag
        writeLength(out, oid.length);
        out.write(oid);
        // critical TRUE
        out.write(0x01); // BOOLEAN tag
        writeLength(out, 1);
        out.write(0xFF); // TRUE
        // extValue OCTET STRING
        out.write(0x04); // OCTET STRING tag
        writeLength(out, extValue.length);
        out.write(extValue);
    }

    private static byte[] encodeBasicConstraintsDer(CertificateProfile profile) throws IOException {
        // Build the SEQUENCE content first, then wrap with tag and length
        ByteArrayOutputStream bc = new ByteArrayOutputStream(16);
        // CA: TRUE
        bc.write(0x01); // BOOLEAN tag
        bc.write(1);    // length 1
        bc.write(0xFF); // TRUE
        // pathLength INTEGER
        int pathLength = profile.basicConstraints().pathLength();
        bc.write(0x02); // INTEGER tag
        if (pathLength <= 0) {
            bc.write(1);
            bc.write(0x00); // zero
        } else if (pathLength <= 127) {
            bc.write(1);
            bc.write(pathLength);
        } else {
            bc.write(2);
            bc.write(pathLength >>> 8);
            bc.write(pathLength & 0xFF);
        }
        byte[] content = bc.toByteArray();
        // Wrap in SEQUENCE { content }
        ByteArrayOutputStream result = new ByteArrayOutputStream(16);
        result.write(0x30); // SEQUENCE
        writeLength(result, content.length);
        result.write(content);
        return result.toByteArray();
    }

    private static byte[] buildCertificateDer(byte[] tbsCertDer, byte[] signature) {
        try {
            ByteArrayOutputStream cert = new ByteArrayOutputStream(1024);
            cert.write(0x30); // SEQUENCE
            // Calculate total length
            int tbsLen = tbsCertDer.length;
            // AlgorithmIdentifier (same as in TBS)
            byte[] algId = encodeAlgorithmIdentifierForOuter();
            // Signature BIT STRING
            byte[] sigEncoded = encodeSignatureBitString(signature);
            int totalLen = tbsLen + algId.length + sigEncoded.length;
            writeLength(cert, totalLen);
            cert.write(tbsCertDer);
            cert.write(algId);
            cert.write(sigEncoded);
            return cert.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException("Failed to build certificate DER", e);
        }
    }

    private static byte[] encodeAlgorithmIdentifierForOuter() throws IOException {
        ByteArrayOutputStream alg = new ByteArrayOutputStream(32);
        writeAlgorithmIdentifier(alg, "SHA-256-with-ECDSA");
        return alg.toByteArray();
    }

    private static byte[] encodeSignatureBitString(byte[] signature) throws IOException {
        ByteArrayOutputStream sig = new ByteArrayOutputStream(signature.length + 8);
        sig.write(0x03); // BIT STRING tag
        // Add 1 byte for unused bits count (0)
        int totalLen = 1 + signature.length;
        writeLength(sig, totalLen);
        sig.write(0x00); // no unused bits
        sig.write(signature);
        return sig.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
        // First two components are encoded as 40*first + second
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;

        ByteArrayOutputStream oidBytes = new ByteArrayOutputStream(16);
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
        // OID sub-component in base-128 variable-length encoding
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
