package com.magrathea.trustengine.x509.distribution;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.Base64;
import java.util.List;

public class CertificateDistributionService {

    private final CertificateRepository repository;

    public CertificateDistributionService(CertificateRepository repository) {
        this.repository = repository;
    }

    public DownloadResult downloadCertificate(CertificateDownloadRequest request) {
        java.util.Optional<byte[]> certOpt = repository.findBySerial(request.serialNumber());
        if (certOpt.isEmpty()) {
            return new DownloadResult.Failure(
                    new DistributionError.CertificateNotFound(request.serialNumber()));
        }
        byte[] certDer = certOpt.get();
        byte[] result = switch (request.encoding()) {
            case DER -> certDer;
            case PEM -> encodePem(certDer);
        };
        return new DownloadResult.Success(result);
    }

    public DownloadResult downloadCertificateChain(CertificateChainRequest request) {
        java.util.Optional<byte[]> certOpt = repository.findBySerial(request.serialNumber());
        if (certOpt.isEmpty()) {
            return new DownloadResult.Failure(
                    new DistributionError.CertificateNotFound(request.serialNumber()));
        }
        java.util.Optional<List<byte[]>> chainOpt = repository.findIssuerChain(request.serialNumber());
        if (chainOpt.isEmpty()) {
            return new DownloadResult.Failure(
                    new DistributionError.CaCertificateNotFound(request.serialNumber()));
        }
        byte[] endEntityDer = certOpt.get();
        List<byte[]> issuerChain = chainOpt.get();

        byte[] result = switch (request.chainFormat()) {
            case PEM_BUNDLE -> encodePemBundle(endEntityDer, issuerChain);
            case PKCS7_CERTIFICATE_CHAIN -> encodePkcs7(endEntityDer, issuerChain);
        };
        return new DownloadResult.Success(result);
    }

    private byte[] encodePem(byte[] der) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der);
        StringBuilder sb = new StringBuilder();
        sb.append("-----BEGIN CERTIFICATE-----\n");
        sb.append(base64);
        if (!base64.endsWith("\n")) {
            sb.append('\n');
        }
        sb.append("-----END CERTIFICATE-----\n");
        return sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private byte[] encodePemBundle(byte[] endEntityDer, List<byte[]> issuerChain) {
        StringBuilder sb = new StringBuilder();
        // End-entity certificate first
        sb.append(new String(encodePem(endEntityDer), java.nio.charset.StandardCharsets.UTF_8));
        // Issuer chain follows
        for (byte[] issuerDer : issuerChain) {
            sb.append('\n');
            sb.append(new String(encodePem(issuerDer), java.nio.charset.StandardCharsets.UTF_8));
        }
        return sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8);
    }

    private byte[] encodePkcs7(byte[] endEntityDer, List<byte[]> issuerChain) {
        try {
            ByteArrayOutputStream pkcs7 = new ByteArrayOutputStream(4096);

            // PKCS#7 ContentInfo SEQUENCE
            pkcs7.write(0x30); // SEQUENCE tag

            // OID for signedData (1.2.840.113549.1.7.2)
            byte[] contentTypeOid = encodeOid("1.2.840.113549.1.7.2");
            int oidLen = contentTypeOid.length;

            // Constructed [0] EXPLICIT for content
            // Content is a SEQUENCE wrapping the certificates
            ByteArrayOutputStream content = new ByteArrayOutputStream(4096);

            // Build certificate SET
            ByteArrayOutputStream certSet = new ByteArrayOutputStream(4096);
            // End-entity certificate
            byte[] eeEncoded = encodePkcs7Cert(endEntityDer);
            certSet.write(eeEncoded);
            // Issuer chain certificates
            for (byte[] issuerDer : issuerChain) {
                byte[] issuerEncoded = encodePkcs7Cert(issuerDer);
                certSet.write(issuerEncoded);
            }
            byte[] certSetBytes = certSet.toByteArray();

            // Wrap certificate set in [0] EXPLICIT tag
            content.write(0xA0); // context tag 0
            writeLength(content, certSetBytes.length);
            content.write(certSetBytes);

            byte[] contentBytes = content.toByteArray();

            // Outer ContentInfo SEQUENCE
            //   OID (contentType = signedData)
            //   [0] EXPLICIT (content = SEQUENCE of certificates)
            int totalLen = (2 + oidLen) + (2 + contentBytes.length);
            // We already wrote the SEQUENCE tag — need to recalculate
            // Actually let's rebuild properly
            ByteArrayOutputStream outer = new ByteArrayOutputStream(4096);
            outer.write(0x30); // SEQUENCE tag
            writeLength(outer, totalLen);
            // contentType OID
            outer.write(0x06); // OID tag
            writeLength(outer, oidLen);
            outer.write(contentTypeOid);
            // [0] EXPLICIT content
            outer.write(0xA0); // context tag 0
            writeLength(outer, contentBytes.length);
            outer.write(contentBytes);

            return outer.toByteArray();
        } catch (IOException e) {
            throw new RuntimeException("Failed to encode PKCS#7 chain", e);
        }
    }

    private byte[] encodePkcs7Cert(byte[] der) throws IOException {
        // Each certificate is wrapped in [0] EXPLICIT tag inside the SET
        ByteArrayOutputStream cert = new ByteArrayOutputStream(der.length + 4);
        cert.write(0x30); // SEQUENCE
        writeLength(cert, der.length);
        cert.write(der);
        return cert.toByteArray();
    }

    private static byte[] encodeOid(String oid) {
        String[] parts = oid.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oid);
        }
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
