package com.magrathea.trustengine.application.x509.certificate.csr;

import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplate;
import com.magrathea.trustengine.x509.certificate.csr.CertificateTemplateService;
import com.magrathea.trustengine.x509.certificate.csr.CsrError;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import java.util.Objects;

/**
 * Use case that orchestrates certificate template formation by delegating to the domain
 * {@link CertificateTemplateService}.
 *
 * <p>Traceability: UC-X509-CSR-TEMPLATE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-TEMPLATE-001.
 */
public final class FormTemplateUseCase implements CertificateTemplateFormationPort {

    @Override
    public TemplateFormationResult formTemplate(FormTemplateCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            String profileId = command.profileId().value();
            int validityDays = command.profile().validityDays().value();
            java.util.List<String> keyUsage = command.profile().keyUsages().stream()
                    .map(KeyUsage::wireToken)
                    .toList();
            java.util.List<String> extendedKeyUsage = command.profile().extendedKeyUsages().stream()
                    .map(ExtendedKeyUsage::wireToken)
                    .toList();

            // Extract SAN values from CSR extensions (parsing GeneralNames)
            java.util.List<String> sanValues = extractSanFromCsr(command.csr());

            // Use domain constraint from command (if provided) to validate subject
            CertificateTemplate template = CertificateTemplateService.formTemplateWithConstraint(
                    command.csr(),
                    profileId,
                    validityDays,
                    keyUsage,
                    extendedKeyUsage,
                    command.domainConstraint());

            // Override SAN values in the template with properly parsed values
            // (the domain service's extractDnsNames is a placeholder)
            CertificateTemplate templateWithProperSan = new CertificateTemplate(
                    template.subject(),
                    template.validityDays(),
                    template.keyUsage(),
                    template.extendedKeyUsage(),
                    java.util.List.copyOf(sanValues),
                    template.profileId());

            return new TemplateFormationResult.Success(templateWithProperSan);
        } catch (CsrError e) {
            return new TemplateFormationResult.Failure(e);
        }
    }

    /**
     * Extract SubjectAlternativeName DNS values from CSR extensions
     * by parsing the DER-encoded GeneralNames structure.
     */
    private static java.util.List<String> extractSanFromCsr(
            com.magrathea.trustengine.x509.certificate.csr.CertificateSigningRequest csr) {
        java.util.List<com.magrathea.trustengine.x509.certificate.csr.CsrExtension> exts = csr.extensions();
        if (exts == null) {
            return java.util.List.of();
        }
        java.util.List<String> dnsNames = new java.util.ArrayList<>();
        for (com.magrathea.trustengine.x509.certificate.csr.CsrExtension ext : exts) {
            if (ext.oid().equals("2.5.29.17")) { // SubjectAlternativeName OID
                byte[] value = ext.value();
                if (value == null || value.length == 0) continue;
                try {
                    // The extension value may be the GeneralNames SEQUENCE directly
                    // (starting with 0x30) OR may include an OCTET STRING wrapper
                    // (starting with 0x04). Handle both cases.
                    java.io.ByteArrayInputStream in = new java.io.ByteArrayInputStream(value);
                    int firstTag = in.read();
                    if (firstTag == 0x04) {
                        // OCTET STRING wrapper: strip it and use the content
                        int octetLen = readLength(in);
                        byte[] octetContent = readBytes(in, octetLen);
                        in = new java.io.ByteArrayInputStream(octetContent);
                        firstTag = in.read();
                    }
                    // Expect SEQUENCE tag
                    if (firstTag != 0x30) continue;
                    int seqLen = readLength(in);
                    byte[] seqContent = readBytes(in, seqLen);
                    // Parse each GeneralName from the SEQUENCE content
                    java.io.ByteArrayInputStream gnIn = new java.io.ByteArrayInputStream(seqContent);
                    while (gnIn.available() > 0) {
                        int tag = gnIn.read();
                        int len = readLength(gnIn);
                        byte[] val = readBytes(gnIn, len);
                        if (tag == 0x82) { // DNS name context tag (dNSName)
                            String dns = new String(val, java.nio.charset.StandardCharsets.UTF_8);
                            dnsNames.add(dns);
                        }
                    }
                } catch (Exception e) {
                    // Skip unparseable SAN values
                }
            }
        }
        return dnsNames;
    }

    private static int readLength(java.io.InputStream in) throws java.io.IOException {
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

    private static byte[] readBytes(java.io.InputStream in, int len) throws java.io.IOException {
        byte[] buf = new byte[len];
        int offset = 0;
        while (offset < len) {
            int read = in.read(buf, offset, len - offset);
            if (read < 0) break;
            offset += read;
        }
        return buf;
    }
}
