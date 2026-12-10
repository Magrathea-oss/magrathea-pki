package com.magrathea.trustengine.infrastructure.x509.certificate.csr;

import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingPort;
import com.magrathea.trustengine.application.x509.certificate.csr.ParseCsrCommand;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrParsingResult;
import com.magrathea.trustengine.application.x509.certificate.csr.CertificateSigningRequest;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrAttribute;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrExtension;
import com.magrathea.trustengine.application.x509.certificate.csr.SubjectPublicKeyInfo;
import com.magrathea.trustengine.application.x509.certificate.csr.CsrError;

import com.magrathea.trustengine.infrastructure.x509.certificate.PostQuantumSignatureIdentifiers;
import org.bouncycastle.pkcs.PKCS10CertificationRequest;
import org.bouncycastle.pkcs.PKCS10CertificationRequestBuilder;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERBitString;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.X509Extension;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.security.Security;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

/**
 * Infrastructure adapter that parses PKCS#10 CSR from PEM or DER bytes using
 * BouncyCastle {@link PKCS10CertificationRequest}.
 *
 * <p>Extracts subject DN, public key (SubjectPublicKeyInfo), attributes, extensions,
 * and DNS subject alternative names from the CSR into an application protocol document
 * {@link CertificateSigningRequest}.
 *
 * <p>Traceability: UC-X509-CSR-PARSE; feature
 * {@code features/x509/csr-handling.feature}; ARC42 requirements appendix,
 * REQ-X509-CSR-PARSE-001.
 */
public final class JcaCsrParserAdapter implements CsrParsingPort {

    @Override
    public CsrParsingResult parse(ParseCsrCommand command) {
        Objects.requireNonNull(command, "command must not be null");

        try {
            byte[] rawBytes = command.rawBytes();
            byte[] derBytes = extractDerBytes(rawBytes);

            // Validate DER structure for required fields before BC parsing.
            // This ensures missing subject/publicKey are detected even if
            // BC throws during PKCS10CertificationRequest parsing.
            try {
                validateDerStructure(derBytes);
            } catch (CsrError e) {
                return new CsrParsingResult.Failure(e);
            }

            PKCS10CertificationRequest bcCsr =
                    new PKCS10CertificationRequest(derBytes);

            CertificateSigningRequest csr = mapToApplicationDocument(bcCsr);
            return new CsrParsingResult.Success(csr);
        } catch (CsrError e) {
            return new CsrParsingResult.Failure(e);
        } catch (Exception e) {
            return new CsrParsingResult.Failure(
                    new CsrError.UnsupportedAlgorithm(
                            "PARSING_FAILED: " + e.getMessage()));
        }
    }

    static byte[] extractDerBytes(byte[] rawBytes) {
        String raw = new String(rawBytes, java.nio.charset.StandardCharsets.US_ASCII);

        if (raw.startsWith("-----BEGIN CERTIFICATE REQUEST-----")) {
            int beginIdx = raw.indexOf("-----BEGIN CERTIFICATE REQUEST-----");
            int endIdx = raw.indexOf("-----END CERTIFICATE REQUEST-----");
            if (beginIdx < 0 || endIdx < 0) {
                throw new CsrError.UnsupportedAlgorithm("MISSING_PEM_MARKERS");
            }
            String base64Content = raw.substring(
                    beginIdx + "-----BEGIN CERTIFICATE REQUEST-----".length(),
                    endIdx).trim();
            base64Content = base64Content.replaceAll("\\s+", "");
            byte[] decoded = Base64.getDecoder().decode(base64Content);
            if (decoded == null || decoded.length == 0) {
                throw new CsrError.UnsupportedAlgorithm("INVALID_BASE64");
            }
            return decoded;
        }

        // Assume raw DER bytes
        return rawBytes;
    }

    private static CertificateSigningRequest mapToApplicationDocument(
            PKCS10CertificationRequest bcCsr) throws IOException {
        // Extract subject DN
        X500Name subject = bcCsr.getSubject();
        String subjectDn = subject == null ? "" : subject.toString();

        // Validate subject is not empty
        if (subjectDn == null || subjectDn.isEmpty()) {
            throw new CsrError.MissingRequiredAttribute("subject");
        }

        // Extract SubjectPublicKeyInfo
        var bcSpki = bcCsr.getSubjectPublicKeyInfo();
        if (bcSpki == null) {
            throw new CsrError.MissingRequiredAttribute("publicKey");
        }
        byte[] spkiDer = bcSpki.getEncoded();
        if (spkiDer == null || spkiDer.length == 0) {
            throw new CsrError.MissingRequiredAttribute("publicKey");
        }
        String algorithm = mapAlgorithm(
                bcSpki.getAlgorithm().getAlgorithm());

        // Validate that the algorithm is supported
        List<String> supportedAlgorithms = List.of(
                "EC_P256", "SHA-256-with-ECDSA", "SHA-384-with-ECDSA", "SHA-512-with-ECDSA",
                "RSA", "SHA-256-with-RSA", "DSA");
        if (!supportedAlgorithms.contains(algorithm) && PostQuantumSignatureIdentifiers.fromOid(
                bcSpki.getAlgorithm().getAlgorithm()).isEmpty()) {
            throw new CsrError.UnsupportedAlgorithm(algorithm);
        }

        // Validate signature algorithm is supported
        AlgorithmIdentifier sigAlg = bcCsr.getSignatureAlgorithm();
        if (sigAlg != null) {
            String sigAlgName = mapAlgorithm(sigAlg.getAlgorithm());
            if (!supportedAlgorithms.contains(sigAlgName) && PostQuantumSignatureIdentifiers.fromOid(sigAlg.getAlgorithm()).isEmpty()) {
                throw new CsrError.UnsupportedAlgorithm(sigAlgName);
            }
        }

        // Extract attributes and extensions from the CertificationRequestInfo
        List<CsrAttribute> attributes = new ArrayList<>();
        List<CsrExtension> extensions = new ArrayList<>();

        Attribute[] bcAttributes = bcCsr.getAttributes();
        if (bcAttributes != null) {
            for (Attribute attr : bcAttributes) {
                String attrOid = attr.getAttrType().getId();
                List<byte[]> values = new ArrayList<>();
                ASN1Set attrValues = attr.getAttrValues();
                if (attrValues != null) {
                    for (int i = 0; i < attrValues.size(); i++) {
                        try {
                            byte[] valBytes = attrValues.getObjectAt(i)
                                    .toASN1Primitive().getEncoded();
                            values.add(valBytes);
                        } catch (IOException e) {
                            // Skip unparseable attribute values
                        }
                    }
                }
                attributes.add(new CsrAttribute(attrOid, values));

                // Extract extensionRequest (PKCSObjectIdentifiers.pkcs_9_at_extensionRequest)
                if (PKCSObjectIdentifiers.pkcs_9_at_extensionRequest
                        .equals(attr.getAttrType())) {
                    extractExtensionsFromAttribute(attr, extensions);
                }
            }
        }

        return new CertificateSigningRequest(
                subjectDn, new SubjectPublicKeyInfo(algorithm, spkiDer),
                attributes, extensions, extractSubjectAlternativeNames(extensions));
    }

    private static List<String> extractSubjectAlternativeNames(List<CsrExtension> extensions) {
        List<String> dnsNames = new ArrayList<>();
        for (CsrExtension extension : extensions) {
            if (!"2.5.29.17".equals(extension.oid())) continue;
            try {
                byte[] value = extension.value();
                if (value == null || value.length == 0) continue;
                ASN1Primitive sanValue = ASN1Primitive.fromByteArray(value);
                if (sanValue instanceof ASN1OctetString octets) {
                    sanValue = ASN1Primitive.fromByteArray(octets.getOctets());
                }
                for (GeneralName name : GeneralNames.getInstance(sanValue).getNames()) {
                    if (name.getTagNo() == GeneralName.dNSName) {
                        dnsNames.add(name.getName().toString());
                    }
                }
            } catch (Exception ignored) {
                // Preserve the existing behavior of omitting unparseable SAN values.
            }
        }
        return List.copyOf(dnsNames);
    }

    /**
     * Quick DER scan to check for required fields before full BC parsing.
     * Returns a descriptive error if a required field is missing.
     */
    private static void validateDerStructure(byte[] derBytes) {
        try {
            ASN1InputStream asn1 = new ASN1InputStream(derBytes);
            ASN1Sequence outerSeq = ASN1Sequence.getInstance(asn1.readObject());
            if (outerSeq.size() < 3) {
                throw new CsrError.UnsupportedAlgorithm("INVALID_CSR_FORMAT");
            }
            // CertificationRequestInfo is element 0
            ASN1Sequence csrInfo = ASN1Sequence.getInstance(
                    outerSeq.getObjectAt(0).toASN1Primitive());
            // Check version [0], subject, SPKI, attributes
            // Subject is element 1 (after version [0] context tag)
            // SPKI is element 2 (after subject)
            if (csrInfo.size() < 3) {
                throw new CsrError.MissingRequiredAttribute("subject");
            }
            // Subject should be a SEQUENCE (tag 0x30)
            ASN1Primitive subjectElem = csrInfo.getObjectAt(1).toASN1Primitive();
            if (!(subjectElem instanceof ASN1Sequence subjectSeq)) {
                throw new CsrError.MissingRequiredAttribute("subject");
            }
            // Check that subject SEQUENCE has at least one RDN
            if (subjectSeq.size() == 0) {
                throw new CsrError.MissingRequiredAttribute("subject");
            }
            // SPKI should be a SEQUENCE (tag 0x30)
            ASN1Primitive spkiElem = csrInfo.getObjectAt(2).toASN1Primitive();
            if (!(spkiElem instanceof ASN1Sequence spkiSeq)) {
                throw new CsrError.MissingRequiredAttribute("publicKey");
            }
            // Check that SPKI has at least 2 sub-elements (AlgorithmIdentifier + BIT STRING)
            if (spkiSeq.size() < 2) {
                throw new CsrError.MissingRequiredAttribute("publicKey");
            }
        } catch (CsrError e) {
            throw e;
        } catch (Exception e) {
            throw new CsrError.UnsupportedAlgorithm("INVALID_DER: " + e.getMessage());
        }
    }

    private static void extractExtensionsFromAttribute(
            Attribute attr, List<CsrExtension> extensions) {
        ASN1Set attrValues = attr.getAttrValues();
        if (attrValues == null || attrValues.size() == 0) {
            return;
        }

        try {
            // The extensionRequest attribute value is a SET.
            // Each element of the SET is itself a SET containing the Extensions object,
            // or directly the Extensions object.
            for (int i = 0; i < attrValues.size(); i++) {
                ASN1Encodable enc = attrValues.getObjectAt(i);
                Object val = enc.toASN1Primitive();

                // If val is a SET, get the first element (the Extensions object)
                if (val instanceof ASN1Set innerSet) {
                    if (innerSet.size() == 0) continue;
                    val = innerSet.getObjectAt(0).toASN1Primitive();
                }

                // Try Extensions.getInstance() on the inner value
                Extensions extSet = null;
                try {
                    if (val instanceof Extensions) {
                        extSet = (Extensions) val;
                    } else if (val instanceof ASN1Sequence) {
                        extSet = Extensions.getInstance(val);
                    }
                } catch (Exception ignore) {
                    // Fall through to raw ASN1Sequence parsing
                }

                if (extSet != null) {
                    org.bouncycastle.asn1.ASN1ObjectIdentifier[] oids = extSet.getExtensionOIDs();
                    if (oids != null && oids.length > 0) {
                        for (org.bouncycastle.asn1.ASN1ObjectIdentifier oid : oids) {
                            String extOid = oid.getId();
                            Extension ext = extSet.getExtension(oid);
                            if (ext != null) {
                                boolean critical = ext.isCritical();
                                byte[] extValue = ext.getExtnValue().getOctets();
                                if (extValue != null) {
                                    extensions.add(
                                            new CsrExtension(extOid, critical, extValue));
                                }
                            }
                        }
                        continue;
                    }
                }

                // Fallback: parse as raw ASN1Sequence of Extension objects
                if (val instanceof ASN1Sequence rawSeq) {
                    for (int j = 0; j < rawSeq.size(); j++) {
                        Object extObj = rawSeq.getObjectAt(j).toASN1Primitive();
                        if (extObj instanceof ASN1Sequence extSeq) {
                            // Extension ::= SEQUENCE { extnID OID, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING }
                            if (extSeq.size() >= 2) {
                                String extOid = "";
                                boolean critical = false;
                                byte[] extValue = null;
                                if (extSeq.getObjectAt(0) instanceof
                                        org.bouncycastle.asn1.ASN1ObjectIdentifier oidObj) {
                                    extOid = oidObj.getId();
                                }
                                if (extSeq.size() >= 3) {
                                    if (extSeq.getObjectAt(1) instanceof
                                            org.bouncycastle.asn1.ASN1Boolean boolObj) {
                                        critical = boolObj.isTrue();
                                    }
                                    Object third = extSeq.getObjectAt(2).toASN1Primitive();
                                    if (third instanceof org.bouncycastle.asn1.DEROctetString octet) {
                                        extValue = octet.getOctets();
                                    } else {
                                        extValue = ((org.bouncycastle.asn1.ASN1Primitive) third).getEncoded();
                                    }
                                } else if (extSeq.size() == 2) {
                                    Object second = extSeq.getObjectAt(1).toASN1Primitive();
                                    if (second instanceof org.bouncycastle.asn1.DEROctetString octet) {
                                        extValue = octet.getOctets();
                                    } else {
                                        extValue = ((org.bouncycastle.asn1.ASN1Primitive) second).getEncoded();
                                    }
                                }
                                if (extValue != null && !extOid.isEmpty()) {
                                    extensions.add(new CsrExtension(extOid, critical, extValue));
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            // Silently skip unparseable extensions
        }
    }

    private static String mapAlgorithm(ASN1ObjectIdentifier oid) {
        String oidStr = oid.getId();
        return switch (oidStr) {
            case "1.2.840.10045.2.1" -> "EC_P256";
            case "1.2.840.10045.4.3.2" -> "SHA-256-with-ECDSA";
            case "1.2.840.10045.4.3.3" -> "SHA-384-with-ECDSA";
            case "1.2.840.10045.4.3.4" -> "SHA-512-with-ECDSA";
            case "1.2.840.113549.1.1.1" -> "RSA";
            case "1.2.840.113549.1.1.5" -> "SHA-256-with-RSA";
            case "1.2.840.10040.4.1" -> "DSA";
            default -> PostQuantumSignatureIdentifiers.fromOid(oid)
                    .map(PostQuantumSignatureIdentifiers::suite).orElse("UNKNOWN_" + oidStr);
        };
    }
}
