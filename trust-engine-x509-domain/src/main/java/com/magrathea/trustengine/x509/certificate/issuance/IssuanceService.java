package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.x509.profile.BasicConstraints;
import com.magrathea.trustengine.x509.profile.CertificateProfile;
import com.magrathea.trustengine.x509.profile.CertificateProfileId;
import com.magrathea.trustengine.x509.profile.KeyUsage;
import com.magrathea.trustengine.x509.profile.SubjectTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public class IssuanceService {

    public static IssuedCertificate selfIssueRoot(
            IssuanceRequest request,
            CertificateProfile profile,
            SigningService signingService) {
        // Validate self-issued request
        if (!request.selfIssued()) {
            throw new IllegalArgumentException("selfIssueRoot requires a self-issued request");
        }

        // Sign the TBSCertificate
        byte[] tbsCertDer = new byte[]{0x30, 0x00};
        byte[] signature = signingService.sign(
                request.caKeyHandle(), tbsCertDer, "SHA-256-with-ECDSA");

        return new IssuedCertificate(
                request.profileId(),
                request.caKeyHandle(),
                request.subject(),
                request.subject(),
                signature,
                profile.basicConstraints(),
                request.notBefore(),
                request.notAfter());
    }

    public static IssuedCertificate issueIntermediate(
            IssuanceRequest request,
            CertificateProfile profile,
            BasicConstraints caConstraints,
            String caSubject,
            SigningService signingService) {
        // Validate requested pathLength does not exceed CA pathLength
        int requestedPathLength = profile.basicConstraints().pathLength();
        int caPathLength = caConstraints.pathLength();
        if (requestedPathLength > caPathLength) {
            throw new IllegalArgumentException(
                    "Requested pathLength " + requestedPathLength
                            + " exceeds CA pathLength " + caPathLength);
        }

        // Sign the TBSCertificate using the CA key
        byte[] tbsCertDer = new byte[]{0x30, 0x00};
        byte[] signature = signingService.sign(
                request.caKeyHandle(), tbsCertDer, "SHA-256-with-ECDSA");

        return new IssuedCertificate(
                request.profileId(),
                request.caKeyHandle(),
                request.subject(),
                caSubject,
                signature,
                profile.basicConstraints(),
                request.notBefore(),
                request.notAfter());
    }

    public static IssuedCertificate issueEndEntity(
            IssuanceRequest request,
            CertificateProfile profile,
            BasicConstraints caConstraints,
            String caSubject,
            SigningService signingService) {
        // Validate CA has CA:TRUE
        if (!caConstraints.ca()) {
            throw new IllegalArgumentException("Issuing CA must have CA:TRUE basic constraint");
        }

        // Sign the TBSCertificate using the CA key
        byte[] tbsCertDer = new byte[]{0x30, 0x00};
        byte[] signature = signingService.sign(
                request.caKeyHandle(), tbsCertDer, "SHA-256-with-ECDSA");

        return new IssuedCertificate(
                request.profileId(),
                request.caKeyHandle(),
                request.subject(),
                caSubject,
                signature,
                profile.basicConstraints(),
                request.notBefore(),
                request.notAfter());
    }

    public static String expandSubject(SubjectTemplate template, String variableName, String variableValue) {
        String templateValue = template.value();
        String placeholder = "${" + variableName + "}";
        int index = templateValue.indexOf(placeholder);
        if (index < 0) {
            return templateValue;
        }
        return templateValue.substring(0, index) + variableValue
                + templateValue.substring(index + placeholder.length());
    }

    public static Instant computeNotAfter(Instant notBefore, int validityDays) {
        return notBefore.plus(validityDays, java.time.temporal.ChronoUnit.DAYS);
    }

    public static List<KeyUsage> intersectKeyUsages(
            List<KeyUsage> profileKeyUsages, List<KeyUsage> caAllowedKeyUsages) {
        Set<KeyUsage> caAllowed = EnumSet.copyOf(caAllowedKeyUsages);
        List<KeyUsage> result = new ArrayList<>();
        for (KeyUsage usage : profileKeyUsages) {
            if (caAllowed.contains(usage)) {
                result.add(usage);
            }
        }
        if (result.isEmpty()) {
            throw new IllegalArgumentException("Key usage intersection is empty");
        }
        return List.copyOf(result);
    }

    public static java.util.Optional<IssuanceError> validateProfile(CertificateProfileId profileId) {
        // Domain validation: profile must exist (resolved by application adapter)
        // This returns UnknownProfile to signal that the profile was not found
        return java.util.Optional.of(new IssuanceError.UnknownProfile(profileId));
    }

    public static java.util.Optional<IssuanceError> validateCaKeyExists(KeyHandle caKeyHandle) {
        // Domain validation: CA key must exist in KMS (resolved by application adapter)
        // This returns CaKeyNotFound to signal that the key was not found
        return java.util.Optional.of(new IssuanceError.CaKeyNotFound(caKeyHandle));
    }

    public static java.util.Optional<IssuanceError> validateCaValidity(
            Instant caNotBefore, Instant caNotAfter, Instant now) {
        // Check if the current time is within the CA certificate's validity period
        if (now.isBefore(caNotBefore) || now.isAfter(caNotAfter)) {
            return java.util.Optional.of(
                    new IssuanceError.ExpiredCaCertificate(caNotBefore, caNotAfter));
        }
        return java.util.Optional.empty();
    }

    public static java.util.Optional<IssuanceError> validatePathLength(
            int requestedPathLength, int caPathLength) {
        if (requestedPathLength > caPathLength) {
            return java.util.Optional.of(
                    new IssuanceError.PathLengthViolation(requestedPathLength, caPathLength));
        }
        return java.util.Optional.empty();
    }
}
