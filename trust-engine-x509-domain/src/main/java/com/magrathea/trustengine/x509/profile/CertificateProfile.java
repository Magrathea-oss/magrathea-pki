package com.magrathea.trustengine.x509.profile;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;

public record CertificateProfile(
        SubjectTemplate subjectTemplate,
        List<SubjectPublicKeyProfile> publicKeyAlgorithms,
        ValidityDays validityDays,
        List<KeyUsage> keyUsages,
        List<ExtendedKeyUsage> extendedKeyUsages,
        BasicConstraints basicConstraints) {

    public CertificateProfile {
        if (subjectTemplate == null || validityDays == null || basicConstraints == null) {
            throw new IllegalArgumentException("Certificate profile fields must not be null");
        }
        publicKeyAlgorithms = canonicalSet(
                publicKeyAlgorithms, SubjectPublicKeyProfile::wireToken, true, "publicKeyAlgorithms");
        keyUsages = canonicalSet(keyUsages, KeyUsage::wireToken, true, "keyUsages");
        extendedKeyUsages = canonicalSet(
                extendedKeyUsages, ExtendedKeyUsage::wireToken, false, "extendedKeyUsages");
    }

    public CertificateProfile(
            SubjectTemplate subjectTemplate,
            List<SubjectPublicKeyProfile> publicKeyAlgorithms,
            ValidityDays validityDays,
            List<KeyUsage> keyUsages) {
        this(subjectTemplate, publicKeyAlgorithms, validityDays, keyUsages, List.of(),
                new BasicConstraints(false, 0));
    }

    public CertificateProfile(
            SubjectTemplate subjectTemplate,
            List<SubjectPublicKeyProfile> publicKeyAlgorithms,
            ValidityDays validityDays,
            List<KeyUsage> keyUsages,
            List<ExtendedKeyUsage> extendedKeyUsages) {
        this(subjectTemplate, publicKeyAlgorithms, validityDays, keyUsages, extendedKeyUsages,
                new BasicConstraints(false, 0));
    }

    // Canonical JSON serialization is delegated to CertificateProfileEncoderPort (Jackson adapter) in the application/infrastructure layers. The domain record carries no wire-format production.

    private static <T> List<T> canonicalSet(
            List<T> values, Function<T, String> wireToken, boolean required, String fieldName) {
        if (values == null) {
            throw new IllegalArgumentException(fieldName + " must not be null");
        }
        if (required && values.isEmpty()) {
            throw new IllegalArgumentException(fieldName + " must not be empty");
        }

        Set<T> distinct = new HashSet<>();
        ArrayList<T> canonical = new ArrayList<>(values.size());
        for (T value : values) {
            if (value == null) {
                throw new IllegalArgumentException(fieldName + " must not contain null");
            }
            if (!distinct.add(value)) {
                throw new IllegalArgumentException(fieldName + " must not contain duplicates");
            }
            canonical.add(value);
        }
        canonical.sort((left, right) -> compareUnsignedUtf8(
                wireToken.apply(left), wireToken.apply(right)));
        return List.copyOf(canonical);
    }

    private static int compareUnsignedUtf8(String left, String right) {
        byte[] leftBytes = left.getBytes(StandardCharsets.UTF_8);
        byte[] rightBytes = right.getBytes(StandardCharsets.UTF_8);
        int commonLength = Math.min(leftBytes.length, rightBytes.length);
        for (int index = 0; index < commonLength; index++) {
            int comparison = Integer.compare(Byte.toUnsignedInt(leftBytes[index]),
                    Byte.toUnsignedInt(rightBytes[index]));
            if (comparison != 0) {
                return comparison;
            }
        }
        return Integer.compare(leftBytes.length, rightBytes.length);
    }
}
