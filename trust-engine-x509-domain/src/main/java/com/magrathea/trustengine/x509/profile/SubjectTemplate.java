package com.magrathea.trustengine.x509.profile;

import java.nio.charset.StandardCharsets;
import java.text.Normalizer;

public record SubjectTemplate(String value) {
    private static final int MAX_UTF8_BYTES = 1024;

    public SubjectTemplate {
        if (value == null) {
            throw new IllegalArgumentException("Subject template must not be null");
        }
        requireWellFormedUtf16(value);

        value = Normalizer.normalize(value, Normalizer.Form.NFC);
        if (value.isEmpty()) {
            throw new IllegalArgumentException("Subject template must not be empty after NFC normalization");
        }
        requireNoControlCharacters(value);
        if (value.getBytes(StandardCharsets.UTF_8).length > MAX_UTF8_BYTES) {
            throw new IllegalArgumentException("Subject template must contain at most 1024 UTF-8 bytes after NFC normalization");
        }
    }

    private static void requireWellFormedUtf16(String candidate) {
        for (int index = 0; index < candidate.length(); index++) {
            char codeUnit = candidate.charAt(index);
            if (Character.isHighSurrogate(codeUnit)) {
                if (index + 1 >= candidate.length() || !Character.isLowSurrogate(candidate.charAt(index + 1))) {
                    throw new IllegalArgumentException("Subject template must contain well-formed Unicode");
                }
                index++;
            } else if (Character.isLowSurrogate(codeUnit)) {
                throw new IllegalArgumentException("Subject template must contain well-formed Unicode");
            }
        }
    }

    private static void requireNoControlCharacters(String candidate) {
        for (int index = 0; index < candidate.length(); index++) {
            char codeUnit = candidate.charAt(index);
            if (codeUnit <= 0x001F || codeUnit >= 0x007F && codeUnit <= 0x009F) {
                throw new IllegalArgumentException("Subject template must not contain NUL, C0, DEL, or C1 controls");
            }
        }
    }
}
