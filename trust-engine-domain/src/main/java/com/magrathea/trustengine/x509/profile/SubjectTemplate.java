package com.magrathea.trustengine.x509.profile;

import java.text.Normalizer;

public record SubjectTemplate(String value) {
    public SubjectTemplate {
        value = Normalizer.normalize(value, Normalizer.Form.NFC);
    }
}
