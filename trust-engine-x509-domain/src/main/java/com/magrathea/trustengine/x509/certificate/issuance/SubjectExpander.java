package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.SubjectTemplate;

public final class SubjectExpander {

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

    private SubjectExpander() {
        // utility class
    }
}
