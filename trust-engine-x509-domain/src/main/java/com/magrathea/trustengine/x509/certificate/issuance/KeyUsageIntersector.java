package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.KeyUsage;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

public final class KeyUsageIntersector {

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

    private KeyUsageIntersector() {
        // utility class
    }
}
