package com.magrathea.trustengine.x509.ca.hierarchy;

import java.util.List;

public record CaHierarchy(
        List<CaEntry> rootCAs,
        List<CaEntry> intermediateCAs) {

    public CaHierarchy {
        if (rootCAs == null) {
            throw new IllegalArgumentException("rootCAs must not be null");
        }
        if (intermediateCAs == null) {
            throw new IllegalArgumentException("intermediateCAs must not be null");
        }
        rootCAs = List.copyOf(rootCAs);
        intermediateCAs = List.copyOf(intermediateCAs);
    }
}
