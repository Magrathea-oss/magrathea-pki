package com.magrathea.trustengine.application.x509.certificate.csr;

import java.util.List;

/** An attribute in a parsed PKCS#10 protocol document. */
public record CsrAttribute(String oid, List<byte[]> values) {

    public CsrAttribute {
        values = copy(values);
    }

    @Override
    public List<byte[]> values() {
        return copy(values);
    }

    private static List<byte[]> copy(List<byte[]> source) {
        return source == null
                ? List.of()
                : source.stream().map(value -> value == null ? null : value.clone()).toList();
    }
}
