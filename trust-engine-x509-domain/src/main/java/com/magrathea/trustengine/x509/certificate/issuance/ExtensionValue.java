package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

import java.util.List;

/**
 * Semantic value carried by an X.509 extension specification.
 *
 * <p>The domain carries semantic extension values (basic constraints, key
 * usage, extended key usage) rather than raw DER bytes; DER encoding is
 * delegated to the TBS DER port and its infrastructure adapters (ADR 0020).
 */
public sealed interface ExtensionValue
        permits ExtensionValue.BasicConstraintsValue,
                ExtensionValue.KeyUsageValue,
                ExtensionValue.ExtendedKeyUsageValue {

    record BasicConstraintsValue(boolean ca, int pathLength) implements ExtensionValue {
    }

    record KeyUsageValue(List<KeyUsage> keyUsages) implements ExtensionValue {
    }

    record ExtendedKeyUsageValue(List<ExtendedKeyUsage> extendedKeyUsages) implements ExtensionValue {
    }
}
