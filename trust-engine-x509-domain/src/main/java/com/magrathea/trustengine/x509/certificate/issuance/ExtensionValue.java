package com.magrathea.trustengine.x509.certificate.issuance;

import com.magrathea.trustengine.x509.profile.ExtendedKeyUsage;
import com.magrathea.trustengine.x509.profile.KeyUsage;

import java.util.List;

/**
 * Semantic certificate extension values selected from the approved profile.
 *
 * <p>The domain carries basic constraints, key usage, and extended key usage;
 * infrastructure owns their X.509 OIDs, criticality flags, and DER encoding (ADR 0020).
 */
public sealed interface ExtensionValue
        permits ExtensionValue.BasicConstraintsValue,
                ExtensionValue.KeyUsageValue,
                ExtensionValue.ExtendedKeyUsageValue {

    record BasicConstraintsValue(boolean ca, int pathLength) implements ExtensionValue {
    }

    record KeyUsageValue(List<KeyUsage> keyUsages) implements ExtensionValue {
        public KeyUsageValue {
            keyUsages = List.copyOf(keyUsages);
        }
    }

    record ExtendedKeyUsageValue(List<ExtendedKeyUsage> extendedKeyUsages) implements ExtensionValue {
        public ExtendedKeyUsageValue {
            extendedKeyUsages = List.copyOf(extendedKeyUsages);
        }
    }
}
