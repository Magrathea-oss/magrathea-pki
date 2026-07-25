package com.magrathea.trustengine.application.kms.custody;

/**
 * Trusted provider-neutral startup constraint governing custody of plaintext private-key material.
 *
 * <p>The constraint describes whether a selected custody provider may retain unencrypted private
 * material; it does not identify a provider or assert certification or assurance applicability.</p>
 */
public enum PlaintextPrivateKeyCustodyConstraint {
    PERMITTED,
    PROHIBITED
}
