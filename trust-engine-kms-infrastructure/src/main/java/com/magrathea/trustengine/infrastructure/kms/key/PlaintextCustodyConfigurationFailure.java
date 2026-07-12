package com.magrathea.trustengine.infrastructure.kms.key;

/** Typed startup refusal caused by unsafe restricted plaintext custody configuration. */
public final class PlaintextCustodyConfigurationFailure extends RuntimeException {
    private final String configurationKey;

    public PlaintextCustodyConfigurationFailure(String configurationKey, String message) {
        super(message);
        this.configurationKey = configurationKey;
    }

    public String configurationKey() {
        return configurationKey;
    }
}
