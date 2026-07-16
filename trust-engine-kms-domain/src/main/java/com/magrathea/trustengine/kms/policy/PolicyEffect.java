package com.magrathea.trustengine.kms.policy;

public enum PolicyEffect {
    ALLOW,
    DENY;

    public String wireToken() {
        return name();
    }

    public static PolicyEffect fromWireToken(String wireToken) {
        for (PolicyEffect effect : values()) {
            if (effect.wireToken().equals(wireToken)) {
                return effect;
            }
        }
        throw new InvalidPolicyEffectException();
    }
}
