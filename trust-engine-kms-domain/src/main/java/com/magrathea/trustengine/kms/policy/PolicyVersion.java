package com.magrathea.trustengine.kms.policy;

public record PolicyVersion(long value) {
    public PolicyVersion {
        if (value < 1L) {
            throw new InvalidPolicyVersionException();
        }
    }

    public static PolicyVersion fromWireToken(String wireToken) {
        if (!hasCanonicalShape(wireToken)) {
            throw new InvalidPolicyVersionException();
        }

        try {
            return new PolicyVersion(Long.parseLong(wireToken));
        } catch (NumberFormatException overflow) {
            throw new InvalidPolicyVersionException();
        }
    }

    public String wireToken() {
        return Long.toString(value);
    }

    private static boolean hasCanonicalShape(String wireToken) {
        if (wireToken == null || wireToken.isEmpty()
                || wireToken.charAt(0) < '1' || wireToken.charAt(0) > '9') {
            return false;
        }

        for (int index = 1; index < wireToken.length(); index++) {
            char character = wireToken.charAt(index);
            if (character < '0' || character > '9') {
                return false;
            }
        }
        return true;
    }
}
