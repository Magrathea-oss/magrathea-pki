package com.magrathea.trustengine.x509.profile.lifecycle;

public record ProfileLifecycleVersion(long value) {

    public ProfileLifecycleVersion {
        if (value < 1) {
            throw new IllegalArgumentException("ProfileLifecycleVersion must be at least 1");
        }
    }
}
