package com.magrathea.trustengine.x509.profile.lifecycle;

import java.util.regex.Pattern;

public record ProfileLifecycleId(String value) {

    private static final Pattern PROFILE_LIFECYCLE_ID_PATTERN = Pattern.compile(
            "x509-profile/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");

    public ProfileLifecycleId {
        if (value == null) {
            throw new IllegalArgumentException("ProfileLifecycleId value must not be null");
        }
        if (value.isBlank()) {
            throw new IllegalArgumentException("ProfileLifecycleId value must not be blank");
        }
        if (!PROFILE_LIFECYCLE_ID_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException(
                    "ProfileLifecycleId value must match pattern: x509-profile/[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?");
        }
    }

    public static ProfileLifecycleId of(String value) {
        return new ProfileLifecycleId(value);
    }
}
