package com.magrathea.trustengine.kms.text;

/** Shared semantic validation for well-formed Unicode text values. */
public final class UnicodeText {
    private UnicodeText() {}

    public static boolean isWellFormed(String value) {
        if (value == null) {
            return false;
        }
        for (int index = 0; index < value.length(); index++) {
            char character = value.charAt(index);
            if (Character.isHighSurrogate(character)) {
                if (index + 1 >= value.length()
                        || !Character.isLowSurrogate(value.charAt(++index))) {
                    return false;
                }
            } else if (Character.isLowSurrogate(character)) {
                return false;
            }
        }
        return true;
    }
}
