package com.magrathea.trustengine.kms.signing;

public record SigningOperationId(String token) {
    private static final int TOKEN_LENGTH = 22;

    public SigningOperationId {
        if (!isCanonical(token)) {
            throw new InvalidSigningOperationIdException();
        }
    }

    private static boolean isCanonical(String token) {
        if (token == null || token.length() != TOKEN_LENGTH) {
            return false;
        }
        for (int index = 0; index < TOKEN_LENGTH - 1; index++) {
            if (!isBase64UrlCharacter(token.charAt(index))) {
                return false;
            }
        }
        return switch (token.charAt(TOKEN_LENGTH - 1)) {
            case 'A', 'Q', 'g', 'w' -> true;
            default -> false;
        };
    }

    private static boolean isBase64UrlCharacter(char value) {
        return value >= 'A' && value <= 'Z'
                || value >= 'a' && value <= 'z'
                || value >= '0' && value <= '9'
                || value == '-' || value == '_';
    }
}
