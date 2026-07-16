package com.magrathea.trustengine.kms.policy;

import java.util.Base64;

public record PolicyRuleId(String token) {
    private static final int TOKEN_LENGTH = 22;
    private static final int DECODED_LENGTH = 16;

    public PolicyRuleId {
        if (!isCanonical(token)) {
            throw new InvalidPolicyRuleIdException();
        }
    }

    private static boolean isCanonical(String token) {
        if (token == null || token.length() != TOKEN_LENGTH) {
            return false;
        }

        try {
            byte[] decoded = Base64.getUrlDecoder().decode(token);
            return decoded.length == DECODED_LENGTH
                    && Base64.getUrlEncoder().withoutPadding().encodeToString(decoded).equals(token);
        } catch (IllegalArgumentException invalidBase64Url) {
            return false;
        }
    }
}
