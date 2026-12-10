package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.SigningRequestFingerprint;

public class SigningRequestFingerprintSpec extends SigningRequestFingerprintSpecSupport {
    /**
     * ADR 0011; REQ-KMS-KEY-AUDIT-009/010 — features/kms/key-audit.feature
     */
    public void it_preserves_all_256_fingerprint_bits_as_an_immutable_value() {
        long word0 = 0xfedcba9876543210L;
        long word1 = 0x0123456789abcdefL;
        long word2 = 0x8000000000000000L;
        long word3 = 0x0fedcba987654321L;

        shouldBeARecord();
        beConstructedWith(word0, word1, word2, word3);

        SigningRequestFingerprint fingerprint =
                new SigningRequestFingerprint(word0, word1, word2, word3);
        SigningRequestFingerprint equalFingerprint =
                new SigningRequestFingerprint(word0, word1, word2, word3);
        SigningRequestFingerprint differentFingerprint =
                new SigningRequestFingerprint(word0, word1, word2, word3 ^ 1L);

        shouldEqual(fingerprint.word0(), word0);
        shouldEqual(fingerprint.word1(), word1);
        shouldEqual(fingerprint.word2(), word2);
        shouldEqual(fingerprint.word3(), word3);
        shouldEqual(fingerprint, equalFingerprint);
        shouldEqual(fingerprint.hashCode(), equalFingerprint.hashCode());
        shouldEqual(fingerprint.equals(differentFingerprint), false);
    }
}
