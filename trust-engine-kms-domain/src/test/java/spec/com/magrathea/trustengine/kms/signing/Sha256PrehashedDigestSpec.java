package spec.com.magrathea.trustengine.kms.signing;

import com.magrathea.trustengine.kms.signing.InvalidDigestLengthException;
import com.magrathea.trustengine.kms.signing.Sha256PrehashedDigest;

import java.util.Arrays;

public class Sha256PrehashedDigestSpec extends Sha256PrehashedDigestSpecSupport {
    /**
     * REQ-KMS-SIGNING-007 — features/kms/key-signing.feature
     */
    public void it_accepts_only_an_exact_sha256_digest_as_an_immutable_value() {
        byte[] suppliedBytes = new byte[32];
        suppliedBytes[0] = 7;

        shouldBeARecord();
        beConstructedWith(suppliedBytes);

        byte[] expectedBytes = suppliedBytes.clone();
        Sha256PrehashedDigest digest = new Sha256PrehashedDigest(suppliedBytes);
        suppliedBytes[0] = 9;
        shouldEqual(Arrays.equals(digest.bytes(), expectedBytes), true);

        byte[] exposedBytes = digest.bytes();
        exposedBytes[0] = 11;
        shouldEqual(Arrays.equals(digest.bytes(), expectedBytes), true);

        byte[] equalBytes = new byte[32];
        equalBytes[0] = 7;
        Sha256PrehashedDigest equalDigest = new Sha256PrehashedDigest(equalBytes);
        shouldEqual(digest, equalDigest);
        shouldEqual(digest.hashCode(), equalDigest.hashCode());

        for (int invalidLength : new int[] {0, 31, 33}) {
            try {
                new Sha256PrehashedDigest(new byte[invalidLength]);
                throw new AssertionError("Expected a non-32-byte SHA-256 digest to be rejected");
            } catch (InvalidDigestLengthException invalidDigestLength) {
                shouldEqual(
                        invalidDigestLength.getMessage(),
                        "SHA-256 digest must be exactly 32 bytes, but was " + invalidLength);
            }
        }
    }
}
