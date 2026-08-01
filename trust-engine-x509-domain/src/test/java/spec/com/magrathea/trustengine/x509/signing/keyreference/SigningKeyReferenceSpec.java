package spec.com.magrathea.trustengine.x509.signing.keyreference;

import com.magrathea.trustengine.x509.signing.keyreference.SigningKeyReference;

public class SigningKeyReferenceSpec extends SigningKeyReferenceSpecSupport {
    public void it_preserves_the_complete_opaque_token() {
        String opaqueToken = "kms-key-abc-12345";

        shouldBeARecord();
        beConstructedWith(opaqueToken);

        value().shouldReturn(opaqueToken);
    }

    public void it_rejects_a_null_token() {
        beConstructedWith((String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_a_blank_token() {
        beConstructedWith("");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_matches_equality_for_exact_string() {
        String token = "kms-key-abc-12345";

        beConstructedWith(token);

        SigningKeyReference first = subject();
        SigningKeyReference second = new SigningKeyReference(token);

        shouldEqual(first, second);
        shouldEqual(first.hashCode(), second.hashCode());
    }

    public void it_does_not_match_for_different_string() {
        beConstructedWith("kms-key-one");

        SigningKeyReference first = subject();
        SigningKeyReference second = new SigningKeyReference("kms-key-two");

        shouldNotEqual(first, second);
    }

    public void it_maintains_hashCode_consistency_with_equals() {
        String token = "kms-key-abc-12345";

        beConstructedWith(token);

        SigningKeyReference instance = subject();
        SigningKeyReference same = new SigningKeyReference(token);
        SigningKeyReference different = new SigningKeyReference("kms-key-other");

        shouldEqual(instance.hashCode(), same.hashCode());
        shouldNotEqual(instance.hashCode(), different.hashCode());
    }
}
