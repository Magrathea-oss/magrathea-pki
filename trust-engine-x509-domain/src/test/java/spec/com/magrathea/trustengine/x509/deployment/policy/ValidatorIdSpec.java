package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.ValidatorId;

public class ValidatorIdSpec extends ValidatorIdSpecSupport {
    public void it_accepts_valid_validator_id_simple() {
        String validId = "validator-abc123";

        shouldBeARecord();
        beConstructedWith(validId);

        value().shouldReturn(validId);
    }

    public void it_accepts_valid_validator_id_with_hyphens() {
        String validId = "validator-abc-def";

        shouldBeARecord();
        beConstructedWith(validId);

        value().shouldReturn(validId);
    }

    public void it_rejects_null_validator_id() {
        beConstructedWith((String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_empty_validator_id() {
        beConstructedWith("");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_validator_id_with_leading_whitespace() {
        beConstructedWith(" validator-abc123");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_validator_id_starting_with_uppercase() {
        beConstructedWith("validator-Abc");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_rejects_validator_id_ending_with_hyphen() {
        beConstructedWith("validator-abc-");

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }
}
