package spec.com.magrathea.trustengine.x509.deployment.policy;

import com.magrathea.trustengine.x509.deployment.policy.EvaluationResult;

public class EvaluationResultSpec extends EvaluationResultSpecSupport {

    public void it_accepts_admitted_result() {
        EvaluationResult result = new EvaluationResult(true, "policy allows");

        shouldBeARecord();
        beConstructedWith(true, "policy allows");
    }

    public void it_accepts_rejected_result() {
        EvaluationResult result = new EvaluationResult(false, "validator not found");

        shouldBeARecord();
        beConstructedWith(false, "validator not found");
    }

    public void it_rejects_null_reason() {
        beConstructedWith(true, (String) null);

        shouldThrow(IllegalArgumentException.class).duringInstantiation();
    }

    public void it_preserves_admitted_accessor() {
        EvaluationResult result = new EvaluationResult(true, "policy allows");

        beConstructedWith(true, "policy allows");
        admitted().shouldReturn(true);
    }

    public void it_preserves_reason_accessor() {
        EvaluationResult result = new EvaluationResult(false, "validator not found");

        beConstructedWith(false, "validator not found");
        reason().shouldReturn("validator not found");
    }
}
