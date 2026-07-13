package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.DestructionOperationId;

public class DestructionOperationIdSpec extends DestructionOperationIdSpecSupport {
    public void it_preserves_a_non_null_opaque_token() {
        String opaqueToken = "destroy-operation:01/Exact Value";

        shouldBeARecord();
        beConstructedWith(opaqueToken);

        token().shouldReturn(opaqueToken);

        DestructionOperationIdSpec nullOperationId = new DestructionOperationIdSpec();
        nullOperationId.beConstructedWith((String) null);
        nullOperationId.shouldThrow(NullPointerException.class).duringInstantiation();
    }
}
