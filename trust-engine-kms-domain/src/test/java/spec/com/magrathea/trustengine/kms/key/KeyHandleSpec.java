package spec.com.magrathea.trustengine.kms.key;

import com.magrathea.trustengine.kms.key.KeyHandle;

public class KeyHandleSpec extends KeyHandleSpecSupport {
    public void it_preserves_a_non_null_opaque_token() {
        String opaqueToken = "custody-internal:key/7f31";

        shouldBeARecord();
        beConstructedWith(opaqueToken);

        token().shouldReturn(opaqueToken);

        KeyHandleSpec nullHandle = new KeyHandleSpec();
        nullHandle.beConstructedWith((String) null);
        nullHandle.shouldThrow(NullPointerException.class).duringInstantiation();
    }
}
