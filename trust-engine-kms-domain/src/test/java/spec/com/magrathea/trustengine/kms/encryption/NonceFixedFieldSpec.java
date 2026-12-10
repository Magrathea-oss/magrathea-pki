package spec.com.magrathea.trustengine.kms.encryption;

import com.magrathea.trustengine.kms.encryption.NonceFixedField;

public class NonceFixedFieldSpec extends NonceFixedFieldSpecSupport {
    /**
     * ADR 0013; REQ-KMS-ENCRYPTION-005 — features/kms/key-encryption.feature.
     */
    public void it_represents_all_64_bit_patterns_as_an_immutable_domain_value() {
        long fixedFieldBits = 0x8123456789ABCDEFL;

        shouldBeARecord();
        beConstructedWith(fixedFieldBits);

        NonceFixedField fixedField = new NonceFixedField(fixedFieldBits);
        shouldEqual(fixedField.value(), fixedFieldBits);
        shouldEqual(fixedField, new NonceFixedField(fixedFieldBits));
        shouldEqual(fixedField.hashCode(), new NonceFixedField(fixedFieldBits).hashCode());

        long allOnes = -1L;
        shouldEqual(new NonceFixedField(allOnes).value(), allOnes);
    }
}
