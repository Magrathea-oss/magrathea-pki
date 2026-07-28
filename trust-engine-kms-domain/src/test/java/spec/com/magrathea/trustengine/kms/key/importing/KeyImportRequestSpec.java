package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.key.importing.KeyImportRequest;

import java.util.Arrays;
import java.util.Set;

public class KeyImportRequestSpec extends KeyImportRequestSpecSupport {
    public void it_is_a_record_carrying_key_material_label_and_usages() {
        shouldBeARecord();

        byte[] keyMaterial = "-----BEGIN PRIVATE KEY-----\n...".getBytes();
        String label = "rsa-2048-key";
        Set<KmsKeyUsage> usages = Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE);

        KeyImportRequest request = new KeyImportRequest(keyMaterial, label, usages);

        shouldEqual(request.label(), label);
        shouldEqual(request.usages(), usages);
        shouldEqual(request.keyMaterial() == keyMaterial, false);
        shouldEqual(Arrays.equals(request.keyMaterial(), keyMaterial), true);
    }

    public void it_rejects_null_or_empty_key_material() {
        try {
            new KeyImportRequest(null, "label", Set.of(KmsKeyUsage.SIGN));
            throw new AssertionError("Expected rejection for null keyMaterial");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "keyMaterial must be non-empty");
        }

        try {
            new KeyImportRequest(new byte[0], "label", Set.of(KmsKeyUsage.SIGN));
            throw new AssertionError("Expected rejection for empty keyMaterial");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "keyMaterial must be non-empty");
        }
    }

    public void it_rejects_null_or_blank_label() {
        try {
            new KeyImportRequest("key".getBytes(), null, Set.of(KmsKeyUsage.SIGN));
            throw new AssertionError("Expected rejection for null label");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "label must be non-blank");
        }

        try {
            new KeyImportRequest("key".getBytes(), "  ", Set.of(KmsKeyUsage.SIGN));
            throw new AssertionError("Expected rejection for blank label");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "label must be non-blank");
        }
    }

    public void it_rejects_null_or_empty_usages() {
        try {
            new KeyImportRequest("key".getBytes(), "label", null);
            throw new AssertionError("Expected rejection for null usages");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "usages must be non-empty");
        }

        try {
            new KeyImportRequest("key".getBytes(), "label", Set.of());
            throw new AssertionError("Expected rejection for empty usages");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "usages must be non-empty");
        }
    }
}
