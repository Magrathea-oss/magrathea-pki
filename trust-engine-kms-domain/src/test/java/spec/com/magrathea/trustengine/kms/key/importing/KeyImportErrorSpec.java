package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.importing.KeyImportError;

public class KeyImportErrorSpec extends KeyImportErrorSpecSupport {
    public void it_is_a_sealed_interface_with_two_typed_failure_variants() {
        shouldBeASealedInterface();
        shouldPermit(
                KeyImportError.UnsupportedKeyAlgorithm.class,
                KeyImportError.MalformedKeyStructure.class);
    }

    public void it_models_unsupported_key_algorithm_as_a_typed_error() {
        KeyImportError error = new KeyImportError.UnsupportedKeyAlgorithm("DSA_2048");
        shouldEqual(error instanceof KeyImportError, true);
        shouldEqual(((KeyImportError.UnsupportedKeyAlgorithm) error).algorithmName(), "DSA_2048");
    }

    public void it_models_malformed_key_structure_as_a_typed_error() {
        KeyImportError error = new KeyImportError.MalformedKeyStructure("Corrupted base64 body");
        shouldEqual(error instanceof KeyImportError, true);
        shouldEqual(((KeyImportError.MalformedKeyStructure) error).detail(), "Corrupted base64 body");
    }
}
