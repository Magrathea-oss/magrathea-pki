package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.key.importing.KeyImportError;
import com.magrathea.trustengine.kms.key.importing.KeyImportResult;

import java.time.Instant;
import java.util.Set;

public class KeyImportResultSpec extends KeyImportResultSpecSupport {
    public void it_is_a_sealed_interface_with_success_and_failure_variants() {
        shouldBeASealedInterface();
        shouldPermit(
                KeyImportResult.Success.class,
                KeyImportResult.Failure.class);
    }

    public void it_models_successful_import_as_a_result_with_key_handle_and_metadata() {
        KeyHandle handle = new KeyHandle("import-key-001");
        KeyMetadata metadata = new KeyMetadata(
                KmsKeyAlgorithm.RSA_2048,
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE),
                "rsa-2048-key",
                KeyLifecycleState.ENABLED,
                KeyOrigin.IMPORTED,
                Instant.parse("2026-07-29T00:00:00Z"));

        KeyImportResult result = new KeyImportResult.Success(handle, metadata);

        shouldEqual(result instanceof KeyImportResult, true);
        shouldEqual(result instanceof KeyImportResult.Success, true);
        KeyImportResult.Success success = (KeyImportResult.Success) result;
        shouldEqual(success.keyHandle(), handle);
        shouldEqual(success.keyMetadata(), metadata);
    }

    public void it_models_failed_import_as_a_result_with_a_typed_error() {
        KeyImportError error = new KeyImportError.UnsupportedKeyAlgorithm("DSA_2048");
        KeyImportResult result = new KeyImportResult.Failure(error);

        shouldEqual(result instanceof KeyImportResult, true);
        shouldEqual(result instanceof KeyImportResult.Failure, true);
        KeyImportResult.Failure failure = (KeyImportResult.Failure) result;
        shouldEqual(failure.error(), error);
    }
}
