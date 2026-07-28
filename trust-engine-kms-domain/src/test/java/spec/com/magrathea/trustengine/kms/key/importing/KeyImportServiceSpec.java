package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.key.importing.KeyImportAuditEvent;
import com.magrathea.trustengine.kms.key.importing.KeyImportError;
import com.magrathea.trustengine.kms.key.importing.KeyImportRepository;
import com.magrathea.trustengine.kms.key.importing.KeyImportRequest;
import com.magrathea.trustengine.kms.key.importing.KeyImportResult;
import com.magrathea.trustengine.kms.key.importing.KeyImportService;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

public class KeyImportServiceSpec extends KeyImportServiceSpecSupport {
    public void it_rejects_import_of_malformed_key_material() {
        KeyImportRepository repo = new KeyImportRepository() {
            @Override
            public KeyHandle store(KeyMetadata m, byte[] km) {
                return new KeyHandle("should-not-reach");
            }

            @Override
            public Optional<KeyMetadata> findByHandle(KeyHandle handle) {
                return Optional.empty();
            }
        };

        KeyImportService service = new KeyImportService(repo);
        KeyImportRequest request = new KeyImportRequest(
                new byte[] { 0x00 }, "rsa-2048-key",
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE));

        KeyImportResult result = service.importKey(request, "certificate-service");

        shouldEqual(result instanceof KeyImportResult.Failure, true);
        KeyImportResult.Failure failure = (KeyImportResult.Failure) result;
        shouldEqual(failure.error() instanceof KeyImportError.MalformedKeyStructure, true);
        shouldEqual(
                ((KeyImportError.MalformedKeyStructure) failure.error()).detail(),
                "Invalid PKCS#8 structure");
    }

    public void it_rejects_null_request() {
        KeyImportRepository repo = new KeyImportRepository() {
            @Override
            public KeyHandle store(KeyMetadata m, byte[] km) {
                return new KeyHandle("should-not-reach");
            }

            @Override
            public Optional<KeyMetadata> findByHandle(KeyHandle handle) {
                return Optional.empty();
            }
        };

        KeyImportService service = new KeyImportService(repo);

        try {
            service.importKey(null, "certificate-service");
            throw new AssertionError("Expected rejection for null request");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "request must not be null");
        }
    }

    public void it_rejects_null_or_blank_caller_identity() {
        KeyImportRepository repo = new KeyImportRepository() {
            @Override
            public KeyHandle store(KeyMetadata m, byte[] km) {
                return new KeyHandle("should-not-reach");
            }

            @Override
            public Optional<KeyMetadata> findByHandle(KeyHandle handle) {
                return Optional.empty();
            }
        };

        KeyImportService service = new KeyImportService(repo);
        KeyImportRequest request = new KeyImportRequest(
                "valid-key-material-here".getBytes(), "rsa-2048-key",
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE));

        try {
            service.importKey(request, null);
            throw new AssertionError("Expected rejection for null callerIdentity");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "callerIdentity must be non-blank");
        }

        try {
            service.importKey(request, "  ");
            throw new AssertionError("Expected rejection for blank callerIdentity");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "callerIdentity must be non-blank");
        }
    }

    public void it_records_an_audit_event_for_a_successful_key_import() {
        KeyImportRepository repo = new KeyImportRepository() {
            private KeyMetadata stored;

            @Override
            public KeyHandle store(KeyMetadata m, byte[] km) {
                stored = m;
                return new KeyHandle("imported-key-001");
            }

            @Override
            public Optional<KeyMetadata> findByHandle(KeyHandle handle) {
                return Optional.ofNullable(stored);
            }
        };

        KeyImportService service = new KeyImportService(repo);

        KeyImportAuditEvent audit = service.recordAuditEvent(
                new KeyHandle("imported-key-001"),
                "certificate-service");

        shouldEqual(audit.keyHandle().token(), "imported-key-001");
        shouldEqual(audit.callerIdentity(), "certificate-service");
        shouldEqual(audit.timestamp() != null, true);
    }
}
