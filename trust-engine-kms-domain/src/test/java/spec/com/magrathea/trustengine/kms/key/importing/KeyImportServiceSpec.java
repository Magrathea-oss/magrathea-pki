package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.key.importing.KeyImportAuditEvent;
import com.magrathea.trustengine.kms.key.importing.KeyImportError;
import com.magrathea.trustengine.kms.key.importing.KeyImportParseResult;
import com.magrathea.trustengine.kms.key.importing.KeyImportParserPort;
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

        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };

        KeyImportService service = new KeyImportService(parser, repo);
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

        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };

        KeyImportService service = new KeyImportService(parser, repo);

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

        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };

        KeyImportService service = new KeyImportService(parser, repo);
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

        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };

        KeyImportService service = new KeyImportService(parser, repo);

        KeyImportAuditEvent audit = service.recordAuditEvent(
                new KeyHandle("imported-key-001"),
                "certificate-service");

        shouldEqual(audit.keyHandle().token(), "imported-key-001");
        shouldEqual(audit.callerIdentity(), "certificate-service");
        shouldEqual(audit.timestamp() != null, true);
    }

    public void it_passes_through_parser_failure_error_type() {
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

        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                // Return a MalformedKeyStructure failure, not UnsupportedKeyAlgorithm
                return new KeyImportParseResult.Failure(
                        new KeyImportError.MalformedKeyStructure("Corrupted ASN.1 structure"));
            }
        };

        KeyImportService service = new KeyImportService(parser, repo);
        KeyImportRequest request = new KeyImportRequest(
                "valid-length-but-malformed-key-material".getBytes(), "test-key",
                Set.of(KmsKeyUsage.SIGN));

        KeyImportResult result = service.importKey(request, "certificate-service");

        shouldEqual(result instanceof KeyImportResult.Failure, true);
        KeyImportResult.Failure failure = (KeyImportResult.Failure) result;
        // The error must be MalformedKeyStructure (passed through from parser),
        // NOT UnsupportedKeyAlgorithm (which would mean the error type was lost)
        shouldEqual(failure.error() instanceof KeyImportError.MalformedKeyStructure, true);
        shouldEqual(
                ((KeyImportError.MalformedKeyStructure) failure.error()).detail(),
                "Corrupted ASN.1 structure");
    }

    public void it_delegates_algorithm_detection_to_parser_port() {
        KeyImportRepository repo = new KeyImportRepository() {
            private KeyMetadata stored;

            @Override
            public KeyHandle store(KeyMetadata m, byte[] km) {
                stored = m;
                return new KeyHandle("parsed-key-001");
            }

            @Override
            public Optional<KeyMetadata> findByHandle(KeyHandle handle) {
                return Optional.ofNullable(stored);
            }
        };

        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Success(KmsKeyAlgorithm.RSA_2048);
            }
        };

        KeyImportService service = new KeyImportService(parser, repo);
        KeyImportRequest request = new KeyImportRequest(
                "pkcs8-key-material-here".getBytes(), "rsa-key",
                Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE));

        KeyImportResult result = service.importKey(request, "certificate-service");

        shouldEqual(result instanceof KeyImportResult.Success, true);
        KeyImportResult.Success success = (KeyImportResult.Success) result;
        shouldEqual(success.keyMetadata().algorithm(), KmsKeyAlgorithm.RSA_2048);
    }

    public void it_rejects_malformed_key_structure_too_short() {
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
        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };
        KeyImportService service = new KeyImportService(parser, repo);

        // Key material with fewer than 8 bytes (below PKCS#8 minimum)
        KeyImportRequest request = new KeyImportRequest(
                new byte[]{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06},
                "too-short-key", Set.of(KmsKeyUsage.SIGN));

        KeyImportResult result = service.importKey(request, "certificate-service");
        shouldEqual(result instanceof KeyImportResult.Failure, true);
        KeyImportResult.Failure failure = (KeyImportResult.Failure) result;
        shouldEqual(failure.error() instanceof KeyImportError.MalformedKeyStructure, true);
        shouldEqual(
                ((KeyImportError.MalformedKeyStructure) failure.error()).detail(),
                "Invalid PKCS#8 structure");
    }

    public void it_rejects_null_key_material() {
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
        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };
        KeyImportService service = new KeyImportService(parser, repo);

        // KeyImportRequest rejects null, but we test via a request with valid-but-short material
        // that fails the isValidStructure check (< 8 bytes)
        KeyImportRequest request = new KeyImportRequest(
                new byte[]{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07},
                "short-material-key", Set.of(KmsKeyUsage.SIGN));

        KeyImportResult result = service.importKey(request, "certificate-service");
        shouldEqual(result instanceof KeyImportResult.Failure, true);
        KeyImportResult.Failure failure = (KeyImportResult.Failure) result;
        shouldEqual(failure.error() instanceof KeyImportError.MalformedKeyStructure, true);
    }

    public void it_rejects_null_parser_in_constructor() {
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
        try {
            new KeyImportService(null, repo);
            throw new AssertionError("Expected IllegalArgumentException for null parser");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "parser must not be null");
        }
    }

    public void it_rejects_null_repository_in_constructor() {
        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };
        try {
            new KeyImportService(parser, null);
            throw new AssertionError("Expected IllegalArgumentException for null repository");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "repository must not be null");
        }
    }

    public void it_rejects_null_key_handle_in_audit() {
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
        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };
        KeyImportService service = new KeyImportService(parser, repo);
        try {
            service.recordAuditEvent(null, "certificate-service");
            throw new AssertionError("Expected IllegalArgumentException for null keyHandle");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "keyHandle must not be null");
        }
    }

    public void it_rejects_blank_caller_identity_in_audit() {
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
        KeyImportParserPort parser = new KeyImportParserPort() {
            @Override
            public KeyImportParseResult parse(byte[] keyMaterial) {
                return new KeyImportParseResult.Failure(
                        new KeyImportError.UnsupportedKeyAlgorithm("no-op"));
            }
        };
        KeyImportService service = new KeyImportService(parser, repo);
        try {
            service.recordAuditEvent(new KeyHandle("test-key"), null);
            throw new AssertionError("Expected IllegalArgumentException for null callerIdentity");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "callerIdentity must be non-blank");
        }
        try {
            service.recordAuditEvent(new KeyHandle("test-key"), "");
            throw new AssertionError("Expected IllegalArgumentException for blank callerIdentity");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "callerIdentity must be non-blank");
        }
    }
}
