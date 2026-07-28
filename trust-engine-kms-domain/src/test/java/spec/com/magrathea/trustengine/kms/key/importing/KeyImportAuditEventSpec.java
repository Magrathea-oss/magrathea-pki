package spec.com.magrathea.trustengine.kms.key.importing;

import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.importing.KeyImportAuditEvent;

import java.time.Instant;

public class KeyImportAuditEventSpec extends KeyImportAuditEventSpecSupport {
    public void it_is_a_record_capturing_key_import_audit_information() {
        shouldBeARecord();

        KeyHandle keyHandle = new KeyHandle("import-key-001");
        String callerIdentity = "certificate-service";
        Instant timestamp = Instant.parse("2026-07-29T00:00:00Z");

        KeyImportAuditEvent event = new KeyImportAuditEvent(keyHandle, callerIdentity, timestamp);

        shouldEqual(event.keyHandle(), keyHandle);
        shouldEqual(event.callerIdentity(), callerIdentity);
        shouldEqual(event.timestamp(), timestamp);
    }

    public void it_rejects_null_key_handle() {
        try {
            new KeyImportAuditEvent(null, "certificate-service", Instant.now());
            throw new AssertionError("Expected rejection for null keyHandle");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "keyHandle must not be null");
        }
    }

    public void it_rejects_null_or_blank_caller_identity() {
        try {
            new KeyImportAuditEvent(new KeyHandle("test"), null, Instant.now());
            throw new AssertionError("Expected rejection for null callerIdentity");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "callerIdentity must be non-blank");
        }

        try {
            new KeyImportAuditEvent(new KeyHandle("test"), "  ", Instant.now());
            throw new AssertionError("Expected rejection for blank callerIdentity");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "callerIdentity must be non-blank");
        }
    }

    public void it_rejects_null_timestamp() {
        try {
            new KeyImportAuditEvent(new KeyHandle("test"), "certificate-service", null);
            throw new AssertionError("Expected rejection for null timestamp");
        } catch (IllegalArgumentException expected) {
            shouldEqual(expected.getMessage(), "timestamp must not be null");
        }
    }
}
