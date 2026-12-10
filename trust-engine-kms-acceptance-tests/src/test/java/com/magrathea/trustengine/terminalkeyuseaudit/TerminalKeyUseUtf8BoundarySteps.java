package com.magrathea.trustengine.terminalkeyuseaudit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.infrastructure.kms.audit.RestrictedLocalKeyAuditOutboxAdapter;
import com.magrathea.trustengine.infrastructure.kms.audit.events.AuditOutboxDurability;
import com.magrathea.trustengine.infrastructure.kms.audit.events.FileChannelAuditOutboxDurability;
import com.magrathea.trustengine.kms.encryption.AesKeyUseAuditEvent;
import com.magrathea.trustengine.kms.encryption.InvalidAesKeyUseAuditEventException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

public final class TerminalKeyUseUtf8BoundarySteps {
    private static final String ERROR_CODE = "INVALID_AES_KEY_USE_AUDIT_EVENT";
    private static final Instant TIMESTAMP = Instant.parse("2026-07-21T10:15:30Z");
    private String callerIdentity;
    private Path directory;
    private byte[] initialBytes;
    private int initialForces;
    private AesKeyUseAuditEvent event;
    private InvalidAesKeyUseAuditEventException rejection;
    private RestrictedLocalKeyAuditOutboxAdapter audit;
    private CountingDurability durability;
    private boolean infrastructureAdmissionAttempted;

    @Given("the terminal key-use audit caller identity is exactly 512 strict UTF-8 bytes")
    public void exactCallerIdentity() {
        callerIdentity = "é".repeat(256);
    }

    @Given("^the terminal key-use audit caller identity is described as (.+) without embedding it in feature text$")
    public void invalidCallerIdentity(String description) {
        callerIdentity = switch (description) {
            case "one unpaired UTF-16 high surrogate" -> new String(new char[] {'\ud800'});
            case "one unpaired UTF-16 low surrogate" -> new String(new char[] {'\udc00'});
            case "a low surrogate followed by a high surrogate in reverse order" ->
                    new String(new char[] {'\udc00', '\ud800'});
            case "513 strict UTF-8 bytes" -> "é".repeat(256) + "a";
            default -> throw new AssertionError("Unexpected caller identity " + description);
        };
    }

    @Given("the terminal key-use audit outbox is empty")
    public void emptyOutbox() throws IOException {
        directory = Files.createTempDirectory("terminal-key-use-utf8-")
                .toAbsolutePath().normalize();
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwx------"));
        durability = new CountingDurability();
        audit = new RestrictedLocalKeyAuditOutboxAdapter(
                directory, Clock.fixed(TIMESTAMP, ZoneOffset.UTC), durability);
        initialBytes = Files.readAllBytes(audit.outboxPath());
        initialForces = durability.fileForces;
    }

    @When("KMS serializes and commits the terminal key-use event")
    public void commitEvent() {
        try {
            event = new AesKeyUseAuditEvent(
                    new KeyHandle("terminal-key-utf8"),
                    callerIdentity,
                    PolicyOperation.ENCRYPT,
                    KmsEncryptionScheme.AES_256_GCM,
                    TIMESTAMP);
        } catch (InvalidAesKeyUseAuditEventException invalidEvent) {
            rejection = invalidEvent;
            return;
        }
        infrastructureAdmissionAttempted = true;
        try {
            audit.commitKeyUse(event);
        } catch (InvalidAesKeyUseAuditEventException invalidEvent) {
            rejection = invalidEvent;
        }
    }

    @Then("one committed terminal event preserves the caller identity byte-for-byte")
    public void exactCallerIdentityWasPreserved() {
        assertNotNull(event);
        assertEquals(callerIdentity, audit.readCommittedKeyUses().getFirst().callerIdentity());
        assertEquals(512, callerIdentity.getBytes(java.nio.charset.StandardCharsets.UTF_8).length);
    }

    @Then("exactly one terminal event frame is forced")
    public void exactlyOneFrameWasForced() {
        assertEquals(initialForces + 1, durability.fileForces);
    }

    @Then("the typed error {string} is returned after infrastructure admission")
    public void invalidIdentityWasRejected(String code) {
        assertEquals(ERROR_CODE, code);
        assertTrue(infrastructureAdmissionAttempted,
                "caller identity was rejected before infrastructure UTF-8 admission");
        assertNotNull(rejection);
        assertEquals(code, rejection.code());
    }

    @Then("no terminal event frame or force is added and the empty outbox remains unchanged after reopen")
    public void invalidIdentityDidNotMutateOutbox() throws IOException {
        assertEquals(initialForces, durability.fileForces);
        assertArrayEquals(initialBytes, Files.readAllBytes(audit.outboxPath()));
        RestrictedLocalKeyAuditOutboxAdapter reopened =
                new RestrictedLocalKeyAuditOutboxAdapter(directory);
        assertTrue(reopened.readCommittedKeyUses().isEmpty());
        assertArrayEquals(initialBytes, Files.readAllBytes(reopened.outboxPath()));
    }

    @After
    public void cleanup() throws IOException {
        if (directory == null || !Files.exists(directory)) {
            return;
        }
        try (var paths = Files.walk(directory)) {
            for (Path path : paths.sorted((left, right) -> right.compareTo(left)).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }

    private static final class CountingDurability implements AuditOutboxDurability {
        private final AuditOutboxDurability delegate = new FileChannelAuditOutboxDurability();
        private int fileForces;

        @Override
        public void forceFile(FileChannel channel) throws IOException {
            delegate.forceFile(channel);
            fileForces++;
        }

        @Override
        public void forceDirectory(Path directory) throws IOException {
            delegate.forceDirectory(directory);
        }
    }
}
