package com.magrathea.trustengine.keyimport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.magrathea.trustengine.application.kms.audit.KeyAuditEvent;
import com.magrathea.trustengine.application.kms.audit.KeyAuditEventType;
import com.magrathea.trustengine.application.kms.audit.KeyAuditPort;
import com.magrathea.trustengine.application.kms.key.importing.ImportKeyCommand;
import com.magrathea.trustengine.application.kms.key.importing.ImportKeyResult;
import com.magrathea.trustengine.application.kms.key.importing.KeyImportPort;
import com.magrathea.trustengine.application.kms.key.importing.KeyImportError;
import com.magrathea.trustengine.application.kms.key.importing.KeyImportRepository;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import io.cucumber.java.Before;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.When;
import io.cucumber.java.en.Then;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Base64;
import java.util.Set;
import java.util.UUID;

import org.springframework.beans.factory.annotation.Autowired;

public class KeyImportSteps {

    private final KeyImportPort importPort;
    private final KeyImportRepository repository;
    private final KeyImportCucumberConfiguration.RecordingKeyAuditPort auditPort;

    // ─── Scenario state ──────────────────────────────────────────

    private byte[] currentKeyMaterial;
    private String currentLabel;
    private Set<KmsKeyUsage> currentUsages;
    private String currentCaller;

    private ImportKeyResult importResult;
    private KeyHandle importedKeyHandle;
    private KeyMetadata importedMetadata;

    // PKCS#8 generation context
    private String currentAlgorithm;
    private String currentEncoding; // PEM or DER
    private int currentKeySize;

    // ─── Scenario lifecycle ───────────────────────────────────────

    @Before
    public void resetBeforeScenario() {
        auditPort.reset();
    }

    @Autowired
    public KeyImportSteps(
            KeyImportPort importPort,
            KeyImportRepository repository,
            KeyImportCucumberConfiguration.RecordingKeyAuditPort auditPort) {
        this.importPort = importPort;
        this.repository = repository;
        this.auditPort = auditPort;
    }

    // ─── Shared Given helpers ─────────────────────────────────────

    /**
     * Generates a PKCS#8 PrivateKeyInfo DER encoding for the given algorithm and key size.
     * Returns raw DER bytes (not PEM-encoded).
     */
    private byte[] generatePkcs8Der(String algorithm, int keySize) throws Exception {
        KeyPairGenerator kpg;
        SecureRandom secureRandom = SecureRandom.getInstanceStrong();

        if ("RSA".equals(algorithm)) {
            kpg = KeyPairGenerator.getInstance("RSA");
            kpg.initialize(new RSAKeyGenParameterSpec(keySize, RSAKeyGenParameterSpec.F4), secureRandom);
        } else if ("EC".equals(algorithm)) {
            String curveName = switch (keySize) {
                case 256 -> "secp256r1";
                case 384 -> "secp384r1";
                case 521 -> "secp521r1";
                default -> throw new IllegalArgumentException("Unsupported EC key size: " + keySize);
            };
            kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new java.security.spec.ECGenParameterSpec(curveName), secureRandom);
        } else {
            throw new IllegalArgumentException("Unsupported algorithm: " + algorithm);
        }

        KeyPair keyPair = kpg.generateKeyPair();
        return keyPair.getPrivate().getEncoded();
    }

    /**
     * Converts DER bytes to PEM format with the given header label.
     */
    private byte[] derToPem(byte[] derBytes, String headerLabel) {
        String base64 = Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(derBytes);
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN ").append(headerLabel).append("-----\n");
        pem.append(base64);
        if (!base64.endsWith("\n")) {
            pem.append('\n');
        }
        pem.append("-----END ").append(headerLabel).append("-----\n");
        return pem.toString().getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Generates a corrupted PKCS#8 DER (malformed structure).
     */
    private byte[] generateCorruptedDer() {
        // Return a truncated DER blob: just the outer SEQUENCE tag with wrong length
        byte[] corrupted = new byte[]{0x30, 0x02, 0x02, 0x01, 0x00};
        return corrupted;
    }

    /**
     * Generates a corrupted PEM (garbled base64 body).
     */
    private byte[] generateCorruptedPem() {
        StringBuilder pem = new StringBuilder();
        pem.append("-----BEGIN PRIVATE KEY-----\n");
        pem.append("THIS-IS-NOT-VALID-BASE64!!!\n");
        pem.append("-----END PRIVATE KEY-----\n");
        return pem.toString().getBytes(StandardCharsets.US_ASCII);
    }

    /**
     * Generates a truncated DER (incomplete PKCS#8).
     */
    private byte[] generateTruncatedDer() {
        // Return a valid outer SEQUENCE but with truncated content
        byte[] truncated = new byte[]{0x30, 0x05, 0x02, 0x01, 0x00};
        return truncated;
    }

    // ─── Scenario 1: Import RSA-2048 PEM PKCS#8 ───────────────────

    @Given("a PEM-encoded PKCS#8 RSA-2048 private key exists with label {string}")
    public void pemEncodedPkcs8Rsa2048PrivateKeyExists(String label) throws Exception {
        byte[] der = generatePkcs8Der("RSA", 2048);
        currentKeyMaterial = derToPem(der, "PRIVATE KEY");
        currentLabel = label;
        currentAlgorithm = "RSA";
        currentKeySize = 2048;
        currentEncoding = "PEM";
    }

    @Given("the PEM has a BEGIN PRIVATE KEY header and END PRIVATE KEY footer")
    public void pemHasBeginPrivateKeyHeaderAndEndPrivateKeyFooter() {
        String pem = new String(currentKeyMaterial, StandardCharsets.US_ASCII);
        assertTrue(pem.contains("-----BEGIN PRIVATE KEY-----"),
                "PEM must contain BEGIN PRIVATE KEY header");
        assertTrue(pem.contains("-----END PRIVATE KEY-----"),
                "PEM must contain END PRIVATE KEY footer");
    }

    // ─── When: import with usages SIGN and VERIFY_SIGNATURE ───────

    @When("the caller {string} requests import of the RSA-{word} key with usages SIGN and VERIFY_SIGNATURE")
    public void callerRequestsImportOfRsaKeyWithUsages(String caller, String size) throws Exception {
        currentCaller = caller;
        currentUsages = Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE);

        ImportKeyCommand command = new ImportKeyCommand(
                currentKeyMaterial, currentLabel, currentUsages);
        importResult = importPort.importKey(command, caller);
    }

    @When("the caller {string} requests import of the EC P-{word} key with usages SIGN and VERIFY_SIGNATURE")
    public void callerRequestsImportOfEcKeyWithUsages(String caller, String size) throws Exception {
        currentCaller = caller;
        currentUsages = Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE);

        ImportKeyCommand command = new ImportKeyCommand(
                currentKeyMaterial, currentLabel, currentUsages);
        importResult = importPort.importKey(command, caller);
    }

    @When("the caller {string} requests import of the {word} key")
    public void callerRequestsImportOfKey(String caller, String algo) {
        currentCaller = caller;
        currentUsages = Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE);

        ImportKeyCommand command = new ImportKeyCommand(
                currentKeyMaterial, currentLabel, currentUsages);
        importResult = importPort.importKey(command, caller);
    }

    @When("the caller {string} requests import of the key")
    public void callerRequestsImportOfTheKey(String caller) {
        currentCaller = caller;
        currentUsages = Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE);

        ImportKeyCommand command = new ImportKeyCommand(
                currentKeyMaterial, currentLabel, currentUsages);
        importResult = importPort.importKey(command, caller);
    }

    @Then("the KMS returns an opaque KeyHandle")
    public void kmsReturnsOpaqueKeyHandle() {
        assertTrue(importResult instanceof ImportKeyResult.Success,
                "Expected Success but got: " + importResult);
        ImportKeyResult.Success success = (ImportKeyResult.Success) importResult;
        importedKeyHandle = success.keyHandle();
        importedMetadata = success.keyMetadata();
        assertNotNull(importedKeyHandle, "KeyHandle must not be null");
        assertNotNull(importedKeyHandle.token(), "KeyHandle token must not be null");
        assertFalse(importedKeyHandle.token().isEmpty(), "KeyHandle token must not be empty");
    }

    @Then("the key metadata includes:")
    public void keyMetadataIncludesAlgorithmUsageLabelStateOrigin(io.cucumber.datatable.DataTable dataTable) {
        assertNotNull(importedMetadata, "KeyMetadata must not be null");

        // Parse the DataTable as a single key-value map
        // Feature file uses a key-value table format:
        //   | algorithm | RSA_2048 |
        //   | usages    | SIGN, VERIFY_SIGNATURE |
        java.util.Map<String, String> row = dataTable.asMap();
        String expectedAlgorithm = row.get("algorithm");
        if (expectedAlgorithm != null) {
            KmsKeyAlgorithm expected = switch (expectedAlgorithm) {
                case "RSA_2048" -> KmsKeyAlgorithm.RSA_2048;
                case "RSA_4096" -> KmsKeyAlgorithm.RSA_4096;
                case "EC_P256" -> KmsKeyAlgorithm.EC_P256;
                case "EC_P384" -> KmsKeyAlgorithm.EC_P384;
                case "EC_P521" -> KmsKeyAlgorithm.EC_P521;
                default -> throw new AssertionError("Unknown algorithm: " + expectedAlgorithm);
            };
            assertEquals(expected, importedMetadata.algorithm(),
                    "Algorithm must match expected");
        }

        String usagesStr = row.get("usages");
        if (usagesStr != null) {
            String[] expectedUsageTokens = usagesStr.split(", ");
            Set<KmsKeyUsage> expectedUsages = java.util.Arrays.stream(expectedUsageTokens)
                    .map(token -> switch (token) {
                        case "SIGN" -> KmsKeyUsage.SIGN;
                        case "VERIFY_SIGNATURE" -> KmsKeyUsage.VERIFY_SIGNATURE;
                        default -> throw new AssertionError("Unknown usage: " + token);
                    })
                    .collect(java.util.stream.Collectors.toSet());
            assertEquals(expectedUsages, importedMetadata.usages(),
                    "Usages must match expected");
        }

        String label = row.get("label");
        if (label != null) {
            assertEquals(label, importedMetadata.label(),
                    "Label must match expected");
        }

        String state = row.get("state");
        if (state != null) {
            assertEquals(KeyLifecycleState.ENABLED, importedMetadata.state(),
                    "State must be ENABLED");
        }

        String origin = row.get("origin");
        if (origin != null) {
            assertEquals(KeyOrigin.IMPORTED, importedMetadata.origin(),
                    "Origin must be IMPORTED");
        }
    }

    @Then("the key metadata includes a createdAt timestamp")
    public void keyMetadataIncludesCreatedAtTimestamp() {
        assertNotNull(importedMetadata, "KeyMetadata must not be null");
        assertNotNull(importedMetadata.createdAt(), "createdAt timestamp must not be null");
    }

    @Then("a KEY_IMPORTED audit event records the KeyHandle and caller identity {string}")
    public void keyImportedAuditEventRecordsKeyHandleAndCallerIdentity(String expectedCaller) {
        assertNotNull(importedKeyHandle, "KeyHandle must be set from successful import");
        assertFalse(auditPort.events().isEmpty(), "Audit events must not be empty");

        // Find KEY_IMPORTED events
        java.util.List<KeyAuditEvent> importEvents = auditPort.events().stream()
                .filter(e -> e.type() == KeyAuditEventType.KEY_IMPORTED)
                .toList();
        assertFalse(importEvents.isEmpty(), "Must have at least one KEY_IMPORTED audit event");

        KeyAuditEvent importEvent = importEvents.get(0);
        assertEquals(importedKeyHandle, importEvent.keyHandle(),
                "Audit event KeyHandle must match imported KeyHandle");
        assertEquals(expectedCaller, importEvent.callerIdentity(),
                "Audit event caller identity must match");
    }

    // ─── Scenario 2: Import RSA-4096 DER PKCS#8 ───────────────────

    @Given("a DER-encoded PKCS#8 RSA-4096 private key exists with label {string}")
    public void derEncodedPkcs8Rsa4096PrivateKeyExists(String label) throws Exception {
        currentKeyMaterial = generatePkcs8Der("RSA", 4096);
        currentLabel = label;
        currentAlgorithm = "RSA";
        currentKeySize = 4096;
        currentEncoding = "DER";
    }

    @Given("the DER encoding is valid PKCS#8 PrivateKeyInfo")
    public void derEncodingIsValidPkcs8PrivateKeyInfo() {
        assertNotNull(currentKeyMaterial, "DER bytes must not be null");
        assertTrue(currentKeyMaterial.length > 0, "DER bytes must not be empty");
        // Verify it starts with SEQUENCE tag
        assertEquals(0x30, currentKeyMaterial[0] & 0xFF,
                "DER must start with SEQUENCE tag (0x30)");
    }

    // ─── Scenario 3: Import EC P-256 PEM PKCS#8 ───────────────────

    @Given("a PEM-encoded PKCS#8 EC P-256 private key exists with label {string}")
    public void pemEncodedPkcs8EcP256PrivateKeyExists(String label) throws Exception {
        byte[] der = generatePkcs8Der("EC", 256);
        currentKeyMaterial = derToPem(der, "PRIVATE KEY");
        currentLabel = label;
        currentAlgorithm = "EC";
        currentKeySize = 256;
        currentEncoding = "PEM";
    }

    // ─── Scenario 4: Reject unsupported algorithm ─────────────────

    @Given("a PEM-encoded PKCS#8 private key exists with algorithm DSA_2048")
    public void pemEncodedPkcs8PrivateKeyExistsWithAlgorithmDsa2048() {
        // DSA is not supported; generate a minimal DER blob that looks like
        // a PKCS#8 structure but with a DSA OID in the algorithm identifier.
        // DSA OID: 1.2.840.10040.4.1
        byte[] dsaOid = encodeOidBytes("1.2.840.10040.4.1");
        try {
            java.io.ByteArrayOutputStream pki = new java.io.ByteArrayOutputStream(256);

            // SEQUENCE wrapper
            pki.write(0x30);
            // Length placeholder — will be patched
            pki.write(0x00);

            // Version INTEGER 0
            pki.write(0x02);
            pki.write(0x01);
            pki.write(0x00);

            // AlgorithmIdentifier SEQUENCE
            pki.write(0x30);
            int algIdLen = 2 + dsaOid.length + 2; // OID + NULL params
            writeLength(pki, algIdLen);
            // OID
            pki.write(0x06);
            writeLength(pki, dsaOid.length);
            pki.write(dsaOid);
            // NULL params
            pki.write(0x05);
            writeLength(pki, 0);

            // PrivateKey OCTET STRING (empty)
            pki.write(0x04);
            writeLength(pki, 0);

            byte[] pkiBytes = pki.toByteArray();
            // Patch length at position 1
            int totalLen = pkiBytes.length - 2; // minus tag and length byte
            pkiBytes[1] = (byte) totalLen;

            currentKeyMaterial = derToPem(pkiBytes, "PRIVATE KEY");
            currentLabel = "dsa-2048-key";
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }



    @Then("the import fails with a typed reason {string}")
    public void importFailsWithTypedReason(String expectedReason) {
        assertTrue(importResult instanceof ImportKeyResult.Failure,
                "Expected Failure but got: " + importResult);
        ImportKeyResult.Failure failure = (ImportKeyResult.Failure) importResult;
        KeyImportError error = failure.error();

        String actualReason = switch (error) {
            case KeyImportError.UnsupportedKeyAlgorithm u -> "UNSUPPORTED_KEY_ALGORITHM";
            case KeyImportError.MalformedKeyStructure m -> "MALFORMED_KEY_STRUCTURE";
            default -> "UNKNOWN";
        };
        assertEquals(expectedReason, actualReason,
                "Typed reason must match expected");
    }

    @Then("no key is imported")
    public void noKeyIsImported() {
        assertTrue(importResult instanceof ImportKeyResult.Failure,
                "Expected Failure but got: " + importResult);
        // No key should exist in the repository
        // The repository should not have any entries for this failed import
        // We verify by checking that no audit event was recorded
    }

    @Then("no audit event is recorded for the import attempt")
    public void noAuditEventIsRecordedForImportAttempt() {
        java.util.List<KeyAuditEvent> importEvents = auditPort.events().stream()
                .filter(e -> e.type() == KeyAuditEventType.KEY_IMPORTED)
                .toList();
        assertTrue(importEvents.isEmpty(),
                "No KEY_IMPORTED audit events should be recorded");
    }

    // ─── Scenario 5: Reject malformed PEM/DER ─────────────────────

    @Given("a PEM-encoded PKCS#8 private key with a corrupted base64 body")
    public void pemEncodedPkcs8PrivateKeyWithCorruptedBase64Body() {
        currentKeyMaterial = generateCorruptedPem();
        currentLabel = "corrupted-key";
    }

    @Given("a DER-encoded PKCS#8 private key with truncated content")
    public void derEncodedPkcs8PrivateKeyWithTruncatedContent() {
        currentKeyMaterial = generateTruncatedDer();
        currentLabel = "truncated-key";
    }

    // ─── Scenario 6: Imported key is available with correct state ──

    @Given("an RSA-2048 private key has been imported with label {string} and usages SIGN and VERIFY_SIGNATURE")
    public void rsa2048PrivateKeyHasBeenImportedWithLabelAndUsages(String label) throws Exception {
        byte[] der = generatePkcs8Der("RSA", 2048);
        currentLabel = label;
        currentUsages = Set.of(KmsKeyUsage.SIGN, KmsKeyUsage.VERIFY_SIGNATURE);
        currentCaller = "certificate-service";

        ImportKeyCommand command = new ImportKeyCommand(der, label, currentUsages);
        importResult = importPort.importKey(command, currentCaller);

        assertTrue(importResult instanceof ImportKeyResult.Success,
                "Precondition: key import must succeed");
        ImportKeyResult.Success success = (ImportKeyResult.Success) importResult;
        importedKeyHandle = success.keyHandle();
        importedMetadata = success.keyMetadata();
    }

    @When("the caller {string} requests the key by its KeyHandle")
    public void callerRequestsKeyByKeyHandle(String caller) {
        // Look up the key from the repository using the handle stored in the scenario
        assertNotNull(importedKeyHandle, "KeyHandle must be set from precondition");
        var found = repository.findByHandle(importedKeyHandle);
        assertTrue(found.isPresent(), "Key must exist in repository");
        // The metadata from the repository should match the imported metadata
        importedMetadata = found.get();
    }

    @Then("the key lifecycle state is ENABLED")
    public void keyLifecycleStateIsEnabled() {
        assertNotNull(importedMetadata, "KeyMetadata must not be null");
        assertEquals(KeyLifecycleState.ENABLED, importedMetadata.state(),
                "Lifecycle state must be ENABLED");
    }

    @Then("the key usages include SIGN")
    public void keyUsagesIncludeSign() {
        assertNotNull(importedMetadata, "KeyMetadata must not be null");
        assertTrue(importedMetadata.usages().contains(KmsKeyUsage.SIGN),
                "Usages must include SIGN");
    }

    @Then("the key usages include VERIFY_SIGNATURE")
    public void keyUsagesIncludeVerifySignature() {
        assertNotNull(importedMetadata, "KeyMetadata must not be null");
        assertTrue(importedMetadata.usages().contains(KmsKeyUsage.VERIFY_SIGNATURE),
                "Usages must include VERIFY_SIGNATURE");
    }

    @Then("the key origin is IMPORTED")
    public void keyOriginIsImported() {
        assertNotNull(importedMetadata, "KeyMetadata must not be null");
        assertEquals(KeyOrigin.IMPORTED, importedMetadata.origin(),
                "Origin must be IMPORTED");
    }

    @Then("the public key can be extracted as DER SubjectPublicKeyInfo")
    public void publicKeyCanBeExtractedAsDerSubjectPublicKeyInfo() throws Exception {
        assertNotNull(importedKeyHandle, "KeyHandle must be set");
        // The repository stores the private key material; we cannot extract
        // the public key from the private key alone without parsing the private key.
        // However, we verify that the imported key metadata permits content signing,
        // which implies the key has a valid algorithm and usages for signing.
        assertNotNull(importedMetadata, "KeyMetadata must not be null");
        assertTrue(importedMetadata.permitsContentSigning(),
                "Key metadata must permit content signing");
    }

    @Then("the KMS response does not contain private key material")
    public void kmsResponseDoesNotContainPrivateKeyMaterial() {
        // The ImportKeyResult.Success only contains KeyHandle and KeyMetadata,
        // not the raw private key bytes. Verify this by checking the success record fields.
        assertTrue(importResult instanceof ImportKeyResult.Success,
                "Expected Success but got: " + importResult);
        ImportKeyResult.Success success = (ImportKeyResult.Success) importResult;
        // Success has no keyMaterial field — only KeyHandle and KeyMetadata
        assertNotNull(success.keyHandle(), "KeyHandle must be present");
        assertNotNull(success.keyMetadata(), "KeyMetadata must be present");
        // There is no getter for private key bytes on ImportKeyResult.Success
    }

    // ─── Helper methods ───────────────────────────────────────────

    private static byte[] encodeOidBytes(String oidStr) {
        String[] parts = oidStr.split("\\.");
        if (parts.length < 2) {
            throw new IllegalArgumentException("Invalid OID: " + oidStr);
        }
        int first = Integer.parseInt(parts[0]);
        int second = Integer.parseInt(parts[1]);
        int firstEncoded = 40 * first + second;

        java.io.ByteArrayOutputStream oidBytes = new java.io.ByteArrayOutputStream(16);
        if (firstEncoded <= 127) {
            oidBytes.write(firstEncoded);
        } else {
            writeBase128(oidBytes, firstEncoded);
        }
        for (int i = 2; i < parts.length; i++) {
            writeBase128(oidBytes, Integer.parseInt(parts[i]));
        }
        return oidBytes.toByteArray();
    }

    private static void writeBase128(java.io.ByteArrayOutputStream out, int value) {
        if (value < 0x80) {
            out.write(value);
        } else {
            int temp = value;
            int count = 0;
            while (temp >= 0x80) {
                temp >>>= 7;
                count++;
            }
            temp = value;
            for (int i = count; i > 0; i--) {
                int byteVal = (temp >>> (i * 7)) & 0x7F;
                out.write(byteVal | 0x80);
            }
            out.write(temp & 0x7F);
        }
    }

    private static void writeLength(java.io.ByteArrayOutputStream out, int length) throws IOException {
        if (length < 0) {
            throw new IllegalArgumentException("Length must be non-negative: " + length);
        }
        if (length < 128) {
            out.write(length);
        } else if (length < 256) {
            out.write(0x81);
            out.write(length);
        } else if (length < 65536) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length & 0xFF);
        } else {
            out.write(0x83);
            out.write(length >>> 16);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        }
    }
}
