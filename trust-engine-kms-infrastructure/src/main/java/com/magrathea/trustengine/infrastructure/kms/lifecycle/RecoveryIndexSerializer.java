package com.magrathea.trustengine.infrastructure.kms.lifecycle;

import com.magrathea.trustengine.application.kms.custody.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.custody.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.application.kms.destruction.KeyMaterialDestructionReceipt;
import com.magrathea.trustengine.application.kms.destruction.KeyDestructionTombstone;
import com.magrathea.trustengine.infrastructure.kms.custody.PlaintextCustodyConfigurationFailure;
import com.magrathea.trustengine.infrastructure.kms.lifecycle.generation.PlainFileKeyStoreConfiguration;
import com.magrathea.trustengine.kms.key.DestructionOperationId;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import com.magrathea.trustengine.infrastructure.kms.signing.JcaPostQuantumKeyProvider;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Serialization and deserialization of custody recovery index frames.
 * <p>
 * Handles three wire formats: legacy (schema version 1), destruction-aware (schema version 2),
 * and typed-material (schema version 3). All frames are SHA-256 checksummed.
 */
final class RecoveryIndexSerializer {
    // @TODO: replace with proper FORMAT parser/encoder
    static final int MAGIC = 0x4d4b5249; // MKRI
    static final short LEGACY_SCHEMA_VERSION = 1;
    static final short DESTRUCTION_SCHEMA_VERSION = 2;
    static final short TYPED_MATERIAL_SCHEMA_VERSION = 3;
    static final byte LIVE_OR_METADATA_RECORD = 0;
    static final byte DESTROYING_RECORD = 1;
    static final byte TOMBSTONE_RECORD = 2;
    static final int CHECKSUM_BYTES = 32;
    static final int MAX_HANDLE_BYTES = 255;
    static final int MAX_LABEL_BYTES = 4096;
    static final int MAX_TOKEN_BYTES = 64;
    static final int MAX_SPKI_BYTES = 8192;
    static final String PRIVATE_KEY_DIGEST_TAG = "SHA-256";
    static final String TYPED_MATERIAL_DIGEST_TAG = "SHA-256";
    static final String ASYMMETRIC_PKCS8_TOKEN = "ASYMMETRIC_PKCS8";
    static final String RAW_AES_256_TOKEN = "RAW_AES_256";
    static final byte[] CORRESPONDENCE_CHALLENGE =
            strictAsciiConstant("magrathea-restricted-custody-recovery-v1");
    static final Pattern SAFE_HANDLE = Pattern.compile("[A-Za-z0-9_-]{1,255}");
    static final int MAX_FRAME_BYTES = 64 * 1024;
    static final long MAX_JOURNAL_BYTES = 16L * 1024L * 1024L;
    static final long MAX_PRIVATE_KEY_BYTES = 16 * 1024L;

    private final boolean rawSecretMaterialAcknowledged;

    RecoveryIndexSerializer(boolean rawSecretMaterialAcknowledged) {
        this.rawSecretMaterialAcknowledged = rawSecretMaterialAcknowledged;
    }

    /**
     * Decodes a single frame from the stored wire format and returns the parsed entry.
     */
    RecoveryIndexEntry decodeAndValidateFrame(byte[] storedFrame, long expectedSequence)
            throws IOException {
        int checksumOffset = storedFrame.length - CHECKSUM_BYTES;
        byte[] expectedChecksum = sha256(Arrays.copyOf(storedFrame, checksumOffset));
        byte[] actualChecksum = Arrays.copyOfRange(storedFrame, checksumOffset, storedFrame.length);
        if (!MessageDigest.isEqual(expectedChecksum, actualChecksum)) {
            throw new IOException("Custody recovery record checksum mismatch");
        }
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(
                storedFrame, Integer.BYTES, checksumOffset - Integer.BYTES))) {
            if (input.readInt() != MAGIC) {
                throw new IOException("Unsupported custody recovery format magic");
            }
            short schemaVersion = input.readShort();
            if (schemaVersion != LEGACY_SCHEMA_VERSION
                    && schemaVersion != DESTRUCTION_SCHEMA_VERSION
                    && schemaVersion != TYPED_MATERIAL_SCHEMA_VERSION) {
                throw new IOException("Unsupported custody recovery schema version");
            }
            long sequence = input.readLong();
            if (sequence != expectedSequence) {
                throw new IOException("Nonconsecutive custody recovery commit sequence");
            }
            byte recordType = schemaVersion == LEGACY_SCHEMA_VERSION
                    ? LIVE_OR_METADATA_RECORD
                    : input.readByte();
            MaterialKind materialKind = schemaVersion == TYPED_MATERIAL_SCHEMA_VERSION
                    ? MaterialKind.fromExactAsciiToken(readAsciiString(
                            input, MAX_TOKEN_BYTES, "material kind"))
                    : MaterialKind.ASYMMETRIC_PKCS8;
            if (materialKind == MaterialKind.RAW_AES_256 && !rawSecretMaterialAcknowledged) {
                throw PlaintextCustodyConfigurationFailure.missingAcknowledgement(
                        PlainFileKeyStoreConfiguration
                                .PRIVATE_AND_SECRET_ACKNOWLEDGEMENT_CONFIGURATION_KEY);
            }
            String handleToken = readString(input, MAX_HANDLE_BYTES, "handle");
            if (!SAFE_HANDLE.matcher(handleToken).matches()) {
                throw new IOException("Unsafe custody recovery handle encoding");
            }
            KmsKeyAlgorithm algorithm = KmsKeyAlgorithm.findByWireToken(
                            readString(input, MAX_TOKEN_BYTES, "algorithm"))
                    .orElseThrow(() -> new IOException("Unsupported custody recovery algorithm"));
            if (JcaPostQuantumKeyProvider.supports(algorithm) && schemaVersion != TYPED_MATERIAL_SCHEMA_VERSION) {
                throw new IOException("Post-quantum keys require a typed custody recovery record");
            }
            int usageCount = input.readInt();
            if (usageCount <= 0 || usageCount > KmsKeyUsage.values().length) {
                throw new IOException("Invalid custody recovery usage count");
            }
            List<KmsKeyUsage> orderedUsages = new ArrayList<>();
            String priorUsage = null;
            for (int index = 0; index < usageCount; index++) {
                String usageToken = readString(input, MAX_TOKEN_BYTES, "usage");
                if (priorUsage != null && priorUsage.compareTo(usageToken) >= 0) {
                    throw new IOException("Custody recovery usages are not canonically ordered");
                }
                orderedUsages.add(KmsKeyUsage.findByWireToken(usageToken)
                        .orElseThrow(() -> new IOException("Unsupported custody recovery usage")));
                priorUsage = usageToken;
            }
            String label = readString(input, MAX_LABEL_BYTES, "label");
            KeyLifecycleState state = KeyLifecycleState.findByWireToken(
                            readString(input, MAX_TOKEN_BYTES, "state"))
                    .orElseThrow(() -> new IOException("Unsupported custody recovery lifecycle state"));
            KeyOrigin origin = KeyOrigin.findByWireToken(readString(input, MAX_TOKEN_BYTES, "origin"))
                    .orElseThrow(() -> new IOException("Unsupported custody recovery key origin"));
            Instant createdAt = readInstant(input, "creation");
            byte[] spki = readBytes(input, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            String digestTag = readString(input, MAX_TOKEN_BYTES, "private-key digest tag");
            byte[] materialDigest = readBytes(input, CHECKSUM_BYTES, "private-key digest");
            KeyHandle handle = new KeyHandle(handleToken);
            KeyMetadata metadata = new KeyMetadata(
                    algorithm, Set.copyOf(orderedUsages), label, state, origin, createdAt);
            RecoveredCustodiedKey recovered = new RecoveredCustodiedKey(handle, spki, metadata);

            if (schemaVersion == LEGACY_SCHEMA_VERSION) {
                if (state == KeyLifecycleState.DESTROYING || state == KeyLifecycleState.DESTROYED) {
                    throw new IOException("Legacy recovery records cannot represent terminal destruction");
                }
                if (!PRIVATE_KEY_DIGEST_TAG.equals(digestTag)
                        || materialDigest.length != CHECKSUM_BYTES
                        || input.available() != 0) {
                    throw new IOException("Malformed legacy custody recovery record payload");
                }
                return RecoveryIndexEntry.live(
                        sequence,
                        recovered,
                        materialDigest,
                        materialKind,
                        new byte[0],
                        0L,
                        LEGACY_SCHEMA_VERSION);
            }

            byte[] nonceFixedField = new byte[0];
            long initialNextCounter = 0L;
            if (schemaVersion == TYPED_MATERIAL_SCHEMA_VERSION) {
                int nonceFixedFieldLength = input.readInt();
                if (nonceFixedFieldLength < 0 || nonceFixedFieldLength > 8) {
                    throw new IOException("Typed custody nonce fixedField length is invalid");
                }
                nonceFixedField = input.readNBytes(nonceFixedFieldLength);
                if (nonceFixedField.length != nonceFixedFieldLength) {
                    throw new EOFException("Truncated typed custody nonce fixedField");
                }
                initialNextCounter = input.readLong();
                if (recordType == LIVE_OR_METADATA_RECORD) {
                    if (!TYPED_MATERIAL_DIGEST_TAG.equals(digestTag)
                            || materialDigest.length != CHECKSUM_BYTES
                            || input.available() != 0) {
                        throw new IOException("Malformed schema-3 typed custody recovery record");
                    }
                    validateTypedRecordShape(
                            materialKind,
                            algorithm,
                            spki,
                            nonceFixedField,
                            initialNextCounter);
                    RecoveredCustodiedKey typedRecovered = materialKind == MaterialKind.RAW_AES_256
                            ? new RecoveredCustodiedKey(
                                    handle,
                                    spki,
                                    metadata,
                                    Optional.of(new RecoveredSecretCustodyContext(
                                            new NonceFixedField(
                                                    ByteBuffer.wrap(nonceFixedField).getLong()),
                                            initialNextCounter)))
                            : recovered;
                    return RecoveryIndexEntry.live(
                            sequence,
                            typedRecovered,
                            materialDigest,
                            materialKind,
                            nonceFixedField,
                            initialNextCounter,
                            TYPED_MATERIAL_SCHEMA_VERSION);
                }
                if (recordType == DESTROYING_RECORD) {
                    if (state != KeyLifecycleState.DESTROYING
                            || !TYPED_MATERIAL_DIGEST_TAG.equals(digestTag)
                            || materialDigest.length != CHECKSUM_BYTES) {
                        throw new IOException("Malformed schema-3 DESTROYING recovery record");
                    }
                    validateTypedRecordShape(
                            materialKind,
                            algorithm,
                            spki,
                            nonceFixedField,
                            initialNextCounter);
                    if (materialKind == MaterialKind.RAW_AES_256) {
                        recovered = new RecoveredCustodiedKey(
                                handle,
                                spki,
                                metadata,
                                Optional.of(new RecoveredSecretCustodyContext(
                                        new NonceFixedField(
                                                ByteBuffer.wrap(nonceFixedField).getLong()),
                                        initialNextCounter)));
                    }
                } else if (recordType == TOMBSTONE_RECORD) {
                    validateTypedTombstoneShape(
                            materialKind,
                            algorithm,
                            state,
                            spki,
                            digestTag,
                            materialDigest,
                            nonceFixedField,
                            initialNextCounter);
                } else {
                    throw new IOException("Unknown schema-3 custody record type");
                }
            }

            String operationToken = readString(
                    input, MAX_HANDLE_BYTES, "destruction operation identity");
            String callerIdentity = readString(input, MAX_LABEL_BYTES, "destruction caller identity");
            if (operationToken.isBlank() || callerIdentity.isBlank()) {
                throw new IOException("Destruction operation and caller identities must not be blank");
            }
            DestructionOperationId operationId = new DestructionOperationId(operationToken);
            Instant requestedAt = readInstant(input, "destruction request");
            KeyLifecycleState priorState = KeyLifecycleState.findByWireToken(
                            readString(input, MAX_TOKEN_BYTES, "prior lifecycle state"))
                    .orElseThrow(() -> new IOException("Unsupported prior lifecycle state"));
            if (recordType == DESTROYING_RECORD) {
                if (state != KeyLifecycleState.DESTROYING
                        || !PRIVATE_KEY_DIGEST_TAG.equals(digestTag)
                        || materialDigest.length != CHECKSUM_BYTES
                        || input.available() != 0) {
                    throw new IOException("Malformed DESTROYING recovery record payload");
                }
                return RecoveryIndexEntry.intent(
                        sequence,
                        recovered,
                        materialDigest,
                        materialKind,
                        nonceFixedField,
                        initialNextCounter,
                        schemaVersion,
                        operationId,
                        callerIdentity,
                        requestedAt,
                        priorState);
            }
            if (recordType != TOMBSTONE_RECORD
                    || state != KeyLifecycleState.DESTROYED
                    || !digestTag.isEmpty()
                    || materialDigest.length != 0
                    || spki.length != 0) {
                throw new IOException("Malformed DESTROYED tombstone payload");
            }
            Instant completedAt = readInstant(input, "destruction completion");
            String providerIdentity = readString(input, MAX_LABEL_BYTES, "custody provider identity");
            String assuranceScope = readString(input, MAX_LABEL_BYTES, "destruction assurance scope");
            if (providerIdentity.isBlank() || assuranceScope.isBlank()) {
                throw new IOException("Tombstone provider identity and assurance scope must not be blank");
            }
            if (input.available() != 0) {
                throw new IOException("Tombstone contains unexpected trailing payload");
            }
            return RecoveryIndexEntry.tombstone(
                    sequence,
                    new KeyDestructionTombstone(
                            handle,
                            operationId,
                            callerIdentity,
                            requestedAt,
                            completedAt,
                            priorState,
                            metadata,
                            providerIdentity,
                            assuranceScope),
                    materialKind,
                    schemaVersion);
        } catch (EOFException truncated) {
            throw new IOException("Malformed complete custody recovery record", truncated);
        } catch (IllegalArgumentException invalidRecord) {
            throw new IOException("Invalid custody recovery record value", invalidRecord);
        }
    }

    /**
     * Encodes a legacy (schema-1) frame for live key material.
     */
    byte[] encodeFrame(
            long sequence,
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] privateKeyDigest) throws IOException {
        if (!SAFE_HANDLE.matcher(handle.token()).matches()) {
            throw new IOException("Unsafe custody handle cannot be committed");
        }
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(MAGIC);
            body.writeShort(LEGACY_SCHEMA_VERSION);
            body.writeLong(sequence);
            writeString(body, handle.token(), MAX_HANDLE_BYTES, "handle");
            writeString(body, metadata.algorithm().wireToken(), MAX_TOKEN_BYTES, "algorithm");
            List<KmsKeyUsage> usages = metadata.usages().stream()
                    .sorted(Comparator.comparing(KmsKeyUsage::wireToken))
                    .toList();
            if (usages.isEmpty()) {
                throw new IOException("At least one custody usage is required");
            }
            body.writeInt(usages.size());
            for (KmsKeyUsage usage : usages) {
                writeString(body, usage.wireToken(), MAX_TOKEN_BYTES, "usage");
            }
            writeString(body, metadata.label(), MAX_LABEL_BYTES, "label");
            writeString(body, metadata.state().wireToken(), MAX_TOKEN_BYTES, "state");
            writeString(body, metadata.origin().wireToken(), MAX_TOKEN_BYTES, "origin");
            body.writeLong(metadata.createdAt().getEpochSecond());
            body.writeInt(metadata.createdAt().getNano());
            writeBytes(body, subjectPublicKeyInfo, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            writeString(body, PRIVATE_KEY_DIGEST_TAG, MAX_TOKEN_BYTES, "private-key digest tag");
            writeBytes(body, privateKeyDigest, CHECKSUM_BYTES, "private-key digest");
        }
        int frameLength = bodyBytes.size() + CHECKSUM_BYTES;
        if (frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Custody recovery frame size limit exceeded");
        }
        ByteArrayOutputStream framed = new ByteArrayOutputStream(Integer.BYTES + frameLength);
        try (DataOutputStream output = new DataOutputStream(framed)) {
            output.writeInt(frameLength);
            output.write(bodyBytes.toByteArray());
            output.write(sha256(framed.toByteArray()));
        }
        return framed.toByteArray();
    }

    /**
     * Encodes a schema-3 typed-material frame for live, destroying, or tombstone records.
     */
    byte[] encodeTypedMaterialFrame(
            long sequence,
            byte recordType,
            KeyHandle handle,
            KeyMetadata metadata,
            MaterialKind materialKind,
            byte[] subjectPublicKeyInfo,
            byte[] materialDigest,
            byte[] nonceFixedField,
            long initialNextCounter,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState,
            Instant completedAt,
            KeyMaterialDestructionReceipt receipt) throws IOException {
        if (!SAFE_HANDLE.matcher(handle.token()).matches()) {
            throw new IOException("Unsafe custody handle cannot be committed");
        }
        if (recordType == LIVE_OR_METADATA_RECORD || recordType == DESTROYING_RECORD) {
            validateTypedRecordShape(
                    materialKind,
                    metadata.algorithm(),
                    subjectPublicKeyInfo,
                    nonceFixedField,
                    initialNextCounter);
        } else if (recordType == TOMBSTONE_RECORD) {
            validateTypedTombstoneShape(
                    materialKind,
                    metadata.algorithm(),
                    metadata.state(),
                    subjectPublicKeyInfo,
                    "",
                    materialDigest,
                    nonceFixedField,
                    initialNextCounter);
        } else {
            throw new IOException("Unsupported schema-3 custody record type");
        }
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(MAGIC);
            body.writeShort(TYPED_MATERIAL_SCHEMA_VERSION);
            body.writeLong(sequence);
            body.writeByte(recordType);
            writeAsciiString(body, materialKind.token(), MAX_TOKEN_BYTES, "material kind");
            writeString(body, handle.token(), MAX_HANDLE_BYTES, "handle");
            writeString(body, metadata.algorithm().wireToken(), MAX_TOKEN_BYTES, "algorithm");
            List<KmsKeyUsage> usages = metadata.usages().stream()
                    .sorted(Comparator.comparing(KmsKeyUsage::wireToken))
                    .toList();
            if (usages.isEmpty()) {
                throw new IOException("At least one custody usage is required");
            }
            body.writeInt(usages.size());
            for (KmsKeyUsage usage : usages) {
                writeString(body, usage.wireToken(), MAX_TOKEN_BYTES, "usage");
            }
            writeString(body, metadata.label(), MAX_LABEL_BYTES, "label");
            writeString(body, metadata.state().wireToken(), MAX_TOKEN_BYTES, "state");
            writeString(body, metadata.origin().wireToken(), MAX_TOKEN_BYTES, "origin");
            writeInstant(body, metadata.createdAt());
            writeBytes(body, subjectPublicKeyInfo, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            writeString(
                    body,
                    recordType == TOMBSTONE_RECORD ? "" : TYPED_MATERIAL_DIGEST_TAG,
                    MAX_TOKEN_BYTES,
                    "material digest tag");
            writeBytes(body, materialDigest, CHECKSUM_BYTES, "material digest");
            body.writeInt(nonceFixedField.length);
            body.write(nonceFixedField);
            body.writeLong(initialNextCounter);
            if (recordType != LIVE_OR_METADATA_RECORD) {
                writeString(body, operationId.token(), MAX_HANDLE_BYTES, "destruction operation identity");
                writeString(body, callerIdentity, MAX_LABEL_BYTES, "destruction caller identity");
                writeInstant(body, requestedAt);
                writeString(body, priorState.wireToken(), MAX_TOKEN_BYTES, "prior lifecycle state");
            }
            if (recordType == TOMBSTONE_RECORD) {
                writeInstant(body, completedAt);
                writeString(body, receipt.providerIdentity(), MAX_LABEL_BYTES, "custody provider identity");
                writeString(body, receipt.assuranceScope(), MAX_LABEL_BYTES, "destruction assurance scope");
            }
        }
        int frameLength = bodyBytes.size() + CHECKSUM_BYTES;
        if (frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Custody typed-material recovery frame size limit exceeded");
        }
        ByteArrayOutputStream framed = new ByteArrayOutputStream(Integer.BYTES + frameLength);
        try (DataOutputStream output = new DataOutputStream(framed)) {
            output.writeInt(frameLength);
            output.write(bodyBytes.toByteArray());
            output.write(sha256(framed.toByteArray()));
        }
        return framed.toByteArray();
    }

    /**
     * Encodes a destruction-aware (schema-2) frame for destroying or tombstone records.
     */
    byte[] encodeDestructionFrame(
            long sequence,
            byte recordType,
            KeyHandle handle,
            KeyMetadata metadata,
            byte[] subjectPublicKeyInfo,
            byte[] privateKeyDigest,
            DestructionOperationId operationId,
            String callerIdentity,
            Instant requestedAt,
            KeyLifecycleState priorState,
            Instant completedAt,
            String providerIdentity,
            String assuranceScope) throws IOException {
        if (!SAFE_HANDLE.matcher(handle.token()).matches()) {
            throw new IOException("Unsafe custody handle cannot be committed");
        }
        if (recordType != DESTROYING_RECORD && recordType != TOMBSTONE_RECORD) {
            throw new IOException("Unsupported destruction recovery record type");
        }
        ByteArrayOutputStream bodyBytes = new ByteArrayOutputStream();
        try (DataOutputStream body = new DataOutputStream(bodyBytes)) {
            body.writeInt(MAGIC);
            body.writeShort(DESTRUCTION_SCHEMA_VERSION);
            body.writeLong(sequence);
            body.writeByte(recordType);
            writeString(body, handle.token(), MAX_HANDLE_BYTES, "handle");
            writeString(body, metadata.algorithm().wireToken(), MAX_TOKEN_BYTES, "algorithm");
            List<KmsKeyUsage> usages = metadata.usages().stream()
                    .sorted(Comparator.comparing(KmsKeyUsage::wireToken))
                    .toList();
            body.writeInt(usages.size());
            for (KmsKeyUsage usage : usages) {
                writeString(body, usage.wireToken(), MAX_TOKEN_BYTES, "usage");
            }
            writeString(body, metadata.label(), MAX_LABEL_BYTES, "label");
            writeString(body, metadata.state().wireToken(), MAX_TOKEN_BYTES, "state");
            writeString(body, metadata.origin().wireToken(), MAX_TOKEN_BYTES, "origin");
            writeInstant(body, metadata.createdAt());
            writeBytes(body, subjectPublicKeyInfo, MAX_SPKI_BYTES, "SubjectPublicKeyInfo");
            writeString(
                    body,
                    recordType == TOMBSTONE_RECORD ? "" : PRIVATE_KEY_DIGEST_TAG,
                    MAX_TOKEN_BYTES,
                    "private-key digest tag");
            writeBytes(body, privateKeyDigest, CHECKSUM_BYTES, "private-key digest");
            writeString(body, operationId.token(), MAX_HANDLE_BYTES, "destruction operation identity");
            writeString(body, callerIdentity, MAX_LABEL_BYTES, "destruction caller identity");
            writeInstant(body, requestedAt);
            writeString(body, priorState.wireToken(), MAX_TOKEN_BYTES, "prior lifecycle state");
            if (recordType == TOMBSTONE_RECORD) {
                writeInstant(body, Objects.requireNonNull(completedAt, "completedAt"));
                writeString(body, providerIdentity, MAX_LABEL_BYTES, "custody provider identity");
                writeString(body, assuranceScope, MAX_LABEL_BYTES, "destruction assurance scope");
            }
        }
        int frameLength = bodyBytes.size() + CHECKSUM_BYTES;
        if (frameLength > MAX_FRAME_BYTES) {
            throw new IOException("Custody destruction recovery frame size limit exceeded");
        }
        ByteArrayOutputStream framed = new ByteArrayOutputStream(Integer.BYTES + frameLength);
        try (DataOutputStream output = new DataOutputStream(framed)) {
            output.writeInt(frameLength);
            output.write(bodyBytes.toByteArray());
            output.write(sha256(framed.toByteArray()));
        }
        return framed.toByteArray();
    }

    // --- Wire-primitive helpers ---

    void writeString(DataOutputStream output, String value, int maximumBytes, String role)
            throws IOException {
        Objects.requireNonNull(value, role);
        writeBytes(
                output,
                strictEncode(value, StandardCharsets.UTF_8, role),
                maximumBytes,
                role);
    }

    void writeAsciiString(DataOutputStream output, String value, int maximumBytes, String role)
            throws IOException {
        byte[] ascii = strictEncode(value, StandardCharsets.US_ASCII, role);
        writeBytes(output, ascii, maximumBytes, role);
    }

    private static byte[] strictEncode(String value, Charset charset, String role)
            throws IOException {
        try {
            ByteBuffer encoded = charset.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
            byte[] bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            return bytes;
        } catch (CharacterCodingException invalidText) {
            String message = charset.equals(StandardCharsets.US_ASCII)
                    ? "Custody recovery " + role + " is not strict ASCII"
                    : "Invalid UTF-8 in custody recovery " + role;
            throw new IOException(message, invalidText);
        }
    }

    private static byte[] strictAsciiConstant(String value) {
        try {
            return strictEncode(value, StandardCharsets.US_ASCII, "format constant");
        } catch (IOException invalidConstant) {
            throw new ExceptionInInitializerError(invalidConstant);
        }
    }

    String readAsciiString(DataInputStream input, int maximumBytes, String role) throws IOException {
        byte[] value = readBytes(input, maximumBytes, role);
        for (byte character : value) {
            if ((character & 0x80) != 0) {
                throw new IOException("Custody recovery " + role + " is not strict ASCII");
            }
        }
        return new String(value, StandardCharsets.US_ASCII);
    }

    String readString(DataInputStream input, int maximumBytes, String role) throws IOException {
        byte[] value = readBytes(input, maximumBytes, role);
        try {
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(value))
                    .toString();
        } catch (CharacterCodingException invalidUtf8) {
            throw new IOException("Invalid UTF-8 in custody recovery " + role, invalidUtf8);
        }
    }

    void writeBytes(DataOutputStream output, byte[] value, int maximumBytes, String role)
            throws IOException {
        Objects.requireNonNull(value, role);
        if (value.length > maximumBytes) {
            throw new IOException("Custody recovery " + role + " exceeds bounded size");
        }
        output.writeInt(value.length);
        output.write(value);
    }

    byte[] readBytes(DataInputStream input, int maximumBytes, String role) throws IOException {
        int length = input.readInt();
        if (length < 0 || length > maximumBytes) {
            throw new IOException("Custody recovery " + role + " has out-of-bounds length");
        }
        byte[] value = input.readNBytes(length);
        if (value.length != length) {
            throw new EOFException("Truncated custody recovery " + role);
        }
        return value;
    }

    void writeInstant(DataOutputStream output, Instant value) throws IOException {
        output.writeLong(value.getEpochSecond());
        output.writeInt(value.getNano());
    }

    Instant readInstant(DataInputStream input, String role) throws IOException {
        long epochSecond = input.readLong();
        int nano = input.readInt();
        try {
            return Instant.ofEpochSecond(epochSecond, nano);
        } catch (RuntimeException invalidInstant) {
            throw new IOException("Invalid custody recovery " + role + " instant", invalidInstant);
        }
    }

    byte[] sha256(byte[] content) throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256").digest(content);
        } catch (GeneralSecurityException unavailable) {
            throw new IOException("SHA-256 unavailable", unavailable);
        }
    }

    void validateKeyIdentity(
            KmsKeyAlgorithm algorithm, byte[] privateKeyBytes, byte[] subjectPublicKeyInfo)
            throws GeneralSecurityException, IOException {
        if (JcaPostQuantumKeyProvider.supports(algorithm)) {
            var key = JcaPostQuantumKeyProvider.decodePrivate(algorithm, privateKeyBytes);
            if (!java.util.Arrays.equals(subjectPublicKeyInfo, JcaPostQuantumKeyProvider.publicKeyInfo(key))) {
                throw new GeneralSecurityException("PKCS#8 and SubjectPublicKeyInfo do not identify one key pair");
            }
            return;
        }
        if (algorithm != KmsKeyAlgorithm.EC_P256) {
            throw new GeneralSecurityException("Unsupported recovery key algorithm: " + algorithm);
        }
        requireSingleDerValue(privateKeyBytes, "PKCS#8");
        requireSingleDerValue(subjectPublicKeyInfo, "SubjectPublicKeyInfo");
        KeyFactory keyFactory = KeyFactory.getInstance("EC");
        PrivateKey privateKey = keyFactory.generatePrivate(new PKCS8EncodedKeySpec(privateKeyBytes));
        PublicKey publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(subjectPublicKeyInfo));
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(privateKey);
        signer.update(CORRESPONDENCE_CHALLENGE);
        byte[] signature = signer.sign();
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(publicKey);
        verifier.update(CORRESPONDENCE_CHALLENGE);
        if (!verifier.verify(signature)) {
            throw new GeneralSecurityException("PKCS#8 and SubjectPublicKeyInfo do not identify one key pair");
        }
    }

    void requireSingleDerValue(byte[] value, String role) throws IOException {
        if (value.length < 2 || (value[0] & 0xff) != 0x30) {
            throw new IOException(role + " is not one DER sequence");
        }
        int firstLength = value[1] & 0xff;
        int headerLength = 2;
        long contentLength;
        if ((firstLength & 0x80) == 0) {
            contentLength = firstLength;
        } else {
            int lengthBytes = firstLength & 0x7f;
            if (lengthBytes == 0 || lengthBytes > 4 || value.length < 2 + lengthBytes) {
                throw new IOException(role + " has invalid DER length");
            }
            headerLength += lengthBytes;
            contentLength = 0;
            for (int index = 0; index < lengthBytes; index++) {
                contentLength = (contentLength << 8) | (value[2 + index] & 0xffL);
            }
            if (contentLength < 128) {
                throw new IOException(role + " uses non-minimal DER length");
            }
        }
        if (headerLength + contentLength != value.length) {
            throw new IOException(role + " contains trailing or truncated bytes");
        }
    }

    void validateTypedRecordShape(
            MaterialKind materialKind,
            KmsKeyAlgorithm algorithm,
            byte[] subjectPublicKeyInfo,
            byte[] nonceFixedField,
            long initialNextCounter) throws IOException {
        if (materialKind == MaterialKind.RAW_AES_256) {
            if (algorithm != KmsKeyAlgorithm.AES_256
                    || subjectPublicKeyInfo.length != 0
                    || nonceFixedField.length != 8
                    || initialNextCounter != 0L) {
                throw new IOException("RAW_AES_256 typed custody shape is invalid");
            }
            return;
        }
        if (!restrictedAsymmetricAlgorithm(algorithm)
                || subjectPublicKeyInfo.length == 0
                || nonceFixedField.length != 0
                || initialNextCounter != 0L) {
            throw new IOException("ASYMMETRIC_PKCS8 typed custody shape is invalid");
        }
    }

    private static boolean restrictedAsymmetricAlgorithm(KmsKeyAlgorithm algorithm) {
        return algorithm == KmsKeyAlgorithm.EC_P256 || JcaPostQuantumKeyProvider.supports(algorithm);
    }

    void validateTypedTombstoneShape(
            MaterialKind materialKind,
            KmsKeyAlgorithm algorithm,
            KeyLifecycleState state,
            byte[] subjectPublicKeyInfo,
            String digestTag,
            byte[] materialDigest,
            byte[] nonceFixedField,
            long initialNextCounter) throws IOException {
        boolean algorithmMatchesKind = materialKind == MaterialKind.RAW_AES_256
                ? algorithm == KmsKeyAlgorithm.AES_256
                : restrictedAsymmetricAlgorithm(algorithm);
        if (!algorithmMatchesKind
                || state != KeyLifecycleState.DESTROYED
                || subjectPublicKeyInfo.length != 0
                || !digestTag.isEmpty()
                || materialDigest.length != 0
                || nonceFixedField.length != 0
                || initialNextCounter != 0L) {
            throw new IOException("Schema-3 typed custody tombstone shape is invalid");
        }
    }
}
