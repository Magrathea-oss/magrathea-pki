package com.magrathea.trustengine.decryptionfailure004;

import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.infrastructure.kms.encryption.AuditEnvelopeCodecAdapter;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Bounded acceptance adapter for constructing malformed MAGRAEAD validation inputs. */
final class DecryptionFailureEnvelopeValidationAdapter {
    static final int MAX_ENVELOPE_LENGTH = 1_048_877;

    private static final int FORMAT_VERSION_OFFSET = 8;
    private static final int SCHEME_ID_OFFSET = 9;
    private static final int FLAGS_OFFSET = 10;
    private static final int KEY_HANDLE_LENGTH_OFFSET = 12;
    private static final int KEY_HANDLE_OFFSET = 14;
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 16;

    byte[] encode(AuditEnvelope envelope) {
        return new AuditEnvelopeCodecAdapter().encode(envelope);
    }

    byte[] canonicalAad(KeyHandle keyHandle, int ciphertextLength) {
        return new AuditEnvelopeCodecAdapter().canonicalAad(keyHandle, ciphertextLength);
    }

    byte[] alterMagic(AuditEnvelope envelope) {
        return changed(encode(envelope), 0);
    }

    byte[] unsupportedFormatVersion(AuditEnvelope envelope) {
        return replaced(encode(envelope), FORMAT_VERSION_OFFSET, (byte) 2);
    }

    byte[] unsupportedSchemeId(AuditEnvelope envelope) {
        return replaced(encode(envelope), SCHEME_ID_OFFSET, (byte) 2);
    }

    byte[] unknownFlags(AuditEnvelope envelope) {
        return withUnsignedShort(encode(envelope), FLAGS_OFFSET, 1);
    }

    byte[] wrongHandle(AuditEnvelope envelope, KeyHandle otherHandle) {
        return encode(new AuditEnvelope(
                otherHandle, envelope.nonce(), envelope.ciphertext(), envelope.tag()));
    }

    byte[] malformedKeyHandleUtf8(AuditEnvelope envelope) {
        return replaced(encode(envelope), KEY_HANDLE_OFFSET, (byte) 0x80);
    }

    byte[] oversizedKeyHandleLength(AuditEnvelope envelope) {
        return withUnsignedShort(encode(envelope), KEY_HANDLE_LENGTH_OFFSET, 256);
    }

    byte[] alterNonce(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return changed(encoded, KEY_HANDLE_OFFSET + keyHandleLength(encoded));
    }

    byte[] alterCiphertext(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return changed(encoded, ciphertextOffset(encoded));
    }

    byte[] alterTag(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return changed(encoded, encoded.length - TAG_LENGTH);
    }

    List<byte[]> everyTruncation(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        List<byte[]> truncations = new ArrayList<>(encoded.length);
        for (int length = 0; length < encoded.length; length++) {
            truncations.add(Arrays.copyOf(encoded, length));
        }
        return truncations;
    }

    byte[] trailingByte(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return Arrays.copyOf(encoded, encoded.length + 1);
    }

    byte[] oversizedCiphertextLength(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return withUnsignedInt(encoded, ciphertextLengthOffset(encoded), 1_048_577L);
    }

    byte[] oversizedEnvelope(AuditEnvelope envelope) {
        byte[] oversized = new byte[MAX_ENVELOPE_LENGTH + 1];
        byte[] encoded = encode(envelope);
        System.arraycopy(encoded, 0, oversized, 0, encoded.length);
        return oversized;
    }

    byte[] inconsistentCiphertextLength(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return withUnsignedInt(
                encoded,
                ciphertextLengthOffset(encoded),
                envelope.ciphertext().length + 1L);
    }

    List<byte[]> unrepresentableDeclaredLengths(AuditEnvelope envelope) {
        byte[] encoded = encode(envelope);
        return List.of(
                withUnsignedInt(encoded, ciphertextLengthOffset(encoded), 0xffff_ffffL),
                withUnsignedShort(encoded, KEY_HANDLE_LENGTH_OFFSET, 0xffff));
    }

    private static int keyHandleLength(byte[] encoded) {
        return Short.toUnsignedInt(
                ByteBuffer.wrap(encoded).getShort(KEY_HANDLE_LENGTH_OFFSET));
    }

    private static int ciphertextLengthOffset(byte[] encoded) {
        return KEY_HANDLE_OFFSET + keyHandleLength(encoded) + NONCE_LENGTH;
    }

    private static int ciphertextOffset(byte[] encoded) {
        return ciphertextLengthOffset(encoded) + Integer.BYTES;
    }

    private static byte[] changed(byte[] source, int offset) {
        byte[] changed = source.clone();
        changed[offset] ^= 0x01;
        return changed;
    }

    private static byte[] replaced(byte[] source, int offset, byte value) {
        byte[] changed = source.clone();
        changed[offset] = value;
        return changed;
    }

    private static byte[] withUnsignedShort(byte[] source, int offset, int value) {
        byte[] changed = source.clone();
        ByteBuffer.wrap(changed).putShort(offset, (short) value);
        return changed;
    }

    private static byte[] withUnsignedInt(byte[] source, int offset, long value) {
        byte[] changed = source.clone();
        ByteBuffer.wrap(changed).putInt(offset, (int) value);
        return changed;
    }
}
