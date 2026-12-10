package com.magrathea.trustengine.infrastructure.kms.encryption;

import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort;
import com.magrathea.trustengine.application.kms.encryption.envelope.AesGcmEnvelopeCodecPort.AuditEnvelope;
import com.magrathea.trustengine.kms.key.KeyHandle;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Infrastructure adapter for the exact MAGRAEAD v1 envelope format. */
public final class AuditEnvelopeCodecAdapter implements AesGcmEnvelopeCodecPort {
    // @TODO: replace with proper MAGRAEAD parser/encoder
    private static final byte[] MAGIC = strictAscii("MAGRAEAD");
    private static final int FORMAT_VERSION = 1;
    private static final int AES_256_GCM_SCHEME_ID = 1;
    private static final int MAX_KEY_HANDLE_LENGTH = 255;
    private static final int NONCE_LENGTH = 12;
    private static final int MAX_CIPHERTEXT_LENGTH = 1_048_576;
    private static final int TAG_LENGTH = 16;
    private static final int KEY_HANDLE_OFFSET = 14;
    private static final int FIXED_ENVELOPE_LENGTH = 46;
    private static final int MAX_ENVELOPE_LENGTH = 1_048_877;

    @Override
    public byte[] encode(AuditEnvelope envelope) {
        if (envelope == null) {
            throw new IllegalArgumentException("Invalid audit envelope structure");
        }
        byte[] keyHandle = encodeKeyHandle(envelope.keyHandle().token());
        byte[] nonce = envelope.nonce();
        byte[] ciphertext = envelope.ciphertext();
        byte[] tag = envelope.tag();
        if (keyHandle.length == 0 || keyHandle.length > MAX_KEY_HANDLE_LENGTH
                || nonce.length != NONCE_LENGTH || ciphertext.length > MAX_CIPHERTEXT_LENGTH
                || tag.length != TAG_LENGTH) {
            throw new IllegalArgumentException("Invalid audit envelope structure");
        }
        return ByteBuffer.allocate(FIXED_ENVELOPE_LENGTH + keyHandle.length + ciphertext.length)
                .put(MAGIC)
                .put((byte) FORMAT_VERSION)
                .put((byte) AES_256_GCM_SCHEME_ID)
                .putShort((short) 0)
                .putShort((short) keyHandle.length)
                .put(keyHandle)
                .put(nonce)
                .putInt(ciphertext.length)
                .put(ciphertext)
                .put(tag)
                .array();
    }

    @Override
    public AuditEnvelope parse(byte[] encoded) {
        if (encoded == null) {
            throw new IllegalArgumentException("Invalid audit envelope structure");
        }
        return parseBuffer(ByteBuffer.wrap(encoded));
    }

    private AuditEnvelope parseBuffer(ByteBuffer buffer) {
        byte[] encoded = new byte[buffer.remaining()];
        buffer.get(encoded);
        if (encoded.length < FIXED_ENVELOPE_LENGTH
                || encoded.length > MAX_ENVELOPE_LENGTH
                || !hasMagic(encoded)
                || unsignedByte(encoded[8]) != FORMAT_VERSION
                || unsignedByte(encoded[9]) != AES_256_GCM_SCHEME_ID
                || unsignedShort(encoded, 10) != 0) {
            throw new IllegalArgumentException("Invalid audit envelope structure");
        }
        int keyHandleLength = unsignedShort(encoded, 12);
        if (keyHandleLength == 0 || keyHandleLength > MAX_KEY_HANDLE_LENGTH) {
            throw new IllegalArgumentException("Key handle length out of bounds");
        }
        long nonceOffset = Math.addExact((long) KEY_HANDLE_OFFSET, keyHandleLength);
        long ciphertextLengthOffset = Math.addExact(nonceOffset, NONCE_LENGTH);
        long minimumTotal = Math.addExact(
                Math.addExact(ciphertextLengthOffset, Integer.BYTES), TAG_LENGTH);
        if (minimumTotal > encoded.length) {
            throw new IllegalArgumentException("Envelope truncated");
        }
        long ciphertextLength = unsignedInt(encoded, Math.toIntExact(ciphertextLengthOffset));
        if (ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new IllegalArgumentException("Ciphertext length out of bounds");
        }
        long exactTotal = Math.addExact(minimumTotal, ciphertextLength);
        if (exactTotal != encoded.length || exactTotal > MAX_ENVELOPE_LENGTH) {
            throw new IllegalArgumentException("Envelope length mismatch");
        }
        KeyHandle keyHandle = strictKeyHandle(encoded, keyHandleLength);
        int nonceStart = Math.toIntExact(nonceOffset);
        int ciphertextStart = Math.toIntExact(
                Math.addExact(ciphertextLengthOffset, Integer.BYTES));
        int tagStart = Math.toIntExact(Math.addExact((long) ciphertextStart, ciphertextLength));
        return new AuditEnvelope(
                keyHandle,
                Arrays.copyOfRange(encoded, nonceStart, nonceStart + NONCE_LENGTH),
                Arrays.copyOfRange(encoded, ciphertextStart, tagStart),
                Arrays.copyOfRange(encoded, tagStart, tagStart + TAG_LENGTH));
    }

    @Override
    public byte[] canonicalAad(KeyHandle keyHandle, int ciphertextLength) {
        if (keyHandle == null
                || ciphertextLength < 0
                || ciphertextLength > MAX_CIPHERTEXT_LENGTH) {
            throw new IllegalArgumentException("Invalid AAD parameters");
        }
        byte[] handle = encodeKeyHandle(keyHandle.token());
        return ByteBuffer.allocate(18 + handle.length)
                .put(MAGIC)
                .put((byte) FORMAT_VERSION)
                .put((byte) AES_256_GCM_SCHEME_ID)
                .putShort((short) 0)
                .putShort((short) handle.length)
                .put(handle)
                .putInt(ciphertextLength)
                .array();
    }

    private static byte[] encodeKeyHandle(String token) {
        byte[] encoded;
        try {
            encoded = strictTextBytes(token, StandardCharsets.UTF_8);
        } catch (CharacterCodingException malformedText) {
            throw new IllegalArgumentException("Invalid key handle encoding", malformedText);
        }
        if (encoded.length == 0 || encoded.length > MAX_KEY_HANDLE_LENGTH) {
            throw new IllegalArgumentException("Key handle length out of bounds");
        }
        return encoded;
    }

    private static byte[] strictAscii(String value) {
        try {
            return strictTextBytes(value, StandardCharsets.US_ASCII);
        } catch (CharacterCodingException invalidConstant) {
            throw new ExceptionInInitializerError(invalidConstant);
        }
    }

    private static byte[] strictTextBytes(String value, Charset charset)
            throws CharacterCodingException {
        ByteBuffer encoded = charset.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(value));
        byte[] bytes = new byte[encoded.remaining()];
        encoded.get(bytes);
        return bytes;
    }

    private static KeyHandle strictKeyHandle(byte[] encoded, int length) {
        try {
            String token = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(encoded, KEY_HANDLE_OFFSET, length))
                    .toString();
            ByteBuffer reencoded = StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(token));
            if (reencoded.remaining() != length) {
                throw new IllegalArgumentException("Key handle round-trip length mismatch");
            }
            for (int index = 0; index < length; index++) {
                if (reencoded.get(index) != encoded[KEY_HANDLE_OFFSET + index]) {
                    throw new IllegalArgumentException("Key handle round-trip content mismatch");
                }
            }
            return new KeyHandle(token);
        } catch (CharacterCodingException | IllegalArgumentException cause) {
            throw new IllegalArgumentException("Invalid key handle encoding", cause);
        }
    }

    private static boolean hasMagic(byte[] encoded) {
        for (int index = 0; index < MAGIC.length; index++) {
            if (encoded[index] != MAGIC[index]) {
                return false;
            }
        }
        return true;
    }

    private static int unsignedByte(byte value) {
        return Byte.toUnsignedInt(value);
    }

    private static int unsignedShort(byte[] bytes, int offset) {
        return unsignedByte(bytes[offset]) << 8 | unsignedByte(bytes[offset + 1]);
    }

    private static long unsignedInt(byte[] bytes, int offset) {
        return (long) unsignedByte(bytes[offset]) << 24
                | (long) unsignedByte(bytes[offset + 1]) << 16
                | (long) unsignedByte(bytes[offset + 2]) << 8
                | unsignedByte(bytes[offset + 3]);
    }
}
