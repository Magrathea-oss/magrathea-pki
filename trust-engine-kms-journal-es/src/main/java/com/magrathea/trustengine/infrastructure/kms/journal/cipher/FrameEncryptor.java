package com.magrathea.trustengine.infrastructure.kms.journal.cipher;

import com.magrathea.trustengine.application.kms.signing.SigningResultJournalKeys;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.core.io.buffer.DefaultDataBufferFactory;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.security.GeneralSecurityException;

/**
 * Encrypts a signing-result journal frame payload using AES-256-GCM.
 *
 * <p>Uses {@code DataBuffer} for AAD construction; the final frame is a byte array.</p>
 */
public final class FrameEncryptor {
    private FrameEncryptor() {}

    public static byte[] encryptFrame(
            long sequence,
            short frameType,
            SigningOperationId operationId,
            byte[] bindingTag,
            byte[] plaintext,
            byte[] nonce,
            SigningResultJournalKeys keys)
            throws GeneralSecurityException, IOException {
        byte[] keyId = WireHelper.boundedUtf8(keys.keyIdentifier(),
                SigningResultJournalKeys.MAX_KEY_IDENTIFIER_BYTES, "key identifier");
        byte[] opToken = WireHelper.boundedUtf8(operationId.token(),
                FrameConstants.MAX_OPERATION_ID_BYTES, "operation identity");

        int ctLen = plaintext.length + FrameConstants.GCM_TAG_BITS / Byte.SIZE;
        int aadLen = Integer.BYTES + Short.BYTES + Short.BYTES + Long.BYTES
                + Short.BYTES + keyId.length + Short.BYTES + opToken.length
                + Short.BYTES + bindingTag.length + Short.BYTES + Integer.BYTES;
        int frameLen = Integer.BYTES + aadLen + nonce.length + ctLen;
        if (Integer.BYTES + frameLen > FrameConstants.MAX_FRAME_BYTES)
            throw new IOException("Signing-result frame exceeds bound");

        // Build AAD using DataBuffer for buffer management
        DefaultDataBufferFactory factory = new DefaultDataBufferFactory();
        DataBuffer aadBuf = factory.allocateBuffer(aadLen + 64);
        // Write structured fields by serializing to byte arrays first
        aadBuf.write(java.nio.ByteBuffer.allocate(Integer.BYTES).putInt(frameLen).array());
        aadBuf.write(java.nio.ByteBuffer.allocate(Short.BYTES).putShort(FrameConstants.FRAME_VERSION).array());
        aadBuf.write(java.nio.ByteBuffer.allocate(Short.BYTES).putShort(frameType).array());
        aadBuf.write(java.nio.ByteBuffer.allocate(Long.BYTES).putLong(sequence).array());
        WireHelper.putBounded(aadBuf, keyId);
        WireHelper.putBounded(aadBuf, opToken);
        WireHelper.putBounded(aadBuf, bindingTag);
        aadBuf.write(java.nio.ByteBuffer.allocate(Short.BYTES).putShort((short) nonce.length).array());
        aadBuf.write(java.nio.ByteBuffer.allocate(Integer.BYTES).putInt(ctLen).array());

        byte[] aadBytes = new byte[aadLen];
        aadBuf.read(aadBytes);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE,
                new SecretKeySpec(keys.encryptionKey(), "AES"),
                new GCMParameterSpec(FrameConstants.GCM_TAG_BITS, nonce));
        cipher.updateAAD(aadBytes);
        byte[] ciphertext = cipher.doFinal(plaintext);

        byte[] frame = new byte[Integer.BYTES + frameLen];
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(frame);
        buf.putInt(frameLen);
        buf.putInt(aadLen);
        buf.put(aadBytes);
        buf.put(nonce);
        buf.put(ciphertext);
        return frame;
    }
}
