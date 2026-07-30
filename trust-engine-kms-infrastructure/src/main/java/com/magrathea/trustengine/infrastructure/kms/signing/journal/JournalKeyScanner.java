package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalCapacityManager;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalIntegrityVerifier;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningReservationSegments;
import com.magrathea.trustengine.kms.signing.SigningOperationId;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
public final class JournalKeyScanner {
	private final JournalIntegrityVerifier iv;
	private final JournalCapacityManager cm;
	private final RestrictedSigningReservationSegments rs;
	public JournalKeyScanner(JournalIntegrityVerifier iv, JournalCapacityManager cm, RestrictedSigningReservationSegments rs) {
		this.iv = iv; this.cm = cm; this.rs = rs;
	}
	public java.util.Map<SigningOperationId, String> scanRetainedKeyIdentifiers(FileChannel ch) throws IOException {
		iv.verifyJournalBoundary();
		long size = ch.size();
		if (size < JournalIntegrityVerifier.HEADER_BYTES || size > cm.maximumJournalBytes())
			throw new SigningJournalIntegrityException();
		ByteBuffer buf = ByteBuffer.allocate(Math.toIntExact(size));
		ch.position(0L);
		while (buf.hasRemaining()) { int r = ch.read(buf); if (r < 0) break; }
		buf.flip();
		try {
			if (buf.getInt() != JournalIntegrityVerifier.MAGIC || buf.getShort() != JournalIntegrityVerifier.FORMAT_VERSION || buf.getShort() != JournalIntegrityVerifier.HEADER_BYTES)
				throw new SigningJournalIntegrityException();
			java.util.Map<SigningOperationId, String> retained = new java.util.HashMap<>();
			while (buf.hasRemaining()) {
				if (buf.remaining() < Integer.BYTES) throw new SigningJournalIntegrityException();
				int fl = buf.getInt();
				if (fl <= 0 || fl > JournalFrameDecoder.MAX_FRAME_BYTES_WITHOUT_LENGTH || buf.remaining() < fl)
					throw new SigningJournalIntegrityException();
				int aadLen = buf.getInt();
				if (aadLen <= 0 || aadLen > fl - Integer.BYTES - FrameConstants.GCM_NONCE_BYTES - 16 || buf.remaining() < aadLen)
					throw new SigningJournalIntegrityException();
				buf.position(buf.position() + fl - Integer.BYTES);
				if (retained.size() > JournalCapacityManager.MAX_RECORDS) throw new SigningJournalIntegrityException();
			}
			for (var e : rs.retainedKeyIdentifiers().entrySet()) { String prev = retained.putIfAbsent(e.getKey(), e.getValue()); if (prev != null && !prev.equals(e.getValue())) throw new SigningJournalIntegrityException(); }
			if (retained.size() > JournalCapacityManager.MAX_RECORDS) throw new SigningJournalIntegrityException();
			return java.util.Map.copyOf(retained);
		} catch (BufferUnderflowException | IllegalArgumentException x) { throw new SigningJournalIntegrityException(); }
	}
}
