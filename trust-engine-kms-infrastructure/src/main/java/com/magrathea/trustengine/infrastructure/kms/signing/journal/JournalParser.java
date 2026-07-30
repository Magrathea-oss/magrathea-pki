package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalCapacityManager;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalIntegrityVerifier;
import java.io.IOException;
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.security.GeneralSecurityException;
public final class JournalParser {
	private final JournalIntegrityVerifier iv;
	private final JournalCapacityManager cm;
	private final JournalFrameIterator it;
	public JournalParser(JournalIntegrityVerifier iv, JournalCapacityManager cm, JournalFrameIterator it) {
		this.iv = iv; this.cm = cm; this.it = it;
	}
	public ParsedJournal parseComplete(FileChannel ch) throws IOException, GeneralSecurityException {
		iv.verifyJournalBoundary();
		long size = ch.size();
		if (size < JournalIntegrityVerifier.HEADER_BYTES || size > cm.maximumJournalBytes())
			throw new SigningJournalIntegrityException();
		try { if (Long.compare(Math.addExact(size, 0L), cm.maximumJournalBytes()) > 0)
			throw new SigningJournalIntegrityException();
		} catch (ArithmeticException x) { throw new SigningJournalIntegrityException(); }
		ByteBuffer buf = ByteBuffer.allocate(Math.toIntExact(size));
		ch.position(0L);
		while (buf.hasRemaining()) { int r = ch.read(buf); if (r < 0) break; }
		buf.flip();
		try {
			if (buf.getInt() != JournalIntegrityVerifier.MAGIC || buf.getShort() != JournalIntegrityVerifier.FORMAT_VERSION || buf.getShort() != JournalIntegrityVerifier.HEADER_BYTES)
				throw new SigningJournalIntegrityException();
			JournalFrameIterator.JournalFrameResult r = it.iterate(buf);
			return new ParsedJournal(r.records(), r.nonces(), r.nextSeq());
		} catch (BufferUnderflowException | IllegalArgumentException x) { throw new SigningJournalIntegrityException(); }
	}
}
