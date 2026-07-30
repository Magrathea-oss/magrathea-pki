package com.magrathea.trustengine.infrastructure.kms.signing.journal;
import java.util.Set;
import com.magrathea.trustengine.application.kms.signing.SigningJournalIntegrityException;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.JournalCapacityManager;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningResultSegments;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningResultSegments.Role;
import com.magrathea.trustengine.infrastructure.kms.signing.segment.RestrictedSigningResultSegments.Status;
import com.magrathea.trustengine.kms.signing.SigningUncertainResult;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;
public final class JournalResultMerger {
	private final JournalKeyResolver kr;
	private final JournalSegmentCommitter sc;
	private final RestrictedSigningResultSegments seg;
	public JournalResultMerger(JournalKeyResolver kr, JournalSegmentCommitter sc, RestrictedSigningResultSegments seg) {
		this.kr = kr; this.sc = sc; this.seg = seg;
	}
	public List<CommittedResult> mergeResults(List<CommittedResult> records, boolean rd, Set<com.magrathea.trustengine.kms.signing.SigningOperationId> terms)
			throws IOException, GeneralSecurityException {
		List<CommittedResult> merged = new ArrayList<>(records);
		for (CommittedResult r : records.stream().filter(CommittedResult::reservation).toList()) {
			var keys = kr.requireKeys(r.keyIdentifier());
			RestrictedSigningResultSegments.SegmentPair pair = seg.read(r.frameCommitment(), keys, rd);
			CommittedResult p = sc.committedSegment(pair.primary(), r, keys, Role.PRIMARY);
			CommittedResult rec = sc.committedSegment(pair.recovery(), r, keys, Role.RECOVERY);
			if (pair.recovery().status() == Status.TORN || (p != null && pair.recovery().status() != Status.EMPTY)
					|| (p != null && p.result() instanceof SigningUncertainResult)
					|| (rec != null && !(rec.result() instanceof SigningUncertainResult)) || (p != null && rec != null))
				throw new SigningJournalIntegrityException();
			CommittedResult term = p != null ? p : rec;
			if (term != null) { if (!terms.add(term.operationId())) throw new SigningJournalIntegrityException(); merged.add(term); }
		}
		if (merged.size() > JournalCapacityManager.MAX_RECORDS * 2) throw new SigningJournalIntegrityException();
		return merged;
	}
}
