package com.magrathea.trustengine.infrastructure.kms.signing.segment;

import com.magrathea.trustengine.infrastructure.kms.signing.cipher.FrameConstants;
import java.io.IOException;

/**
 * Capacity tracking for the signing-result journal.
 */
public final class JournalCapacityManager {
    public static final long MAX_JOURNAL_BYTES = 16L * 1024L * 1024L;
    public static final int MAX_RECORDS = 10_000;
    public static final int MAX_FRAME_BYTES = FrameConstants.MAX_FRAME_BYTES;

    private final long maximumJournalBytes;
    private long allocatedCapacity;

    public JournalCapacityManager(long maximumJournalBytes) {
        if (maximumJournalBytes < 8 || maximumJournalBytes > MAX_JOURNAL_BYTES) {
            throw new IllegalArgumentException(
                    "Signing-result journal capacity is outside fixed bounds");
        }
        this.maximumJournalBytes = maximumJournalBytes;
        this.allocatedCapacity = 0L;
    }

    public long maximumJournalBytes() {
        return maximumJournalBytes;
    }

    public long allocatedCapacity() {
        return allocatedCapacity;
    }

    public void addAllocatedCapacity(long additional) throws IOException {
        try {
            long projected = Math.addExact(allocatedCapacity, additional);
            if (projected > maximumJournalBytes) {
                throw new IOException("Journal capacity exceeded");
            }
            allocatedCapacity = projected;
        } catch (ArithmeticException overflow) {
            throw new IOException("Journal capacity overflow", overflow);
        }
    }

    public void checkProjected(long channelSize, long additionalAllocation, long frameLength)
            throws IOException {
        try {
            long projected = Math.addExact(
                    Math.addExact(Math.addExact(channelSize, allocatedCapacity),
                            additionalAllocation), frameLength);
            if (projected > maximumJournalBytes) {
                throw new IOException("Journal capacity exceeded");
            }
        } catch (ArithmeticException overflow) {
            throw new IOException("Journal capacity overflow", overflow);
        }
    }

    public void checkRecordCount(long recordCount) throws IOException {
        if (recordCount > MAX_RECORDS) {
            throw new IOException("Maximum record count exceeded");
        }
    }
}
