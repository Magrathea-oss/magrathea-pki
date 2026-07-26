package com.magrathea.trustengine.infrastructure.kms.signing;

import java.io.IOException;

/**
 * Capacity tracking for the signing-result journal.
 * <p>
 * Manages maximum record counts, frame sizes, and total journal byte limits.
 */
final class JournalCapacityManager {
    static final long MAX_JOURNAL_BYTES = 16L * 1024L * 1024L;
    static final int MAX_RECORDS = 10_000;
    static final int MAX_FRAME_BYTES = JournalFrameCipher.MAX_FRAME_BYTES;

    private final long maximumJournalBytes;
    private long allocatedCapacity;

    JournalCapacityManager(long maximumJournalBytes) {
        if (maximumJournalBytes < 8 || maximumJournalBytes > MAX_JOURNAL_BYTES) {
            throw new IllegalArgumentException(
                    "Signing-result journal capacity is outside fixed bounds");
        }
        this.maximumJournalBytes = maximumJournalBytes;
        this.allocatedCapacity = 0L;
    }

    long maximumJournalBytes() {
        return maximumJournalBytes;
    }

    long allocatedCapacity() {
        return allocatedCapacity;
    }

    void addAllocatedCapacity(long additional) throws IOException {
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

    void checkProjected(long channelSize, long additionalAllocation, long frameLength)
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

    void checkRecordCount(long recordCount) throws IOException {
        if (recordCount > MAX_RECORDS) {
            throw new IOException("Maximum record count exceeded");
        }
    }
}
