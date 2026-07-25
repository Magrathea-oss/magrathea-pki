package com.magrathea.trustengine.application.kms.audit;

import com.magrathea.trustengine.kms.key.KeyHandle;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionClosedException;
import com.magrathea.trustengine.application.kms.lifecycle.KeyUseAdmissionPort;
/**
 * Coordinates admissions within one process. It deliberately makes no cross-process drain claim.
 */
public final class InProcessKeyUseAdmissionCoordinator implements KeyUseAdmissionPort {
    private final Map<KeyHandle, Gate> gates = new ConcurrentHashMap<>();

    @Override
    public Admission admitCryptographicUse(KeyHandle keyHandle) {
        Gate gate = gates.computeIfAbsent(keyHandle, ignored -> new Gate());
        gate.lock.lock();
        try {
            if (gate.closed) {
                throw new KeyUseAdmissionClosedException(keyHandle);
            }
            gate.activeAdmissions++;
            return new Lease(gate);
        } finally {
            gate.lock.unlock();
        }
    }

    @Override
    public void commitIntentCloseAndDrain(KeyHandle keyHandle, Runnable durableIntentCommit) {
        Gate gate = gates.computeIfAbsent(keyHandle, ignored -> new Gate());
        gate.lock.lock();
        try {
            if (gate.closed) {
                throw new KeyUseAdmissionClosedException(keyHandle);
            }
            durableIntentCommit.run();
            gate.closed = true;
            while (gate.activeAdmissions != 0) {
                try {
                    gate.drained.await();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted while draining admitted key use", interrupted);
                }
            }
        } finally {
            gate.lock.unlock();
        }
    }

    private static final class Gate {
        private final ReentrantLock lock = new ReentrantLock();
        private final Condition drained = lock.newCondition();
        private int activeAdmissions;
        private boolean closed;
    }

    private static final class Lease implements Admission {
        private final Gate gate;
        private boolean released;

        private Lease(Gate gate) {
            this.gate = gate;
        }

        @Override
        public void close() {
            gate.lock.lock();
            try {
                if (!released) {
                    released = true;
                    gate.activeAdmissions--;
                    if (gate.activeAdmissions == 0) {
                        gate.drained.signalAll();
                    }
                }
            } finally {
                gate.lock.unlock();
            }
        }
    }
}
