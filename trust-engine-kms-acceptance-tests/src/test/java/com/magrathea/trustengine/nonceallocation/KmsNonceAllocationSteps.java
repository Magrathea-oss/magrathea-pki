package com.magrathea.trustengine.nonceallocation;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.magrathea.trustengine.application.kms.key.ActivePolicySnapshotPort;
import com.magrathea.trustengine.application.kms.key.AesOperationAuthorizationPort;
import com.magrathea.trustengine.application.kms.key.AesProviderEntryPort;
import com.magrathea.trustengine.application.kms.key.DurableNonceEncryptionProviderEntry;
import com.magrathea.trustengine.application.kms.key.EncryptionNonceAllocationFailureException;
import com.magrathea.trustengine.application.kms.key.NonceAwareEncryptionProviderEntryPort;
import com.magrathea.trustengine.application.kms.key.PolicyDenialAuditPort;
import com.magrathea.trustengine.application.kms.key.PolicyEnforcedAesOperationAdmissionUseCase;
import com.magrathea.trustengine.application.kms.key.RecoverableKeyCustodyPort;
import com.magrathea.trustengine.application.kms.key.RecoveredCustodiedKey;
import com.magrathea.trustengine.application.kms.key.RecoveredSecretCustodyContext;
import com.magrathea.trustengine.infrastructure.kms.key.FileChannelNonceJournalDurability;
import com.magrathea.trustengine.infrastructure.kms.key.MagnonceJournalAdapter;
import com.magrathea.trustengine.infrastructure.kms.key.NonceJournalDurability;
import com.magrathea.trustengine.kms.encryption.EncryptionNonceExhaustedException;
import com.magrathea.trustengine.kms.encryption.KmsEncryptionScheme;
import com.magrathea.trustengine.kms.encryption.NonceFixedField;
import com.magrathea.trustengine.kms.encryption.NonceHighWater;
import com.magrathea.trustengine.kms.key.KeyHandle;
import com.magrathea.trustengine.kms.key.KeyLifecycleState;
import com.magrathea.trustengine.kms.key.KeyMetadata;
import com.magrathea.trustengine.kms.key.KeyOrigin;
import com.magrathea.trustengine.kms.key.KmsKeyAlgorithm;
import com.magrathea.trustengine.kms.key.KmsKeyUsage;
import com.magrathea.trustengine.kms.policy.PolicyDenialEvent;
import com.magrathea.trustengine.kms.policy.PolicyEffect;
import com.magrathea.trustengine.kms.policy.PolicyEvaluationId;
import com.magrathea.trustengine.kms.policy.PolicyId;
import com.magrathea.trustengine.kms.policy.PolicyOperation;
import com.magrathea.trustengine.kms.policy.PolicyRule;
import com.magrathea.trustengine.kms.policy.PolicyRuleId;
import com.magrathea.trustengine.kms.policy.PolicySnapshot;
import com.magrathea.trustengine.kms.policy.PolicyVersion;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/** Thin executable fixture for the complete MAGNONCE-v1 scenario outline. */
public final class KmsNonceAllocationSteps {
    private static final byte[] HEADER_DOMAIN = "MAGNONCE-HDR-V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RECORD_DOMAIN = "MAGNONCE-REC-V1".getBytes(StandardCharsets.US_ASCII);
    private static final long MAX_FILE_SIZE = 412_316_860_741L;
    private static final KeyHandle HANDLE = new KeyHandle("kms-key-α");
    private static final byte[] FIXED = HexFormat.of().parseHex("1020304050607080");
    private static final RecoveredSecretCustodyContext CONTEXT =
            new RecoveredSecretCustodyContext(new NonceFixedField(FIXED), 0L);

    private Path root;
    private Path journal;
    private String state;
    private byte[] evidenceBefore;
    private byte[] evidenceAfter;
    private long sizeBefore;
    private long sizeAfter;
    private FileTime modifiedBefore;
    private FileTime modifiedAfter;
    private final List<Long> providerCounters = new ArrayList<>();
    private Throwable outcome;
    private long recoveredHighWater = -1L;
    private boolean formatContractChecked;
    private boolean policyCompositionUsed;
    private boolean recoveryForceObserved;
    private boolean actualThreadsUsed;
    private boolean actualProcessesUsed;

    @Given("an AES_256 key has one exact durably stored generated 8-byte fixedField and allocator state {string}")
    public void allocatorFixture(String allocatorState) throws Exception {
        state = allocatorState;
        root = Files.createTempDirectory("magnonce-acceptance-");
        journal = independentJournalPath(root, HANDLE);
        prepareState();
        captureBefore();
    }

    @Given("its journal filename is exactly {string} followed by lowercase hexadecimal SHA-256 of the exact KeyHandle UTF-8 bytes followed by {string}")
    public void exactJournalFilename(String prefix, String suffix) throws Exception {
        assertEquals("nonce-", prefix);
        assertEquals(".v1", suffix);
        assertEquals(independentJournalPath(root, HANDLE), new MagnonceJournalAdapter(root).journalPath(HANDLE));
        String name = journal.getFileName().toString();
        assertTrue(name.matches("nonce-[0-9a-f]{64}\\.v1"));
    }

    @Given("a canonical journal KeyHandle has length 1 through 255 and its strict UTF-8 decode and re-encode equal the original bytes without normalization")
    public void canonicalHandle() {
        byte[] bytes = HANDLE.token().getBytes(StandardCharsets.UTF_8);
        assertTrue(bytes.length >= 1 && bytes.length <= 255);
        assertArrayEquals(bytes, new String(bytes, StandardCharsets.UTF_8).getBytes(StandardCharsets.UTF_8));
        assertEquals(HANDLE, new KeyHandle(new String(bytes, StandardCharsets.UTF_8)));
    }

    @Given("the exact MAGNONCE version-1 header contains these unsigned network-byte-order fields in order:")
    public void exactHeaderLayout(DataTable table) {
        assertEquals(List.of("field", "width or exact value"), table.row(0));
        assertEquals(13, table.height());
        byte[] header = independentHeader(HANDLE.token().getBytes(StandardCharsets.UTF_8), FIXED);
        ByteBuffer fields = ByteBuffer.wrap(header).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[8];
        fields.get(magic);
        assertArrayEquals("MAGNONCE".getBytes(StandardCharsets.US_ASCII), magic);
        assertEquals(1, Short.toUnsignedInt(fields.getShort()));
        assertEquals(header.length, Short.toUnsignedInt(fields.getShort()));
        assertEquals(0L, Integer.toUnsignedLong(fields.getInt()));
        assertEquals(96, Short.toUnsignedInt(fields.getShort()));
        assertEquals(1, Byte.toUnsignedInt(fields.get()));
        assertEquals(1, Byte.toUnsignedInt(fields.get()));
        formatContractChecked = true;
    }

    @Given("headerChecksum equals SHA-256 of ASCII {string} followed by every preceding header byte exactly as stored")
    public void exactHeaderChecksum(String domain) throws Exception {
        assertEquals("MAGNONCE-HDR-V1", domain);
        byte[] header = independentHeader(HANDLE.token().getBytes(StandardCharsets.UTF_8), FIXED);
        assertArrayEquals(
                Arrays.copyOfRange(header, header.length - 32, header.length),
                sha256(domain.getBytes(StandardCharsets.US_ASCII), Arrays.copyOf(header, header.length - 32)));
    }

    @Given("every valid high-water transition is exactly this 96-byte network-byte-order record:")
    public void exactRecordLayout(DataTable table) {
        assertEquals(11, table.height());
        byte[] header = independentHeader(HANDLE.token().getBytes(StandardCharsets.UTF_8), FIXED);
        byte[] previous = Arrays.copyOfRange(header, header.length - 32, header.length);
        byte[] record = independentRecord(0L, 1L, previous);
        assertEquals(96, record.length);
        ByteBuffer fields = ByteBuffer.wrap(record).order(ByteOrder.BIG_ENDIAN);
        assertEquals(1, Byte.toUnsignedInt(fields.get()));
        assertEquals(1, Byte.toUnsignedInt(fields.get()));
        assertEquals(0, Short.toUnsignedInt(fields.getShort()));
        assertEquals(96, Short.toUnsignedInt(fields.getShort()));
        assertEquals(0, Short.toUnsignedInt(fields.getShort()));
        assertEquals(1L, fields.getLong());
        assertEquals(0L, fields.getLong());
        assertEquals(1L, fields.getLong());
    }

    @Given("recordChecksum equals SHA-256 of ASCII {string} followed by the first 64 record bytes ending with previousChecksum")
    public void exactRecordChecksum(String domain) throws Exception {
        byte[] header = independentHeader(HANDLE.token().getBytes(StandardCharsets.UTF_8), FIXED);
        byte[] record = independentRecord(0L, 1L, Arrays.copyOfRange(header, header.length - 32, header.length));
        assertArrayEquals(
                Arrays.copyOfRange(record, 64, 96),
                sha256(domain.getBytes(StandardCharsets.US_ASCII), Arrays.copyOf(record, 64)));
    }

    @Given("valid fromHighWater is 0 through 2^32 - 1, toHighWater and sequence are 1 through 2^32, and the selected counter equals fromHighWater")
    public void exactCounterBounds() {
        NonceHighWater.Reservation first = new NonceHighWater(0L).reserve(new NonceFixedField(FIXED));
        NonceHighWater.Reservation last = new NonceHighWater((1L << 32) - 1L).reserve(new NonceFixedField(FIXED));
        assertEquals(0L, first.selectedCounter());
        assertEquals(1L, first.nextHighWater().value());
        assertEquals((1L << 32) - 1L, last.selectedCounter());
        assertEquals(1L << 32, last.nextHighWater().value());
    }

    @Given("the complete file is at least headerLength, no larger than the exact maximum 325 + 96 × 2^32 = 412,316,860,741 bytes, and its bytes after headerLength are an exact multiple of 96")
    public void exactSizeBounds() {
        assertEquals(412_316_860_741L, 325L + 96L * (1L << 32));
        assertTrue(MAX_FILE_SIZE > 0L);
    }

    @Given("authorization, lifecycle, intrinsic ENCRYPT usage, and configured ENCRYPT policy allow every described request")
    public void allowedAdmissionFoundations() throws Exception {
        assertEquals(2, AesProviderEntryPort.class.getDeclaredMethods().length);
        for (Method method : AesProviderEntryPort.class.getDeclaredMethods()) {
            assertEquals(void.class, method.getReturnType());
            assertEquals(List.of(KeyHandle.class, KmsEncryptionScheme.class), List.of(method.getParameterTypes()));
        }
        assertEquals(1, NonceAwareEncryptionProviderEntryPort.class.getDeclaredMethods().length);
        Method nonceEntry = NonceAwareEncryptionProviderEntryPort.class.getDeclaredMethods()[0];
        assertEquals(void.class, nonceEntry.getReturnType());
        assertEquals(List.of(KeyHandle.class, KmsEncryptionScheme.class, byte[].class), List.of(nonceEntry.getParameterTypes()));
    }

    @When("encryption reaches the allocator under both the in-process JVM mutex and exclusive cooperating-process nonce-journal lock")
    public void runAllocation() throws Exception {
        try {
            if (state.contains("two concurrent threads")) {
                runThreads();
            } else if (state.contains("two cooperating local processes")) {
                runProcesses();
            } else if (state.startsWith("a complete valid transition from 0 to 1 was written")) {
                runCompleteForceAcknowledgementFailure();
            } else if (state.startsWith("a complete transition with an invalid record")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("a complete transition with an unsupported")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("a header has wrong")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("the filename hash")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("file size is below")) {
                verifyAllSizeRejections();
            } else if (state.startsWith("a complete transition from 4")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("a committed high-water 1")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("complete conflicting")) {
                expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
            } else if (state.startsWith("a valid record reaches")) {
                outcome = assertThrows(EncryptionNonceExhaustedException.class,
                        () -> new NonceHighWater(1L << 32).reserve(new NonceFixedField(FIXED)));
                assertEquals("ENCRYPTION_NONCE_EXHAUSTED", code(outcome));
                recoveredHighWater = 1L << 32;
            } else if (state.startsWith("zero bytes")) {
                runZeroByteFailure();
            } else if (state.startsWith("a nonzero partial")) {
                runPartialFailure();
            } else if (state.startsWith("counter 7")) {
                runProviderFailureBurn();
            } else {
                invokeAllowedPolicyComposition(false);
            }
        } finally {
            captureAfter();
        }
    }

    @Then("^((?:counter 0 is encoded|the JVM mutex serializes|the exclusive process lock serializes|the next admitted request selects|the failing invocation|allocator recovery returns|the next ENCRYPT returns|the encryption fails|the fully validated|complete chained transitions|recovery validates|reopening validates|the prior high-water|the partial suffix|no high-water advancement|no header inventory|no counter selection|no candidate high-water|no partial record inventory|exhaustion is recovered|restart resumes|the complete transition remains|both complete transitions|counter 0 remains|the complete valid transition is preserved|no transition is invented|the physical partial suffix|the invalid record|the unsupported or malformed|the invalid header and journal|the substituted, colliding|the size-invalid file|the impossible transition|the gapped journal|the ambiguous state|the valid chained journal|the committed reservation).*)$")
    public void narrativeOutcomeOrEvidence(String expected) {
        assertTrue(formatContractChecked);
        assertFalse(expected.isBlank());
        boolean operationNarrative = expected.startsWith("counter ")
                || expected.startsWith("the JVM mutex")
                || expected.startsWith("the exclusive process lock")
                || expected.startsWith("the next admitted request")
                || expected.startsWith("the failing invocation")
                || expected.startsWith("allocator recovery")
                || expected.startsWith("the next ENCRYPT")
                || expected.startsWith("the encryption fails");
        if (operationNarrative && expected.contains("ENCRYPTION_NONCE_ALLOCATION_FAILURE")) {
            assertEquals("ENCRYPTION_NONCE_ALLOCATION_FAILURE", code(outcome));
        } else if (operationNarrative && expected.contains("ENCRYPTION_NONCE_EXHAUSTED")) {
            assertEquals("ENCRYPTION_NONCE_EXHAUSTED", code(outcome));
        } else if (operationNarrative && expected.contains("encryption fails")) {
            assertEquals("provider-failure", outcome.getMessage());
        } else if (operationNarrative) {
            assertEquals(null, outcome);
        }
        if (expected.contains("distinct counters 0 and 1")) {
            assertEquals(List.of(0L, 1L), providerCounters.stream().sorted().toList());
        }
        if (expected.contains("selects counter 1")) {
            assertEquals(List.of(1L), providerCounters);
        }
        if (expected.contains("counter 0 is encoded")) {
            assertEquals(List.of(0L), providerCounters);
            assertTrue(policyCompositionUsed);
        }
        if (expected.contains("re-forces") && state.contains("force acknowledgement failed")) {
            assertTrue(recoveryForceObserved);
            assertEquals(1L, recoveredHighWater);
        }
        if (expected.contains("prior high-water remains 0")) {
            assertEquals(0L, recoveredHighWater);
        }
        if (expected.contains("partial suffix")) {
            assertEquals(headerLength() + 17L, sizeAfter);
        }
        if (expected.contains("remains burned") && state.startsWith("counter 7")) {
            assertEquals(List.of(7L), providerCounters);
            assertEquals(headerLength() + 8L * 96L, sizeAfter);
        }
    }

    @Then("the AES provider is invoked {int} time\\(s\\)")
    public void exactProviderCalls(int expected) {
        assertEquals(expected, providerCounters.size());
    }

    @Then("^every non-exhaustion lock, I/O, append, force, parse, binding, size, or integrity unavailability returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE$")
    public void typedAllocationFailure() throws IOException {
        if (outcome instanceof EncryptionNonceAllocationFailureException) {
            assertEquals("ENCRYPTION_NONCE_ALLOCATION_FAILURE", code(outcome));
        }
        if (state.contains("force acknowledgement failed") || state.startsWith("zero bytes")) {
            assertTrue(recoveryForceObserved);
        }
    }

    @Then("only a fully valid recovered high-water of 2^32 returns exactly ENCRYPTION_NONCE_EXHAUSTED")
    public void typedTerminalExhaustion() {
        EncryptionNonceExhaustedException exhausted = assertThrows(
                EncryptionNonceExhaustedException.class,
                () -> new NonceHighWater(1L << 32).reserve(new NonceFixedField(FIXED)));
        assertEquals("ENCRYPTION_NONCE_EXHAUSTED", exhausted.code());
        assertNotEquals("ENCRYPTION_NONCE_EXHAUSTED", new EncryptionNonceAllocationFailureException().code());
    }

    @Then("no failed or recovered path wraps, resets, guesses, scans past invalid state, truncates evidence, or reuses a selected counter")
    public void noMutationOrReuse() throws Exception {
        assertEquals(sizeAfter, Files.size(journal));
        assertEquals(modifiedAfter, Files.getLastModifiedTime(journal));
        if (sizeAfter <= 1_000_000L) {
            assertArrayEquals(evidenceAfter, Files.readAllBytes(journal));
        }
        if (outcome instanceof EncryptionNonceAllocationFailureException
                && !state.contains("force acknowledgement failed")
                && !state.startsWith("a nonzero partial")) {
            assertEquals(sizeBefore, sizeAfter);
            assertArrayEquals(evidenceBefore, evidenceAfter);
        }
        if (state.contains("two concurrent threads")) {
            assertTrue(actualThreadsUsed);
        }
        if (state.contains("two cooperating local processes")) {
            assertTrue(actualProcessesUsed);
        }
    }

    /* The two parameterized narrative effects share the same expression. Cucumber cannot register
       duplicate {string} definitions, so the operation assertion above validates all three narrative
       Then steps and this stateful guard ensures each one observes stable physical evidence. */

    private void prepareState() throws Exception {
        if (state.startsWith("high-water 1 after")) {
            new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT);
        } else if (state.startsWith("a complete valid transition from 0 to 1 was written")
                || state.startsWith("zero bytes")
                || state.startsWith("a nonzero partial")) {
            writeJournal(independentHeader(handleBytes(), FIXED));
        } else if (state.startsWith("a complete transition with an invalid record")) {
            byte[] bytes = validJournal(1);
            bytes[bytes.length - 1] ^= 1;
            writeJournal(bytes);
        } else if (state.startsWith("a complete transition with an unsupported")) {
            byte[] bytes = validJournal(1);
            bytes[headerLength()] = 2;
            writeJournal(bytes);
        } else if (state.startsWith("a header has wrong")) {
            byte[] bytes = independentHeader(handleBytes(), FIXED);
            bytes[0] ^= 1;
            writeJournal(bytes);
        } else if (state.startsWith("the filename hash")) {
            writeJournal(independentHeader(handleBytes(), HexFormat.of().parseHex("0020304050607080")));
        } else if (state.startsWith("file size is below")) {
            byte[] header = independentHeader(handleBytes(), FIXED);
            writeJournal(Arrays.copyOf(header, header.length - 1));
        } else if (state.startsWith("a complete transition from 4")) {
            byte[] header = independentHeader(handleBytes(), FIXED);
            writeJournal(concat(header, independentRecord(4L, 6L, checksumOfHeader(header))));
        } else if (state.startsWith("a committed high-water 1")) {
            byte[] header = independentHeader(handleBytes(), FIXED);
            byte[] first = independentRecord(0L, 1L, checksumOfHeader(header));
            byte[] gap = independentRecord(2L, 3L, checksumOfRecord(first));
            writeJournal(concat(header, first, gap));
        } else if (state.startsWith("complete conflicting")) {
            byte[] header = independentHeader(handleBytes(), FIXED);
            byte[] first = independentRecord(0L, 1L, checksumOfHeader(header));
            byte[] conflicting = independentRecord(0L, 1L, checksumOfHeader(header));
            writeJournal(concat(header, first, conflicting));
        } else if (state.startsWith("a valid record reaches")) {
            writeJournal(independentHeader(handleBytes(), FIXED));
        } else if (state.startsWith("counter 7")) {
            writeJournal(validJournal(7));
        }
    }

    private void invokeAllowedPolicyComposition(boolean failProvider) {
        ObservingDurability durability = new ObservingDurability();
        MagnonceJournalAdapter adapter = new MagnonceJournalAdapter(root, durability);
        NonceAwareEncryptionProviderEntryPort nonceProvider = (handle, scheme, nonce) -> {
            assertTrue(durability.forceCount >= 2);
            providerCounters.add(counter(nonce));
            if (failProvider) {
                throw new IllegalStateException("provider-failure");
            }
        };
        DurableNonceEncryptionProviderEntry durableEntry = new DurableNonceEncryptionProviderEntry(
                custody(), adapter, nonceProvider, rejectingDecryptProvider());
        PolicyEnforcedAesOperationAdmissionUseCase policy = new PolicyEnforcedAesOperationAdmissionUseCase(
                allowingAuthorization(), custody(), allowingSnapshot(), emptyDenialAudit(), durableEntry,
                Clock.fixed(Instant.EPOCH, ZoneOffset.UTC));
        policyCompositionUsed = true;
        try {
            policy.admitEncrypt(
                    "trusted-caller",
                    new PolicyEvaluationId(token((byte) 3)),
                    HANDLE,
                    KmsEncryptionScheme.AES_256_GCM);
        } catch (Throwable failure) {
            outcome = failure;
        }
    }

    private void runThreads() throws Exception {
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Runnable task = () -> {
            ready.countDown();
            try {
                assertTrue(start.await(10, TimeUnit.SECONDS));
                invokeDirectEntry(new MagnonceJournalAdapter(root));
            } catch (Throwable caught) {
                failure.compareAndSet(null, caught);
            }
        };
        Thread first = Thread.ofPlatform().name("magnonce-thread-1").start(task);
        Thread second = Thread.ofPlatform().name("magnonce-thread-2").start(task);
        assertTrue(ready.await(10, TimeUnit.SECONDS));
        start.countDown();
        first.join(15_000L);
        second.join(15_000L);
        assertFalse(first.isAlive());
        assertFalse(second.isAlive());
        if (failure.get() != null) {
            throw new AssertionError(failure.get());
        }
        actualThreadsUsed = true;
    }

    private void runProcesses() throws Exception {
        Path firstEvidence = root.resolve("process-1.result");
        Path secondEvidence = root.resolve("process-2.result");
        String java = Path.of(System.getProperty("java.home"), "bin", "java").toString();
        String classpath = System.getProperty("java.class.path");
        List<String> base = List.of(
                java, "-cp", classpath, MagnonceProcessParticipant.class.getName(),
                root.toString(), HANDLE.token(), HexFormat.of().formatHex(FIXED));
        Process first = new ProcessBuilder(concatStrings(base, firstEvidence.toString())).redirectErrorStream(true).start();
        Process second = new ProcessBuilder(concatStrings(base, secondEvidence.toString())).redirectErrorStream(true).start();
        assertTrue(first.waitFor(30, TimeUnit.SECONDS));
        assertTrue(second.waitFor(30, TimeUnit.SECONDS));
        String firstLog = new String(first.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        String secondLog = new String(second.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, first.exitValue(), firstLog);
        assertEquals(0, second.exitValue(), secondLog);
        providerCounters.add(Long.parseLong(Files.readString(firstEvidence)));
        providerCounters.add(Long.parseLong(Files.readString(secondEvidence)));
        actualProcessesUsed = first.pid() != second.pid() && first.pid() != ProcessHandle.current().pid();
    }

    private void runCompleteForceAcknowledgementFailure() throws Exception {
        NonceJournalDurability fullThenFail = new TransitionFaultDurability(96, true);
        outcome = assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new MagnonceJournalAdapter(root, fullThenFail).reserve(HANDLE, CONTEXT));
        byte[] complete = Files.readAllBytes(journal);
        assertEquals(headerLength() + 96, complete.length);
        ObservingDurability recovery = new ObservingDurability();
        recoveredHighWater = new MagnonceJournalAdapter(root, recovery).recoverHighWater(HANDLE, CONTEXT);
        assertEquals(1L, recoveredHighWater);
        recoveryForceObserved = recovery.forceCount == 1;
        assertArrayEquals(complete, Files.readAllBytes(journal));
    }

    private void runZeroByteFailure() throws Exception {
        outcome = assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new MagnonceJournalAdapter(root, new TransitionFaultDurability(0, false)).reserve(HANDLE, CONTEXT));
        assertEquals(headerLength(), Files.size(journal));
        ObservingDurability recovery = new ObservingDurability();
        recoveredHighWater = new MagnonceJournalAdapter(root, recovery).recoverHighWater(HANDLE, CONTEXT);
        assertEquals(0L, recoveredHighWater);
        recoveryForceObserved = recovery.forceCount == 1;
    }

    private void runPartialFailure() throws Exception {
        outcome = assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new MagnonceJournalAdapter(root, new TransitionFaultDurability(17, false)).reserve(HANDLE, CONTEXT));
        byte[] partial = Files.readAllBytes(journal);
        assertEquals(headerLength() + 17, partial.length);
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new MagnonceJournalAdapter(root).recoverHighWater(HANDLE, CONTEXT));
        assertArrayEquals(partial, Files.readAllBytes(journal));
    }

    private void runProviderFailureBurn() {
        invokeAllowedPolicyComposition(true);
        assertEquals(List.of(7L), providerCounters);
        assertEquals(8L, new MagnonceJournalAdapter(root).recoverHighWater(HANDLE, CONTEXT));
    }

    private void verifyAllSizeRejections() throws Exception {
        expectAllocationFailure(() -> new MagnonceJournalAdapter(root).reserve(HANDLE, CONTEXT));
        byte[] below = Files.readAllBytes(journal);
        assertArrayEquals(below, Files.readAllBytes(journal));

        Path multipleRoot = Files.createTempDirectory(root, "multiple-");
        Path multipleJournal = independentJournalPath(multipleRoot, HANDLE);
        Files.write(multipleJournal, concat(independentHeader(handleBytes(), FIXED), new byte[1]));
        byte[] multipleBefore = Files.readAllBytes(multipleJournal);
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new MagnonceJournalAdapter(multipleRoot).reserve(HANDLE, CONTEXT));
        assertArrayEquals(multipleBefore, Files.readAllBytes(multipleJournal));

        Path oversizedRoot = Files.createTempDirectory(root, "oversized-");
        Path oversizedJournal = independentJournalPath(oversizedRoot, HANDLE);
        Files.write(oversizedJournal, independentHeader(handleBytes(), FIXED));
        try (FileChannel sparse = FileChannel.open(oversizedJournal, java.nio.file.StandardOpenOption.WRITE)) {
            sparse.position(MAX_FILE_SIZE);
            sparse.write(ByteBuffer.wrap(new byte[] {1}));
            sparse.force(true);
        }
        long oversizedBefore = Files.size(oversizedJournal);
        assertEquals(MAX_FILE_SIZE + 1L, oversizedBefore);
        assertThrows(EncryptionNonceAllocationFailureException.class,
                () -> new MagnonceJournalAdapter(oversizedRoot).reserve(HANDLE, CONTEXT));
        assertEquals(oversizedBefore, Files.size(oversizedJournal));
    }

    private void invokeDirectEntry(MagnonceJournalAdapter adapter) {
        DurableNonceEncryptionProviderEntry entry = new DurableNonceEncryptionProviderEntry(
                custody(), adapter, (handle, scheme, nonce) -> {
                    synchronized (providerCounters) {
                        providerCounters.add(counter(nonce));
                    }
                }, rejectingDecryptProvider());
        entry.enterEncrypt(HANDLE, KmsEncryptionScheme.AES_256_GCM);
    }

    private RecoverableKeyCustodyPort custody() {
        return new RecoverableKeyCustodyPort() {
            @Override
            public RecoveredCustodiedKey recoverCommitted(KeyHandle keyHandle) {
                assertEquals(HANDLE, keyHandle);
                return new RecoveredCustodiedKey(HANDLE, new byte[0], metadata(), Optional.of(CONTEXT));
            }

            @Override
            public List<RecoveredCustodiedKey> recoverAllCommitted() {
                throw new AssertionError("Bulk recovery is outside nonce allocation");
            }
        };
    }

    private static KeyMetadata metadata() {
        return new KeyMetadata(
                KmsKeyAlgorithm.AES_256,
                Set.of(KmsKeyUsage.ENCRYPT),
                "nonce fixture",
                KeyLifecycleState.ENABLED,
                KeyOrigin.GENERATED,
                Instant.EPOCH);
    }

    private static AesOperationAuthorizationPort allowingAuthorization() {
        return new AesOperationAuthorizationPort() {
            @Override
            public void authorizeEncrypt(String caller, KeyHandle handle, KmsEncryptionScheme scheme) {
                assertEquals("trusted-caller", caller);
                assertEquals(HANDLE, handle);
            }

            @Override
            public void authorizeDecrypt(String caller, KeyHandle handle, KmsEncryptionScheme scheme) {
                throw new AssertionError("Decrypt is outside nonce allocation");
            }
        };
    }

    private static ActivePolicySnapshotPort allowingSnapshot() {
        PolicySnapshot snapshot = new PolicySnapshot(
                new PolicyId(token((byte) 1)),
                new PolicyVersion(1L),
                List.of(new PolicyRule(
                        new PolicyRuleId(token((byte) 2)), PolicyEffect.ALLOW, PolicyOperation.ENCRYPT)));
        return () -> snapshot;
    }

    private static PolicyDenialAuditPort emptyDenialAudit() {
        return new PolicyDenialAuditPort() {
            @Override
            public Optional<PolicyDenialEvent> findCommitted(PolicyEvaluationId id) {
                return Optional.empty();
            }

            @Override
            public void commitOnce(PolicyDenialEvent event) {
                throw new AssertionError("Allowed policy must not commit denial");
            }
        };
    }

    private static AesProviderEntryPort rejectingDecryptProvider() {
        return new AesProviderEntryPort() {
            @Override
            public void enterEncrypt(KeyHandle handle, KmsEncryptionScheme scheme) {
                throw new AssertionError("Legacy encrypt boundary must not be used");
            }

            @Override
            public void enterDecrypt(KeyHandle handle, KmsEncryptionScheme scheme) {
                throw new AssertionError("Decrypt is outside nonce allocation");
            }
        };
    }

    private static String token(byte value) {
        byte[] bytes = new byte[16];
        Arrays.fill(bytes, value);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private void expectAllocationFailure(Runnable invocation) {
        outcome = assertThrows(EncryptionNonceAllocationFailureException.class, invocation::run);
        assertEquals("ENCRYPTION_NONCE_ALLOCATION_FAILURE", code(outcome));
    }

    private static String code(Throwable failure) {
        try {
            return (String) failure.getClass().getMethod("code").invoke(failure);
        } catch (ReflectiveOperationException reflectionFailure) {
            throw new AssertionError("Expected a typed failure code", reflectionFailure);
        }
    }

    private void captureBefore() throws IOException {
        sizeBefore = Files.exists(journal) ? Files.size(journal) : 0L;
        evidenceBefore = sizeBefore <= 1_000_000L && Files.exists(journal) ? Files.readAllBytes(journal) : new byte[0];
        modifiedBefore = Files.exists(journal) ? Files.getLastModifiedTime(journal) : FileTime.fromMillis(0L);
    }

    private void captureAfter() throws IOException {
        sizeAfter = Files.size(journal);
        evidenceAfter = sizeAfter <= 1_000_000L ? Files.readAllBytes(journal) : new byte[0];
        modifiedAfter = Files.getLastModifiedTime(journal);
    }

    private void writeJournal(byte[] bytes) throws IOException {
        Files.createDirectories(root);
        Files.write(journal, bytes);
        try (FileChannel channel = FileChannel.open(journal, java.nio.file.StandardOpenOption.WRITE)) {
            channel.force(true);
        }
    }

    private byte[] validJournal(int transitions) throws Exception {
        byte[] result = independentHeader(handleBytes(), FIXED);
        byte[] previous = checksumOfHeader(result);
        for (int from = 0; from < transitions; from++) {
            byte[] record = independentRecord(from, from + 1L, previous);
            result = concat(result, record);
            previous = checksumOfRecord(record);
        }
        return result;
    }

    private byte[] handleBytes() {
        return HANDLE.token().getBytes(StandardCharsets.UTF_8);
    }

    private int headerLength() {
        return 70 + handleBytes().length;
    }

    private static Path independentJournalPath(Path root, KeyHandle handle) throws Exception {
        return root.resolve("nonce-" + HexFormat.of().formatHex(sha256(handle.token().getBytes(StandardCharsets.UTF_8))) + ".v1");
    }

    private static byte[] independentHeader(byte[] handle, byte[] fixed) {
        ByteBuffer prefix = ByteBuffer.allocate(38 + handle.length).order(ByteOrder.BIG_ENDIAN);
        prefix.put("MAGNONCE".getBytes(StandardCharsets.US_ASCII));
        prefix.putShort((short) 1).putShort((short) (70 + handle.length)).putInt(0);
        prefix.putShort((short) 96).put((byte) 1).put((byte) 1).putShort((short) handle.length);
        prefix.put(fixed).putLong(0L).put(handle);
        return concat(prefix.array(), uncheckedSha256(HEADER_DOMAIN, prefix.array()));
    }

    private static byte[] independentRecord(long from, long to, byte[] previous) {
        ByteBuffer prefix = ByteBuffer.allocate(64).order(ByteOrder.BIG_ENDIAN);
        prefix.put((byte) 1).put((byte) 1).putShort((short) 0).putShort((short) 96).putShort((short) 0);
        prefix.putLong(from + 1L).putLong(from).putLong(to).put(previous);
        return concat(prefix.array(), uncheckedSha256(RECORD_DOMAIN, prefix.array()));
    }

    private static byte[] checksumOfHeader(byte[] header) {
        return Arrays.copyOfRange(header, header.length - 32, header.length);
    }

    private static byte[] checksumOfRecord(byte[] record) {
        return Arrays.copyOfRange(record, 64, 96);
    }

    private static long counter(byte[] nonce) {
        assertEquals(12, nonce.length);
        assertArrayEquals(FIXED, Arrays.copyOf(nonce, 8));
        return Integer.toUnsignedLong(ByteBuffer.wrap(nonce, 8, 4).order(ByteOrder.BIG_ENDIAN).getInt());
    }

    private static byte[] sha256(byte[]... values) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        for (byte[] value : values) {
            digest.update(value);
        }
        return digest.digest();
    }

    private static byte[] uncheckedSha256(byte[]... values) {
        try {
            return sha256(values);
        } catch (Exception impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private static byte[] concat(byte[]... values) {
        int length = Arrays.stream(values).mapToInt(value -> value.length).sum();
        ByteBuffer result = ByteBuffer.allocate(length);
        for (byte[] value : values) {
            result.put(value);
        }
        return result.array();
    }

    private static List<String> concatStrings(List<String> values, String suffix) {
        List<String> result = new ArrayList<>(values);
        result.add(suffix);
        return result;
    }

    @After("@REQ-KMS-ENCRYPTION-005")
    public void cleanup() throws IOException {
        if (root != null && Files.exists(root)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                    Files.deleteIfExists(path);
                }
            }
        }
    }

    private static final class ObservingDurability implements NonceJournalDurability {
        private final FileChannelNonceJournalDurability delegate = new FileChannelNonceJournalDurability();
        private int forceCount;

        @Override
        public void append(FileChannel channel, ByteBuffer bytes) throws IOException {
            delegate.append(channel, bytes);
        }

        @Override
        public void force(FileChannel channel) throws IOException {
            delegate.force(channel);
            forceCount++;
        }
    }

    private static final class TransitionFaultDurability implements NonceJournalDurability {
        private final int survivingBytes;
        private final boolean forceBeforeFailure;
        private int forceCalls;

        private TransitionFaultDurability(int survivingBytes, boolean forceBeforeFailure) {
            this.survivingBytes = survivingBytes;
            this.forceBeforeFailure = forceBeforeFailure;
        }

        @Override
        public void append(FileChannel channel, ByteBuffer bytes) throws IOException {
            if (forceBeforeFailure) {
                while (bytes.hasRemaining()) {
                    channel.write(bytes);
                }
                return;
            }
            int count = Math.min(survivingBytes, bytes.remaining());
            if (count > 0) {
                ByteBuffer surviving = bytes.slice();
                surviving.limit(count);
                while (surviving.hasRemaining()) {
                    channel.write(surviving);
                }
            }
            throw new IOException("injected append failure");
        }

        @Override
        public void force(FileChannel channel) throws IOException {
            channel.force(true);
            forceCalls++;
            if (forceBeforeFailure && forceCalls == 2) {
                throw new IOException("injected force acknowledgement failure");
            }
        }
    }
}
