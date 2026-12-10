package com.magrathea.trustengine.nonceallocation005;

import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.en.Given;
import io.cucumber.java.en.Then;
import io.cucumber.java.en.When;

/** Thin Cucumber glue for the 37-case durable Nonce Authority v1 allocation matrix. */
public final class KmsNonceAllocationSteps {
    private NonceAllocationScenarioDriver driver;

    @Given("a canonical KeyHandle has 1 through 255 strict UTF-8 bytes whose strict decode and re-encode equal the original bytes without normalization")
    public void canonicalHandle() throws Exception {
        driver = new NonceAllocationScenarioDriver();
        driver.canonicalHandle();
    }

    @Given("its sole per-key directory basename is exact ASCII {string} followed by D and {string}, where D is the 64 lowercase hexadecimal SHA-256 digest of ASCII {string} followed by the unsigned-u16 network-byte-order KeyHandle length and the exact KeyHandle bytes, directly below the selected normalized Nonce Authority root")
    public void canonicalDirectory(String prefix, String suffix, String domain) {
        driver.canonicalDirectory(prefix, suffix, domain);
    }

    @Given("the configured root and per-key directory are real owner-only POSIX directories with exact mode 0700, no access-granting ACL, and no symbolic-link path component")
    public void ownerOnlyRootAndDirectory() throws Exception {
        driver.ownerOnlyRootAndDirectory();
    }

    @Given("after completed initialization the directory has exactly one non-dot authority entry unless the matrix precondition explicitly describes initialization, absence, collision, or invalid inventory")
    public void boundedInventoryContract() {
        driver.boundedInventoryContract();
    }

    @Given("every recognized authority basename matches exactly {string}")
    public void canonicalAuthorityRegex(String regex) throws Exception {
        driver.canonicalAuthorityRegex(regex);
    }

    @Given("decimalCounter is exactly ten zero-padded ASCII decimal digits for nextCounter 0000000000 through 4294967296, the UUID is canonical lowercase UUIDv4 text, and stateChecksum is exactly 64 lowercase hexadecimal SHA-256 digits")
    public void canonicalStateFields() throws Exception {
        driver.canonicalStateFields();
    }

    @Given("every successful transition uses a fresh UUIDv4 whose version bits are 0100 and RFC 4122 variant bits are 10")
    public void uuidV4Boundary() {
        driver.uuidV4Boundary();
    }

    @Given("OPEN permits nextCounter n only from 0 through 4294967295, with reservation successor OPEN\\(n + 1) except final successor CLOSED\\(4294967296), lifecycle closure has only successor CLOSED\\(n) without consuming n, and CLOSED permits nextCounter only from 0 through 4294967296 and has no successor")
    public void stateMachineDelegatesToDomain() {
        driver.stateMachineDelegatesToDomain();
    }

    @Given("the immutable authority file has exactly these unsigned network-byte-order fields in order:")
    public void authorityLayout(DataTable table) throws Exception {
        driver.authorityLayout(table);
    }

    @Given("authorityChecksum equals SHA-256 of ASCII {string} followed by every authority byte from magic through the final KeyHandle byte exactly as stored")
    public void authorityChecksum(String domain) throws Exception {
        driver.authorityChecksum(domain);
    }

    @Given("stateChecksum equals lowercase hexadecimal SHA-256 of ASCII {string} followed by authorityChecksum, state byte 0x00 for OPEN or 0x01 for CLOSED, unsigned-u64 network-byte-order nextCounter, and the 16 decoded UUID bytes, exactly in that order")
    public void stateChecksum(String domain) throws Exception {
        driver.stateChecksum(domain);
    }

    @Given("the complete authority is exactly 60 through 314 bytes, an owner-only non-symbolic-link regular file with exact mode 0600, link count one, no access-granting ACL, and stable identity across no-follow open and validation")
    public void boundedAuthorityMetadataContract() throws Exception {
        driver.boundedAuthorityMetadataContract();
    }

    @Given("the authority bytes are written and forced once during initialization and never mutate during reservation, closure, or recovery")
    public void immutableAuthorityContract() throws Exception {
        driver.immutableAuthorityContract();
    }

    @Given("the checksum-valid authority binds the exact canonical KeyHandle, generated 8-byte fixedField, and initialNextCounter 0 from live schema-3 custody")
    public void custodyBindingContract() {
        driver.custodyBindingContract();
    }

    @Given("initialization creates the owner-only per-key directory and fsyncs the configured root, then writes and forces the initial OPEN\\(0000000000) authority and fsyncs its directory before durable KEY_CREATED, ENABLED, or key-publication response")
    public void initializationOrderContract() {
        driver.initializationOrderContract();
    }

    @Given("every reservation follows authorization, lifecycle, intrinsic ENCRYPT usage, and configured ENCRYPT policy and then revalidates containment, custody, lifecycle, directory identity, sole entry, canonical filename, immutable bytes, ownership, permissions, links, ACL, and filesystem qualification")
    public void admissionCompositionContract() {
        driver.admissionCompositionContract();
    }

    @Given("exactly one active KMS process on one host owns allocation, lifecycle closure, startup, and recovery for this authority")
    public void oneProcessBoundary() {
        driver.oneProcessBoundary();
    }

    @Given("the selected operating system, Java or native boundary, mount, and host-local storage stack are explicitly qualified for non-replacing atomic same-directory rename of the exact observed source and crash persistence after containing-directory fsync")
    public void qualifiedStorageBoundary() throws Exception {
        driver.qualifiedStorageBoundary();
    }

    @Given("^the matrix case is \\\"([^\\\"]+)\\\" with precondition \\\"(.*)\\\"$")
    public void matrixCase(String matrixCase, String exactPrecondition) throws Exception {
        driver.matrixCase(matrixCase, exactPrecondition);
    }

    @When("KMS performs {string}")
    public void perform(String exactAction) throws Exception {
        driver.perform(exactAction);
    }

    @Then("the AES encryption provider is invoked {word} times")
    public void providerInvokedWord(String count) {
        driver.providerInvokedWord(count);
    }

    @Then("the AES encryption provider is invoked exactly {word} time after directory fsync")
    public void providerOnceAfterFsync(String expected) {
        driver.providerOnceAfterFsync(expected);
    }

    @Then("the AES encryption provider is invoked exactly {word} times, once for each directory-fsynced reservation")
    public void providerTwiceAfterFsync(String expected) {
        driver.providerTwiceAfterFsync(expected);
    }

    @Then("^the AES encryption provider is invoked exactly one(?: additional)? time(?: for the retry after its own directory fsync| after the later successor fsync| after a fresh reservation fsync)?$")
    public void providerExactlyOneVariant() {
        driver.providerExactlyOneVariant();
    }

    @Then("the AES encryption provider is invoked exactly M times, once per acknowledged successor fsync")
    public void providerManyAfterFsync() {
        driver.providerManyAfterFsync();
    }

    @Then("the AES encryption provider is invoked at most once for the earlier admitted operation and never for later admission")
    public void providerBeforeClosureOnly() {
        driver.providerBeforeClosureOnly();
    }

    @Then("the AES encryption provider is invoked only for operations admitted before the closure boundary")
    public void providerBeforeDestructionOnly() {
        driver.providerBeforeDestructionOnly();
    }

    @Then("the AES encryption provider is invoked zero encryption-provider times")
    public void noEncryptionProviderForDecrypt() {
        driver.noEncryptionProviderForDecrypt();
    }

    @Then("the AES encryption provider is invoked zero times unless a prior directory-fsynced reservation had already entered the provider")
    public void uniformFailureProviderBoundary() {
        driver.uniformFailureProviderBoundary();
    }

    @Then("a reservation from OPEN\\(n) renames that same observed source to the absent OPEN\\(n + 1) successor, or from final OPEN\\(4294967295) to CLOSED\\(4294967296), before constructing fixedField followed by unsigned big-endian u32 n")
    public void exactSourceReservationContract() {
        driver.exactSourceReservationContract();
    }

    @Then("only a positively classified missing observed source is stale-retried after discarding n and fully revalidating the one current bounded authority; UUID collision, target collision, or any other rename result fails closed")
    public void staleRetryClassification() {
        driver.staleRetryClassification();
    }

    @Then("every successful rename is followed by acknowledged fsync of that same containing per-key directory before provider entry, output, lifecycle completion, or reuse")
    public void renameThenFsync() {
        driver.renameThenFsync();
    }

    @Then("an uncertain rename or fsync acknowledgement withholds provider entry and output until bounded recovery finds only the checksum-valid old source or only its checksum-valid successor and acknowledges containing-directory fsync")
    public void uncertainTransitionWithholds() {
        driver.uncertainTransitionWithholds();
    }

    @Then("startup and recovery inspect one canonical filename and one immutable authority of at most {int} bytes in constant work independent of nextCounter and never read reservation history")
    public void constantWork(int maximumBytes) throws Exception {
        driver.constantWork(maximumBytes);
    }

    @Then("every non-exhaustion initialization, path, inventory, ownership, permission, ACL, link, type, containment, device, I\\/O, rename, fsync, parse, UTF-{int}, range, state, binding, checksum, ambiguity, unsupported-format, lifecycle-closed, or integrity failure at the encryption allocator boundary returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE")
    public void uniformAllocationFailure(int utfBits) {
        driver.uniformAllocationFailure(utfBits);
    }

    @Then("only fully valid CLOSED\\({long}) returns exactly ENCRYPTION_NONCE_EXHAUSTED for ENCRYPT, without reset, wrap, reopening, provider entry, or effect on otherwise eligible historical DECRYPT")
    public void terminalOnly(long terminal) {
        driver.terminalOnly(terminal);
    }

    @Then("disablement and destruction close admission by exact-source OPEN\\(n) to CLOSED\\(n) rename without consuming n, fsync the directory, drain earlier admitted operations, and never recover CLOSED back to OPEN")
    public void lifecycleClosureContract() throws Exception {
        driver.lifecycleClosureContract();
    }

    @Then("the unsupported legacy no-migration input is the former append-journal regular file named exact ASCII {string} followed by lowercase hexadecimal SHA-{int} of the raw exact KeyHandle bytes and {string}; it and every growing, legacy, alternate, imported, or partially recognized Nonce Authority representation are rejected without migration, replay, repair, fallback, or reinterpretation, and every former branded MAGNONCE namespace representation is rejected as unsupported pre-release input under the same no-compatibility, no-migration rule")
    public void legacyRejected(String prefix, int bits, String suffix) throws Exception {
        driver.legacyRejected(prefix, bits, suffix);
    }

    @Then("the strict owner-only boundary rejects symlinks, hard links, extra entries, aliases, identity changes, unqualified local filesystems, shared or remote filesystems, unsupported rename semantics, and unsupported directory-fsync semantics")
    public void strictBoundary() {
        driver.strictBoundary();
    }

    @Then("UUIDv4 has no nonce, key, lifecycle, authorization, policy, operation, idempotency, audit, uniqueness-evidence, or replay meaning, and no reservation history is stored")
    public void uuidHasNoExternalMeaning() throws Exception {
        driver.uuidHasNoExternalMeaning();
    }

    @Then("Nonce Authority v1 claims no migration, multi-process, multi-node, cross-host, NFS, shared-filesystem, active-standby, failover, distributed-allocation, hostile-writer, privileged-mutation, rollback, snapshot, clone, backup, restore, exact-result-replay, response-loss-replay, valid-envelope-anti-replay, HSM, FIPS, assurance, or compliance guarantee")
    public void exactNonclaims() {
        driver.exactNonclaims();
    }

    @Then("^KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE(?: without classifying the collision as stale source| rather than exhaustion)?$")
    public void exactAllocationFailureOutcome() throws Exception {
        driver.exactAllocationFailureOutcome();
    }

    @Then("no unsafe path or entry is followed, trusted, renamed, or modified")
    public void exactUnsafeEvidencePreservation() {
        driver.exactUnsafeEvidencePreservation();
    }

    @Then("the device or filesystem is never promoted from POSIX naming alone and no transition is trusted")
    public void exactQualificationEvidence() {
        driver.exactQualificationEvidence();
    }

    @Then("no counter or output is released")
    public void exactNoCounterOrOutputReleased() {
        driver.exactNoCounterOrOutputReleased();
    }

    @Then("no counter, output, key-publication response, disablement, or destruction completion is released")
    public void exactNoStorageBoundaryRelease() {
        driver.exactNoStorageBoundaryRelease();
    }

    @Then("^(?!a canonical KeyHandle|a MAGRAEAD version 1 envelope uses Unicode KeyHandle|infrastructure encodes the MAGRAEAD envelope|the envelope keyHandle field contains|parsing the envelope preserves|the MAGRAEAD KeyHandle text contains|infrastructure encodes MAGRAEAD KeyHandle text directly|malformed UTF-16 is rejected before envelope bytes or AAD are produced|the Nonce Authority v1 keyHandle field contains|parsing that authority preserves|the Nonce Authority v1 key-handle text contains|the Nonce Authority v1 text encoder rejects|the Nonce Authority v1 directory basename is derived|the Nonce Authority v1 directory key-handle text contains|the Nonce Authority v1 directory text encoder rejects|its sole per-key|the configured root|after completed initialization|every recognized authority|decimalCounter|every successful transition|OPEN permits|the immutable authority file|authorityChecksum|stateChecksum|the complete authority|the authority bytes|the checksum-valid authority|initialization creates|every reservation follows|exactly one active KMS|the selected operating system|the matrix case|KMS performs|KMS returns exactly ENCRYPTION_NONCE_ALLOCATION_FAILURE|the AES encryption provider is invoked |no unsafe path or entry is followed|the device or filesystem is never promoted|no counter or output is released|no counter, output, key-publication response|a reservation from OPEN|only a positively classified|every successful rename|an uncertain rename|startup and recovery|every non-exhaustion|only fully valid CLOSED|disablement and destruction|the unsupported legacy|the strict owner-only|UUIDv4 has no|Nonce Authority v1 claims no)(.+)$")
    public void substitutedOutcome(String text) throws Exception {
        driver.substitutedOutcome(text);
    }

    @After("@REQ-KMS-ENCRYPTION-005")
    public void close() throws Exception {
        if (driver != null) {
            driver.close();
        }
    }
}
