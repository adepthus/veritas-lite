/-
  VeritasFormal.AuditV122
  Abstract state-machine proofs covering v1.2.2 security hardening:
    1. Hybrid v2 attestations (`veritas/challenge/v2`, `veritas/settle/v2`)
       binding classical + PQC signer key sets and `pqc_alg` under EUF-CMA,
    2. Dual-OR Anti-Self-Certification and caller allowlist overlap rejection,
    3. Caller-supplied verifier allowlist pinning blocking classical & PQC
       single-actor Sybil keys and promoting `expected_pqc_pubkey` /
       `expected_verifier_pqc_pubkeys` to `require_pqc = true`,
    4. Fail-closed directory manifest policy (`veritas_manifest_v1`: symlinks
       checked before skip-name filters by default; `--strict-tree` rejects
       bytecode `.pyc`/`.pyo`/`__pycache__`).
-/

import VeritasFormal.Primitives
import VeritasFormal.CheckV1

namespace VeritasFormal

-- ═══════════════════════════════════════════════════════════════════════════
-- PART A: v1.2.2 Hybrid v2 Attestations & Caller Verifier Allowlist Pinning
-- ═══════════════════════════════════════════════════════════════════════════

/-- External attestation wire scheme (`v1` classical BIP-340 vs `v2` hybrid BIP-340 + PQC). -/
inductive AttestationScheme where
  | v1
  | v2
  deriving DecidableEq, Repr

/-- Caller-supplied verification pinning policy (mirrors `veritas_ai_verify` / `veritas_check` v1.2.2). -/
structure VerifierPinPolicy where
  requirePqc : Bool
  expectedPqcPubkey : Option PubKey
  expectedVerifierBip : Option (List PubKey)
  expectedVerifierPqc : Option (List PubKey)
  deriving DecidableEq, Repr

/-- Pinning any PQC key promotes verification to `requirePqc = true`. -/
def VerifierPinPolicy.effectiveRequirePqc (pol : VerifierPinPolicy) : Bool :=
  pol.requirePqc || pol.expectedPqcPubkey.isSome || pol.expectedVerifierPqc.isSome

/-- Abstract external attestation record supporting both `v1` and `v2` hybrid bindings. -/
structure PinnedAttestationEvidence where
  targetState : VerifiabilityState
  scheme : AttestationScheme
  pqcAlg : String
  targetDigest : Digest
  evidenceRef : String
  resolutionHash : String
  bipAttestations : List Attestation
  pqcAttestations : List Attestation
  pqcBackendAvailable : Bool
  deriving DecidableEq, Repr

/-- Canonical `v1` signing message for classical attestations. -/
def v1AttestationMessage (ev : PinnedAttestationEvidence) : SignedMessage :=
  let dom := match ev.targetState with
    | .challenged => SigningDomain.challengeV1
    | _ => SigningDomain.settleV1
  { domain := dom
  , targetDigest := ev.targetDigest
  , payload := ev.evidenceRef ++ ":" ++ ev.resolutionHash
  }

/-- Canonical `v2` signing message binding signer key sets and `pqcAlg` into both sigs. -/
def v2AttestationMessage (ev : PinnedAttestationEvidence) : SignedMessage :=
  let dom := match ev.targetState with
    | .challenged => SigningDomain.challengeV2
    | _ => SigningDomain.settleV2
  let bipKeys := String.intercalate "," (ev.bipAttestations.map (·.pubkey))
  let pqcKeys := String.intercalate "," (ev.pqcAttestations.map (·.pubkey))
  { domain := dom
  , targetDigest := ev.targetDigest
  , payload := ev.pqcAlg ++ "|" ++ ev.evidenceRef ++ "|" ++ ev.resolutionHash ++
      "|" ++ bipKeys ++ "|" ++ pqcKeys
  }

def allBipValid (ca : CryptoAssumptions) (msg : SignedMessage) (atts : List Attestation) : Bool :=
  !atts.isEmpty && atts.all (fun a => ca.verifyBip340 a.pubkey msg a.sig)

def allPqcValid (ca : CryptoAssumptions) (msg : SignedMessage) (atts : List Attestation) : Bool :=
  !atts.isEmpty && atts.all (fun a => ca.verifyPqc a.pubkey msg a.sig)

def listOverlaps (xs ys : List PubKey) : Bool :=
  xs.any (fun x => x ∈ ys)

def allInAllowlist (atts : List Attestation) (allowlist : List PubKey) : Bool :=
  atts.all (fun a => a.pubkey ∈ allowlist)

def optListOverlaps (opt : Option (List PubKey)) (claimants : List PubKey) : Bool :=
  match opt with
  | some al => listOverlaps al claimants
  | none => false

def hasSelfCertViolation (claimantsBip claimantsPqc : List PubKey)
    (pol : VerifierPinPolicy) (ev : PinnedAttestationEvidence) : Bool :=
  claimantsBip.isEmpty ||
  ev.bipAttestations.any (fun a => a.pubkey ∈ claimantsBip) ||
  ev.pqcAttestations.any (fun a => a.pubkey ∈ claimantsPqc) ||
  optListOverlaps pol.expectedVerifierBip claimantsBip ||
  optListOverlaps pol.expectedVerifierPqc claimantsPqc

def attestationSigsValid (ca : CryptoAssumptions) (ev : PinnedAttestationEvidence) : Bool :=
  match ev.scheme with
  | .v1 => allBipValid ca (v1AttestationMessage ev) ev.bipAttestations
  | .v2 =>
      let msg := v2AttestationMessage ev
      allBipValid ca msg ev.bipAttestations && allPqcValid ca msg ev.pqcAttestations

def optAllowlistMatches (opt : Option (List PubKey)) (atts : List Attestation) : Bool :=
  match opt with
  | some al => allInAllowlist atts al
  | none => true

def allowlistsSatisfied (pol : VerifierPinPolicy) (ev : PinnedAttestationEvidence) : Bool :=
  optAllowlistMatches pol.expectedVerifierBip ev.bipAttestations &&
  optAllowlistMatches pol.expectedVerifierPqc ev.pqcAttestations

/--
  Fail-closed validator for `v1`/`v2` external attestations with Dual-OR
  Anti-Self-Certification, PQC pin promotion, and caller verifier allowlists.
-/
def validatePinnedAttestation
    (ca : CryptoAssumptions)
    (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey)
    (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence) : CheckReason :=
  if ev.targetState == .unverified then
    if pol.expectedVerifierPqc.isSome then
      .pqcRequiredDowngradeRejected
    else if pol.expectedVerifierBip.isSome then
      .signature
    else
      .ok
  else if hasSelfCertViolation claimantsBip claimantsPqc pol ev then
    .selfCertified
  else if ev.targetDigest != expectedDigest then
    .signature
  else if pol.effectiveRequirePqc && ev.scheme == .v1 then
    .pqcRequiredDowngradeRejected
  else if ev.scheme == .v2 && !ev.pqcBackendAvailable then
    .pqcBackendUnavailable
  else if !attestationSigsValid ca ev then
    .signature
  else if !allowlistsSatisfied pol ev then
    .signature
  else
    .ok

/-- Theorem A1: Dual-OR Anti-Self-Certification blocks any classical or PQC claimant overlap. -/
theorem v2_dual_anti_self_certification
    (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey) (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence)
    (hNotUnv : ev.targetState ≠ .unverified)
    (hOverlap :
      (∃ a ∈ ev.bipAttestations, a.pubkey ∈ claimantsBip) ∨
      (∃ a ∈ ev.pqcAttestations, a.pubkey ∈ claimantsPqc)) :
    validatePinnedAttestation ca expectedDigest claimantsBip claimantsPqc pol ev = .selfCertified := by
  have hUnvFalse : (ev.targetState == .unverified) = false := by
    cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
  have hSelf : hasSelfCertViolation claimantsBip claimantsPqc pol ev = true := by
    unfold hasSelfCertViolation
    rcases hOverlap with ⟨a, haMem, haCl⟩ | ⟨a, haMem, haCl⟩
    · have hBip : ev.bipAttestations.any (fun x => x.pubkey ∈ claimantsBip) = true := by
        rw [List.any_eq_true]
        exact ⟨a, haMem, decide_eq_true haCl⟩
      simp [hBip]
    · have hPqc : ev.pqcAttestations.any (fun x => x.pubkey ∈ claimantsPqc) = true := by
        rw [List.any_eq_true]
        exact ⟨a, haMem, decide_eq_true haCl⟩
      simp [hPqc]
  simp [validatePinnedAttestation, hUnvFalse, hSelf]

/-- Theorem A2: Caller allowlist overlapping any claimant key (classical or PQC) fails with `.selfCertified`. -/
theorem v2_allowlist_overlap_rejected
    (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey) (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence)
    (hNotUnv : ev.targetState ≠ .unverified)
    (hOverlap :
      (∃ al k, pol.expectedVerifierBip = some al ∧ k ∈ al ∧ k ∈ claimantsBip) ∨
      (∃ al k, pol.expectedVerifierPqc = some al ∧ k ∈ al ∧ k ∈ claimantsPqc)) :
    validatePinnedAttestation ca expectedDigest claimantsBip claimantsPqc pol ev = .selfCertified := by
  have hUnvFalse : (ev.targetState == .unverified) = false := by
    cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
  have hSelf : hasSelfCertViolation claimantsBip claimantsPqc pol ev = true := by
    unfold hasSelfCertViolation optListOverlaps
    rcases hOverlap with ⟨al, k, hEq, hkAl, hkCl⟩ | ⟨al, k, hEq, hkAl, hkCl⟩
    · have hOv : listOverlaps al claimantsBip = true := by
        unfold listOverlaps
        rw [List.any_eq_true]
        exact ⟨k, hkAl, decide_eq_true hkCl⟩
      simp [hEq, hOv]
    · have hOv : listOverlaps al claimantsPqc = true := by
        unfold listOverlaps
        rw [List.any_eq_true]
        exact ⟨k, hkAl, decide_eq_true hkCl⟩
      simp [hEq, hOv]
  simp [validatePinnedAttestation, hUnvFalse, hSelf]

/-- Theorem A3: Pinning `expectedPqcPubkey` or `expectedVerifierPqc` (or `requirePqc`) rejects `v1` downgrade. -/
theorem v2_pqc_pin_promotes_and_rejects_v1_downgrade
    (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey) (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence)
    (hNotUnv : ev.targetState ≠ .unverified)
    (hV1 : ev.scheme = .v1)
    (hPqcPolicy : pol.requirePqc = true ∨ pol.expectedPqcPubkey.isSome = true ∨ pol.expectedVerifierPqc.isSome = true) :
    validatePinnedAttestation ca expectedDigest claimantsBip claimantsPqc pol ev ≠ .ok := by
  have hUnvFalse : (ev.targetState == .unverified) = false := by
    cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
  have hEff : pol.effectiveRequirePqc = true := by
    unfold VerifierPinPolicy.effectiveRequirePqc
    rcases hPqcPolicy with h | h | h <;> simp [h]
  unfold validatePinnedAttestation
  simp only [hUnvFalse, Bool.false_eq_true, ↓reduceIte, hEff, hV1, beq_self_eq_true, Bool.and_self]
  by_cases h1 : hasSelfCertViolation claimantsBip claimantsPqc pol ev = true
  · simp [h1]
  · by_cases h2 : (ev.targetDigest != expectedDigest) = true
    · simp [h1, h2]
    · simp [h1, h2]

/-- Theorem A4: Any classical Sybil key outside caller allowlist is rejected even with valid EUF-CMA signature. -/
theorem v2_sybil_key_blocked_by_allowlist
    (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey) (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence) (alBip : List PubKey) (sybil : Attestation)
    (hNotUnv : ev.targetState ≠ .unverified)
    (hAl : pol.expectedVerifierBip = some alBip)
    (hMem : sybil ∈ ev.bipAttestations)
    (hNotInAl : sybil.pubkey ∉ alBip) :
    validatePinnedAttestation ca expectedDigest claimantsBip claimantsPqc pol ev ≠ .ok := by
  have hUnvFalse : (ev.targetState == .unverified) = false := by
    cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
  have hPinFalse : allInAllowlist ev.bipAttestations alBip = false := by
    unfold allInAllowlist
    cases hAll : ev.bipAttestations.all (fun a => a.pubkey ∈ alBip) with
    | false => rfl
    | true =>
        exfalso
        have hIn := (List.all_eq_true.mp hAll) sybil hMem
        exact hNotInAl (of_decide_eq_true hIn)
  have hAlFalse : allowlistsSatisfied pol ev = false := by
    simp [allowlistsSatisfied, optAllowlistMatches, hAl, hPinFalse]
  unfold validatePinnedAttestation
  simp only [hUnvFalse, Bool.false_eq_true, ↓reduceIte, hAlFalse, Bool.not_false]
  by_cases h1 : hasSelfCertViolation claimantsBip claimantsPqc pol ev = true
  · simp [h1]
  · by_cases h2 : (ev.targetDigest != expectedDigest) = true
    · simp [h1, h2]
    · by_cases h3 : (pol.effectiveRequirePqc && ev.scheme == .v1) = true
      · simp [h1, h2, h3]
      · by_cases h4 : (ev.scheme == .v2 && !ev.pqcBackendAvailable) = true
        · simp [h1, h2, h3, h4]
        · by_cases h5 : (!attestationSigsValid ca ev) = true
          · simp [h1, h2, h3, h4, h5]
          · simp [h1, h2, h3, h4, h5]

/-- Theorem A5: Any PQC Sybil key outside caller PQC allowlist is rejected even with valid EUF-CMA signature. -/
theorem v2_pqc_sybil_key_blocked_by_allowlist
    (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey) (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence) (alPqc : List PubKey) (sybil : Attestation)
    (hNotUnv : ev.targetState ≠ .unverified)
    (hAl : pol.expectedVerifierPqc = some alPqc)
    (hMem : sybil ∈ ev.pqcAttestations)
    (hNotInAl : sybil.pubkey ∉ alPqc) :
    validatePinnedAttestation ca expectedDigest claimantsBip claimantsPqc pol ev ≠ .ok := by
  have hUnvFalse : (ev.targetState == .unverified) = false := by
    cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
  have hPinFalse : allInAllowlist ev.pqcAttestations alPqc = false := by
    unfold allInAllowlist
    cases hAll : ev.pqcAttestations.all (fun a => a.pubkey ∈ alPqc) with
    | false => rfl
    | true =>
        exfalso
        have hIn := (List.all_eq_true.mp hAll) sybil hMem
        exact hNotInAl (of_decide_eq_true hIn)
  have hAlFalse : allowlistsSatisfied pol ev = false := by
    simp [allowlistsSatisfied, optAllowlistMatches, hAl, hPinFalse]
  unfold validatePinnedAttestation
  simp only [hUnvFalse, Bool.false_eq_true, ↓reduceIte, hAlFalse, Bool.not_false]
  by_cases h1 : hasSelfCertViolation claimantsBip claimantsPqc pol ev = true
  · simp [h1]
  · by_cases h2 : (ev.targetDigest != expectedDigest) = true
    · simp [h1, h2]
    · by_cases h3 : (pol.effectiveRequirePqc && ev.scheme == .v1) = true
      · simp [h1, h2, h3]
      · by_cases h4 : (ev.scheme == .v2 && !ev.pqcBackendAvailable) = true
        · simp [h1, h2, h3, h4]
        · by_cases h5 : (!attestationSigsValid ca ev) = true
          · simp [h1, h2, h3, h4, h5]
          · simp [h1, h2, h3, h4, h5]

/-- Theorem A6: Under EUF-CMA, substituting signer key sets or `pqcAlg` breaks `v2` settlement verification. -/
theorem v2_settle_key_binding_anti_substitution_under_euf_cma
    (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimantsBip claimantsPqc : List PubKey) (pol : VerifierPinPolicy)
    (ev : PinnedAttestationEvidence) (origMsg : SignedMessage)
    (hNotUnv : ev.targetState ≠ .unverified)
    (hV2 : ev.scheme = .v2)
    (hMsgDiff : v2AttestationMessage ev ≠ origMsg)
    (hPqcLogOnlyOrig : ∀ e ∈ ca.pqcLog, e.msg = origMsg) :
    validatePinnedAttestation ca expectedDigest claimantsBip claimantsPqc pol ev ≠ .ok := by
  have hUnvFalse : (ev.targetState == .unverified) = false := by
    cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
  have hPqcFalse : allPqcValid ca (v2AttestationMessage ev) ev.pqcAttestations = false := by
    unfold allPqcValid
    cases hAtts : ev.pqcAttestations with
    | nil => rfl
    | cons a rest =>
        cases hVer : ca.verifyPqc a.pubkey (v2AttestationMessage ev) a.sig with
        | false => simp [hVer]
        | true =>
            exfalso
            have hInLog := ca.eufCmaPqc a.pubkey (v2AttestationMessage ev) a.sig hVer
            have hEq := hPqcLogOnlyOrig ⟨a.pubkey, v2AttestationMessage ev⟩ hInLog
            exact hMsgDiff hEq
  have hSigsFalse : attestationSigsValid ca ev = false := by
    simp [attestationSigsValid, hV2, hPqcFalse]
  unfold validatePinnedAttestation
  simp only [hUnvFalse, Bool.false_eq_true, ↓reduceIte, hSigsFalse, Bool.not_false]
  by_cases h1 : hasSelfCertViolation claimantsBip claimantsPqc pol ev = true
  · simp [h1]
  · by_cases h2 : (ev.targetDigest != expectedDigest) = true
    · simp [h1, h2]
    · by_cases h3 : (pol.effectiveRequirePqc && ev.scheme == .v1) = true
      · simp [h1, h2, h3]
      · by_cases h4 : (ev.scheme == .v2 && !ev.pqcBackendAvailable) = true
        · simp [h1, h2, h3, h4]
        · simp [h1, h2, h3, h4]

-- ═══════════════════════════════════════════════════════════════════════════
-- PART B: v1.2.2 Directory Manifest Policy (`veritas_manifest_v1`)
-- ═══════════════════════════════════════════════════════════════════════════

inductive TreeEntryKind where
  | regular
  | symlink
  | nonRegular
  deriving DecidableEq, Repr

structure TreeEntry where
  name : String
  isBytecodeName : Bool
  isSkipDirName : Bool
  kind : TreeEntryKind
  deriving DecidableEq, Repr

structure ManifestPolicy where
  rejectSymlinks : Bool
  strictNoBytecode : Bool
  deriving DecidableEq, Repr

/-- Default `v1.2.2` manifest policy: fail closed on symlinks (compatible with desktop bytecode skip). -/
def defaultManifestPolicy : ManifestPolicy :=
  { rejectSymlinks := true, strictNoBytecode := false }

/-- Strict `--strict-tree` manifest policy (recommended for open-weight LLM directories). -/
def strictManifestPolicy : ManifestPolicy :=
  { rejectSymlinks := true, strictNoBytecode := true }

inductive ManifestCheckResult where
  | ok
  | rejectedSymlink
  | rejectedBytecode
  | rejectedNonRegular
  deriving DecidableEq, Repr

/--
  Mirrors `veritas_manifest.iter_manifest_files()`:
  symlink check runs BEFORE skip-dir and bytecode-name filters so symlinks
  named `evil.pyc`, `__pycache__`, or `.git` can never bypass `rejectSymlinks`.
-/
def checkManifestEntry (pol : ManifestPolicy) (e : TreeEntry) : ManifestCheckResult :=
  match e.kind with
  | .symlink =>
      if pol.rejectSymlinks then .rejectedSymlink else .ok
  | .nonRegular =>
      if pol.strictNoBytecode || pol.rejectSymlinks then .rejectedNonRegular else .ok
  | .regular =>
      if e.isBytecodeName then
        if pol.strictNoBytecode then .rejectedBytecode else .ok
      else
        .ok

def checkManifestTree (pol : ManifestPolicy) : List TreeEntry → ManifestCheckResult
  | [] => .ok
  | e :: rest =>
      match checkManifestEntry pol e with
      | .ok => checkManifestTree pol rest
      | err => err

private theorem checkManifestTree_ne_ok_of_bad_entry
    (pol : ManifestPolicy) (tree : List TreeEntry) (e : TreeEntry)
    (hMem : e ∈ tree) (hBad : checkManifestEntry pol e ≠ .ok) :
    checkManifestTree pol tree ≠ .ok := by
  induction tree with
  | nil => cases hMem
  | cons hd tl ih =>
      simp only [checkManifestTree]
      cases hMem with
      | head =>
          cases hRes : checkManifestEntry pol e with
          | ok => exact absurd hRes hBad
          | rejectedSymlink => simp
          | rejectedBytecode => simp
          | rejectedNonRegular => simp
      | tail _ hTl =>
          cases checkManifestEntry pol hd with
          | ok => exact ih hTl
          | rejectedSymlink => simp
          | rejectedBytecode => simp
          | rejectedNonRegular => simp

/-- Theorem B1: Default v1.2.2 manifest policy rejects ANY symlink regardless of `.pyc`/`__pycache__`/`.git` naming. -/
theorem manifest_default_rejects_any_symlink_regardless_of_name
    (tree : List TreeEntry) (e : TreeEntry)
    (hMem : e ∈ tree) (hSym : e.kind = .symlink) :
    checkManifestTree defaultManifestPolicy tree ≠ .ok := by
  apply checkManifestTree_ne_ok_of_bad_entry defaultManifestPolicy tree e hMem
  simp [checkManifestEntry, defaultManifestPolicy, hSym]

/-- Theorem B2: `--strict-tree` manifest policy rejects ANY `.pyc`/`.pyo`/`__pycache__` entry. -/
theorem manifest_strict_tree_rejects_any_bytecode
    (tree : List TreeEntry) (e : TreeEntry)
    (hMem : e ∈ tree) (hBc : e.isBytecodeName = true) :
    checkManifestTree strictManifestPolicy tree ≠ .ok := by
  apply checkManifestTree_ne_ok_of_bad_entry strictManifestPolicy tree e hMem
  cases hk : e.kind <;> simp [checkManifestEntry, strictManifestPolicy, hk, hBc]

-- ═══════════════════════════════════════════════════════════════════════════
-- NON-VACUITY WITNESSES
-- ═══════════════════════════════════════════════════════════════════════════

def witnessV2PinnedEvidence (targetDigest : Digest) : PinnedAttestationEvidence :=
  { targetState := .settledByOracle
  , scheme := .v2
  , pqcAlg := "SLH-DSA-SHA2-128s"
  , targetDigest := targetDigest
  , evidenceRef := "audit_ref_v2"
  , resolutionHash := "res_hash_v2"
  , bipAttestations := [⟨"auditor_bip_pk", "auditor_bip_sig"⟩]
  , pqcAttestations := [⟨"auditor_pqc_pk", "auditor_pqc_sig"⟩]
  , pqcBackendAvailable := true
  }

def witnessPinnedV2Policy : VerifierPinPolicy :=
  { requirePqc := true
  , expectedPqcPubkey := some "author_pqc_pk"
  , expectedVerifierBip := some ["auditor_bip_pk"]
  , expectedVerifierPqc := some ["auditor_pqc_pk"]
  }

theorem non_vacuity_v2_pinned_oracle_accepted
    (ca : CryptoAssumptions)
    (hBip : ca.verifyBip340 "auditor_bip_pk"
      (v2AttestationMessage (witnessV2PinnedEvidence "digest_v2")) "auditor_bip_sig" = true)
    (hPqc : ca.verifyPqc "auditor_pqc_pk"
      (v2AttestationMessage (witnessV2PinnedEvidence "digest_v2")) "auditor_pqc_sig" = true) :
    validatePinnedAttestation ca "digest_v2" ["author_bip_pk"] ["author_pqc_pk"]
      witnessPinnedV2Policy (witnessV2PinnedEvidence "digest_v2") = .ok := by
  have hBip' := hBip
  have hPqc' := hPqc
  simp only [witnessV2PinnedEvidence] at hBip' hPqc'
  simp [validatePinnedAttestation, witnessV2PinnedEvidence, witnessPinnedV2Policy,
    hasSelfCertViolation, optListOverlaps, VerifierPinPolicy.effectiveRequirePqc,
    attestationSigsValid, allowlistsSatisfied, optAllowlistMatches,
    listOverlaps, allBipValid, allPqcValid, allInAllowlist, hBip', hPqc']

theorem non_vacuity_clean_model_manifest_accepted :
    checkManifestTree strictManifestPolicy
      [ { name := "weights.safetensors", isBytecodeName := false, isSkipDirName := false, kind := .regular }
      , { name := "config.json", isBytecodeName := false, isSkipDirName := false, kind := .regular }
      ] = .ok := by
  rfl

end VeritasFormal
