/-
  VeritasFormal.CheckV1
  Abstract state-machine model and machine-checked proofs for CHECK-V1,
  Epistemic Mass orthogonality, Anti-Self-Certification, Quorum/Window rules,
  and Cross-Domain / Anti-Transplant binding.
-/

import VeritasFormal.Primitives

namespace VeritasFormal

/-- Proof-of-Work irreversibility telemetry (`M_irreversibility`). -/
structure IrreversibilitySection where
  paramsVersion : String
  confirmationsBtc : Nat
  feeSats : Nat
  fidelityBondSats : Nat
  scoreValid : Bool
  deriving DecidableEq, Repr

/-- Individual verifier/quorum/challenger signature entry. -/
structure Attestation where
  pubkey : PubKey
  sig : Sig
  deriving DecidableEq, Repr

/-- External verification evidence block (`m_verifiability`). -/
structure VerifiabilityEvidence where
  targetState : VerifiabilityState
  mechanism : Option Mechanism
  evidenceRef : String
  resolutionHash : String
  windowBlocks : Nat
  targetDigest : Digest
  attestations : List Attestation
  unverifiedNoticePresent : Bool
  deriving DecidableEq, Repr

/-- Bundle `epistemic_mass` representation distinguishing scalar attacks vs canonical two-component form. -/
inductive MassField where
  | missing
  | scalarAttack
  | canonical (irrev : IrreversibilitySection) (verif : VerifiabilityEvidence)
  deriving DecidableEq, Repr

/-- Abstract document checked by `CHECK-V1`. -/
structure CheckDocument where
  bundle : Bundle
  rootKeys : List String
  extraKeys : List String
  mass : MassField
  sealOk : Bool
  hashesOk : Bool
  l1OpReturnOk : Bool
  authorSigOk : Bool
  deriving DecidableEq, Repr

def hasForbiddenScalarKey (keys : List String) : Bool :=
  keys.any (fun k => k ∈ forbiddenScalarKeys)

def hasScalarTruth (doc : CheckDocument) : Bool :=
  match doc.mass with
  | .scalarAttack => true
  | _ => hasForbiddenScalarKey doc.rootKeys || hasForbiddenScalarKey doc.extraKeys

/-- Deduplicate public keys while preserving membership equivalence. -/
def distinctKeys : List PubKey → List PubKey
  | [] => []
  | pk :: rest =>
      let tail := distinctKeys rest
      if pk ∈ tail then tail else pk :: tail

theorem mem_distinctKeys {pk : PubKey} :
    ∀ ks : List PubKey, pk ∈ distinctKeys ks ↔ pk ∈ ks := by
  intro ks
  induction ks with
  | nil =>
      simp [distinctKeys]
  | cons k rest ih =>
      simp only [distinctKeys]
      by_cases h : k ∈ distinctKeys rest
      · simp only [h]
        constructor
        · intro hp
          exact List.mem_cons_of_mem k ((ih).mp hp)
        · intro hp
          rcases List.mem_cons.mp hp with rfl | htail
          · exact h
          · exact (ih).mpr htail
      · simp [h, ih]

theorem distinctKeys_all_eq_sub_singleton (x : PubKey) :
    ∀ ks : List PubKey, (∀ k ∈ ks, k = x) → distinctKeys ks = [] ∨ distinctKeys ks = [x] := by
  intro ks hall
  induction ks with
  | nil =>
      exact Or.inl rfl
  | cons k rest ih =>
      have hkx : k = x := hall k (by simp)
      have hrest : ∀ y ∈ rest, y = x := fun y hy => hall y (by simp [hy])
      cases ih hrest with
      | inl hnil =>
          right
          simp [distinctKeys, hnil, hkx]
      | inr hsingle =>
          right
          simp [distinctKeys, hsingle, hkx]

theorem distinctKeys_all_eq_len_le_one (x : PubKey) (ks : List PubKey)
    (hall : ∀ k ∈ ks, k = x) :
    (distinctKeys ks).length ≤ 1 := by
  cases distinctKeys_all_eq_sub_singleton x ks hall with
  | inl hnil => simp [hnil]
  | inr hsingle => simp [hsingle]

/-- Canonical domain-separated message verified for settlement (`veritas/settle/v1`). -/
def settlementMessage (ev : VerifiabilityEvidence) : SignedMessage :=
  { domain := .settleV1
  , targetDigest := ev.targetDigest
  , payload := ev.evidenceRef ++ ":" ++ ev.resolutionHash
  }

/-- Canonical domain-separated message verified for challenge (`veritas/challenge/v1`). -/
def challengeMessage (ev : VerifiabilityEvidence) : SignedMessage :=
  { domain := .challengeV1
  , targetDigest := ev.targetDigest
  , payload := ev.evidenceRef
  }

/--
  Collect non-claimant signer public keys whose BIP-340 signature verifies against `msg`.
-/
def validIndependentSigners (ca : CryptoAssumptions) (claimants : List PubKey)
    (msg : SignedMessage) : List Attestation → List PubKey
  | [] => []
  | a :: rest =>
      if !(a.pubkey ∈ claimants) && ca.verifyBip340 a.pubkey msg a.sig then
        a.pubkey :: validIndependentSigners ca claimants msg rest
      else
        validIndependentSigners ca claimants msg rest

theorem validIndependentSigners_nil_of_all_claimants
    (ca : CryptoAssumptions) (claimants : List PubKey) (msg : SignedMessage) :
    ∀ atts : List Attestation,
      (∀ a ∈ atts, a.pubkey ∈ claimants) →
      validIndependentSigners ca claimants msg atts = [] := by
  intro atts hall
  induction atts with
  | nil =>
      rfl
  | cons a rest ih =>
      have ha : a.pubkey ∈ claimants := hall a (by simp)
      have hrest : ∀ b ∈ rest, b.pubkey ∈ claimants := fun b hb => hall b (by simp [hb])
      simp [validIndependentSigners, ha, ih hrest]

theorem mem_validIndependentSigners
    (ca : CryptoAssumptions) (claimants : List PubKey) (msg : SignedMessage) :
    ∀ {pk : PubKey} {atts : List Attestation},
      pk ∈ validIndependentSigners ca claimants msg atts →
      pk ∉ claimants ∧ ∃ a ∈ atts, a.pubkey = pk ∧ ca.verifyBip340 pk msg a.sig = true := by
  intro pk atts hmem
  induction atts with
  | nil =>
      simp [validIndependentSigners] at hmem
  | cons a rest ih =>
      simp only [validIndependentSigners] at hmem
      by_cases hc : !(a.pubkey ∈ claimants) && ca.verifyBip340 a.pubkey msg a.sig
      · simp [hc] at hmem
        have hnot : a.pubkey ∉ claimants := by
          have h1 := (Bool.and_eq_true _ _).mp hc |>.1
          simpa using h1
        have hsig : ca.verifyBip340 a.pubkey msg a.sig = true :=
          (Bool.and_eq_true _ _).mp hc |>.2
        cases hmem with
        | inl heq =>
            subst heq
            exact ⟨hnot, ⟨a, by simp, rfl, hsig⟩⟩
        | inr htail =>
            rcases ih htail with ⟨h1, ⟨b, hb, hbp, hbs⟩⟩
            exact ⟨h1, ⟨b, by simp [hb], hbp, hbs⟩⟩
      · simp [hc] at hmem
        rcases ih hmem with ⟨h1, ⟨b, hb, hbp, hbs⟩⟩
        exact ⟨h1, ⟨b, by simp [hb], hbp, hbs⟩⟩

theorem validIndependentSigners_all_eq_len_le_one
    (ca : CryptoAssumptions) (claimants : List PubKey) (msg : SignedMessage)
    (x : PubKey) (atts : List Attestation)
    (hsingle : ∀ a ∈ atts, a.pubkey = x) :
    (distinctKeys (validIndependentSigners ca claimants msg atts)).length ≤ 1 := by
  apply distinctKeys_all_eq_len_le_one x
  intro pk hpk
  rcases mem_validIndependentSigners ca claimants msg hpk with ⟨_, ⟨a, ha, rfl, _⟩⟩
  exact hsingle a ha

def anySelfCertified (claimants : List PubKey) (atts : List Attestation) : Bool :=
  atts.any (fun a => a.pubkey ∈ claimants)

def requiredOracleSigners : Mechanism → Nat
  | .multipartyWitnessQuorum => minQuorumIndependentSigners
  | _ => 1

/-- Validate `VerifiabilityEvidence` against bundle commitment `expectedDigest` and `claimants`. -/
def validateVerifiability (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimants : List PubKey) (ev : VerifiabilityEvidence) : CheckReason :=
  if ev.targetState == .unverified then
    if ev.unverifiedNoticePresent then .ok else .schema
  else if ev.targetDigest != expectedDigest then
    .signature
  else if claimants.isEmpty then
    .selfCertified
  else if anySelfCertified claimants ev.attestations then
    .selfCertified
  else
    match ev.targetState with
    | .unverified => .ok
    | .challenged =>
        match ev.mechanism with
        | some (.forbiddenSelfDerived _) => .schema
        | _ =>
            if ev.evidenceRef.isEmpty then
              .schema
            else
              let msg := challengeMessage ev
              let indep := distinctKeys (validIndependentSigners ca claimants msg ev.attestations)
              if indep.length ≥ 1 then .ok else .signature
    | .settledByOracle =>
        match ev.mechanism with
        | some m =>
            if !m.isAllowedOracle || ev.evidenceRef.isEmpty || ev.resolutionHash.isEmpty then
              .schema
            else
              let msg := settlementMessage ev
              let indep := distinctKeys (validIndependentSigners ca claimants msg ev.attestations)
              if indep.length ≥ requiredOracleSigners m then .ok else .signature
        | none => .schema
    | .settledByConsensus =>
        match ev.mechanism with
        | some m =>
            if !m.isAllowedConsensus || ev.evidenceRef.isEmpty then
              .schema
            else if ev.windowBlocks < minConsensusWindowBlocks then
              .schema
            else
              let msg := settlementMessage ev
              let indep := distinctKeys (validIndependentSigners ca claimants msg ev.attestations)
              if indep.length ≥ minQuorumIndependentSigners then .ok else .signature
        | none => .schema

/-- Fail-closed resolution of the effective `VerifiabilityState` (`M_verifiability`). -/
def resolveVerifiability (ca : CryptoAssumptions) (expectedDigest : Digest)
    (claimants : List PubKey) (ev : VerifiabilityEvidence) : VerifiabilityState :=
  if validateVerifiability ca expectedDigest claimants ev == .ok then
    ev.targetState
  else
    .unverified

/-- Pure abstract `CHECK-V1` evaluator matching `veritas_check.check_document`. -/
def checkV1 (ca : CryptoAssumptions) (doc : CheckDocument) : CheckReason :=
  if hasScalarTruth doc then
    .scalarTruth
  else
    match doc.mass with
    | .missing => .legacyNoncanonical
    | .scalarAttack => .scalarTruth
    | .canonical irrev verif =>
        if irrev.paramsVersion != canonicalParamsVersion then
          .legacyNoncanonical
        else if !irrev.scoreValid then
          .scoreMismatch
        else
          let vReason := validateVerifiability ca (ca.bundleDigest doc.bundle) doc.bundle.claimantPubkeys verif
          if vReason != .ok then
            vReason
          else if !doc.sealOk then
            .seal
          else if !doc.hashesOk then
            .hashMismatch
          else if !doc.l1OpReturnOk then
            .schema
          else if !doc.authorSigOk then
            .signature
          else
            .ok

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 1: SCALAR_TRUTH Rejection
-- ═══════════════════════════════════════════════════════════════════════════

theorem scalar_truth_always_rejected (ca : CryptoAssumptions) (doc : CheckDocument)
    (h : hasScalarTruth doc = true) :
    checkV1 ca doc = .scalarTruth := by
  simp [checkV1, h]

theorem root_scalar_key_rejected (ca : CryptoAssumptions) (doc : CheckDocument)
    (k : String) (hkMem : k ∈ doc.rootKeys) (hkForb : k ∈ forbiddenScalarKeys) :
    checkV1 ca doc = .scalarTruth := by
  apply scalar_truth_always_rejected
  have hAny : hasForbiddenScalarKey doc.rootKeys = true := by
    simp only [hasForbiddenScalarKey, List.any_eq_true]
    exact ⟨k, hkMem, decide_eq_true hkForb⟩
  cases hm : doc.mass <;> simp [hasScalarTruth, hAny, hm]

theorem extra_scalar_key_rejected (ca : CryptoAssumptions) (doc : CheckDocument)
    (k : String) (hkMem : k ∈ doc.extraKeys) (hkForb : k ∈ forbiddenScalarKeys) :
    checkV1 ca doc = .scalarTruth := by
  apply scalar_truth_always_rejected
  have hAny : hasForbiddenScalarKey doc.extraKeys = true := by
    simp only [hasForbiddenScalarKey, List.any_eq_true]
    exact ⟨k, hkMem, decide_eq_true hkForb⟩
  cases hm : doc.mass <;> simp [hasScalarTruth, hAny, hm]

theorem scalar_mass_field_rejected (ca : CryptoAssumptions) (doc : CheckDocument)
    (hm : doc.mass = .scalarAttack) :
    checkV1 ca doc = .scalarTruth := by
  apply scalar_truth_always_rejected
  simp [hasScalarTruth, hm]

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 2: Epistemic Orthogonality (dM_verifiability / dM_irreversibility = 0)
-- ═══════════════════════════════════════════════════════════════════════════

theorem epistemic_orthogonality
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (verif : VerifiabilityEvidence)
    (irrev1 irrev2 : IrreversibilitySection)
    (b : Bundle) (rk ek : List String) (sOk hOk lOk aOk : Bool)
    (hv1 : irrev1.paramsVersion = canonicalParamsVersion) (hs1 : irrev1.scoreValid = true)
    (hv2 : irrev2.paramsVersion = canonicalParamsVersion) (hs2 : irrev2.scoreValid = true) :
    resolveVerifiability ca expectedDigest claimants verif =
      resolveVerifiability ca expectedDigest claimants verif ∧
    checkV1 ca ⟨b, rk, ek, .canonical irrev1 verif, sOk, hOk, lOk, aOk⟩ =
      checkV1 ca ⟨b, rk, ek, .canonical irrev2 verif, sOk, hOk, lOk, aOk⟩ := by
  refine ⟨rfl, ?_⟩
  simp [checkV1, hasScalarTruth, hv1, hs1, hv2, hs2]

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 3: Cryptographic Anti-Self-Certification + Quorum & Window Bounds
-- ═══════════════════════════════════════════════════════════════════════════

private theorem oracle_short_signers_unverified
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hState : ev.targetState = .settledByOracle)
    (hShort : ∀ m, ev.mechanism = some m →
      (distinctKeys (validIndependentSigners ca claimants (settlementMessage ev) ev.attestations)).length <
        requiredOracleSigners m) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  have hVal : validateVerifiability ca expectedDigest claimants ev ≠ .ok := by
    unfold validateVerifiability
    rw [hState]
    simp only [beq_iff_eq]
    by_cases hUnv : VerifiabilityState.settledByOracle = .unverified
    · cases hUnv
    · simp only [hUnv, ↓reduceIte]
      split
      · simp
      · split
        · simp
        · split
          · simp
          · cases hm : ev.mechanism with
            | none => simp
            | some m =>
                have hLt := hShort m hm
                have hNotGe : ¬ ((distinctKeys (validIndependentSigners ca claimants (settlementMessage ev) ev.attestations)).length ≥
                    requiredOracleSigners m) := by omega
                simp only []
                split
                · simp
                · simp [hNotGe]
  simp [resolveVerifiability, beq_iff_eq, hVal]

private theorem consensus_short_signers_unverified
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hState : ev.targetState = .settledByConsensus)
    (hShort :
      (distinctKeys (validIndependentSigners ca claimants (settlementMessage ev) ev.attestations)).length <
        minQuorumIndependentSigners) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  have hNotGe : ¬ ((distinctKeys (validIndependentSigners ca claimants (settlementMessage ev) ev.attestations)).length ≥
      minQuorumIndependentSigners) := by omega
  have hVal : validateVerifiability ca expectedDigest claimants ev ≠ .ok := by
    unfold validateVerifiability
    rw [hState]
    simp only [beq_iff_eq]
    by_cases hUnv : VerifiabilityState.settledByConsensus = .unverified
    · cases hUnv
    · simp only [hUnv, ↓reduceIte]
      split
      · simp
      · split
        · simp
        · split
          · simp
          · cases hm : ev.mechanism with
            | none => simp
            | some m =>
                simp only []
                split
                · simp
                · split
                  · simp
                  · simp [hNotGe]
  simp [resolveVerifiability, beq_iff_eq, hVal]

theorem anti_self_certification_oracle
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hState : ev.targetState = .settledByOracle)
    (hOnlyClaimants : ∀ a ∈ ev.attestations, a.pubkey ∈ claimants) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  apply oracle_short_signers_unverified ca expectedDigest claimants ev hState
  intro m _
  have hNil := validIndependentSigners_nil_of_all_claimants
    ca claimants (settlementMessage ev) ev.attestations hOnlyClaimants
  rw [hNil]
  cases m <;> simp [distinctKeys, requiredOracleSigners, minQuorumIndependentSigners]

theorem anti_self_certification_consensus
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hState : ev.targetState = .settledByConsensus)
    (hOnlyClaimants : ∀ a ∈ ev.attestations, a.pubkey ∈ claimants) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  apply consensus_short_signers_unverified ca expectedDigest claimants ev hState
  have hNil := validIndependentSigners_nil_of_all_claimants
    ca claimants (settlementMessage ev) ev.attestations hOnlyClaimants
  rw [hNil]
  simp [distinctKeys, minQuorumIndependentSigners]

theorem anti_self_certification_under_euf_cma
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hSettled : ev.targetState = .settledByOracle ∨ ev.targetState = .settledByConsensus)
    (hLogOnlyClaimants :
      ∀ e ∈ ca.bip340Log, e.msg = settlementMessage ev → e.signer ∈ claimants) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  have hNoIndep :
      validIndependentSigners ca claimants (settlementMessage ev) ev.attestations = [] := by
    cases hList : validIndependentSigners ca claimants (settlementMessage ev) ev.attestations with
    | nil => rfl
    | cons pk rest =>
        exfalso
        have hMem : pk ∈ validIndependentSigners ca claimants (settlementMessage ev) ev.attestations := by
          rw [hList]; simp
        rcases mem_validIndependentSigners ca claimants (settlementMessage ev) hMem with
          ⟨hNotClaimant, ⟨a, _, _, hVerif⟩⟩
        have hLog := ca.eufCmaBip340 pk (settlementMessage ev) a.sig hVerif
        have hIsClaimant := hLogOnlyClaimants ⟨pk, settlementMessage ev⟩ hLog rfl
        exact hNotClaimant hIsClaimant
  cases hSettled with
  | inl hOracle =>
      apply oracle_short_signers_unverified ca expectedDigest claimants ev hOracle
      intro m _
      rw [hNoIndep]
      cases m <;> simp [distinctKeys, requiredOracleSigners, minQuorumIndependentSigners]
  | inr hCons =>
      apply consensus_short_signers_unverified ca expectedDigest claimants ev hCons
      rw [hNoIndep]
      simp [distinctKeys, minQuorumIndependentSigners]

theorem duplicate_single_key_fails_oracle_quorum
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence) (pk1 : PubKey)
    (hState : ev.targetState = .settledByOracle)
    (hMech : ev.mechanism = some .multipartyWitnessQuorum)
    (hDup : ∀ a ∈ ev.attestations, a.pubkey = pk1) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  apply oracle_short_signers_unverified ca expectedDigest claimants ev hState
  intro m hm
  rw [hMech] at hm
  injection hm with hmEq
  subst hmEq
  have hLenLe := validIndependentSigners_all_eq_len_le_one
    ca claimants (settlementMessage ev) pk1 ev.attestations hDup
  simp only [requiredOracleSigners, minQuorumIndependentSigners]
  omega

theorem duplicate_single_key_fails_consensus_quorum
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence) (pk1 : PubKey)
    (hState : ev.targetState = .settledByConsensus)
    (hDup : ∀ a ∈ ev.attestations, a.pubkey = pk1) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  apply consensus_short_signers_unverified ca expectedDigest claimants ev hState
  have hLenLe := validIndependentSigners_all_eq_len_le_one
    ca claimants (settlementMessage ev) pk1 ev.attestations hDup
  simp only [minQuorumIndependentSigners]
  omega

theorem consensus_requires_min_window
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hState : ev.targetState = .settledByConsensus)
    (hMech : ev.mechanism = some .voicePowerKuhnianWindow)
    (hShort : ev.windowBlocks < minConsensusWindowBlocks) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  have hVal : validateVerifiability ca expectedDigest claimants ev ≠ .ok := by
    unfold validateVerifiability
    rw [hState]
    simp only []
    by_cases hd : (ev.targetDigest != expectedDigest) = true
    · simp [hd]
    · by_cases he : claimants.isEmpty = true
      · simp [hd, he]
      · by_cases hself : anySelfCertified claimants ev.attestations = true
        · simp [hd, he, hself]
        · simp [hd, he, hself, hMech, hShort]
  simp [resolveVerifiability, beq_iff_eq, hVal]

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 4: Anti-Transplant Binding & Cross-Domain Anti-Replay
-- ═══════════════════════════════════════════════════════════════════════════

theorem anti_transplant_binding
    (ca : CryptoAssumptions) (bundleA bundleB : Bundle)
    (ev : VerifiabilityEvidence)
    (hBoundA : ev.targetDigest = ca.bundleDigest bundleA)
    (hNeq : bundleA ≠ bundleB)
    (hNotUnverified : ev.targetState ≠ .unverified) :
    resolveVerifiability ca (ca.bundleDigest bundleB) bundleB.claimantPubkeys ev = .unverified := by
  have hDigestNe : ev.targetDigest ≠ ca.bundleDigest bundleB := by
    intro hEq
    rw [hBoundA] at hEq
    exact hNeq (ca.collisionResistant bundleA bundleB hEq)
  have hNeqBool : (ev.targetDigest != ca.bundleDigest bundleB) = true := by
    simp [hDigestNe]
  have hVal : validateVerifiability ca (ca.bundleDigest bundleB) bundleB.claimantPubkeys ev ≠ .ok := by
    unfold validateVerifiability
    have hUnvFalse : (ev.targetState == .unverified) = false := by
      cases hs : ev.targetState <;> simp [hs] at hNotUnverified ⊢
    simp [hUnvFalse, hNeqBool]
  simp [resolveVerifiability, beq_iff_eq, hVal]

theorem anti_transplant_under_euf_cma
    (ca : CryptoAssumptions) (bundleA bundleB : Bundle)
    (ev : VerifiabilityEvidence)
    (hSettled : ev.targetState = .settledByOracle ∨ ev.targetState = .settledByConsensus)
    (hNeq : bundleA ≠ bundleB)
    (hLogBoundToA :
      ∀ e ∈ ca.bip340Log, e.msg.domain = .settleV1 → e.msg.targetDigest = ca.bundleDigest bundleA) :
    resolveVerifiability ca (ca.bundleDigest bundleB) bundleB.claimantPubkeys ev = .unverified := by
  by_cases hEqDigest : ev.targetDigest = ca.bundleDigest bundleB
  · have hNoIndep :
        validIndependentSigners ca bundleB.claimantPubkeys (settlementMessage ev) ev.attestations = [] := by
      cases hList : validIndependentSigners ca bundleB.claimantPubkeys (settlementMessage ev) ev.attestations with
      | nil => rfl
      | cons pk rest =>
          exfalso
          have hMem : pk ∈ validIndependentSigners ca bundleB.claimantPubkeys (settlementMessage ev) ev.attestations := by
            rw [hList]; simp
          rcases mem_validIndependentSigners ca bundleB.claimantPubkeys (settlementMessage ev) hMem with
            ⟨_, ⟨a, _, _, hVerif⟩⟩
          have hLog := ca.eufCmaBip340 pk (settlementMessage ev) a.sig hVerif
          have hIsA := hLogBoundToA ⟨pk, settlementMessage ev⟩ hLog rfl
          simp only [settlementMessage] at hIsA
          rw [hEqDigest] at hIsA
          exact hNeq (ca.collisionResistant bundleA bundleB hIsA.symm)
    cases hSettled with
    | inl hOracle =>
        apply oracle_short_signers_unverified ca (ca.bundleDigest bundleB) bundleB.claimantPubkeys ev hOracle
        intro m _
        rw [hNoIndep]
        cases m <;> simp [distinctKeys, requiredOracleSigners, minQuorumIndependentSigners]
    | inr hCons =>
        apply consensus_short_signers_unverified ca (ca.bundleDigest bundleB) bundleB.claimantPubkeys ev hCons
        rw [hNoIndep]
        simp [distinctKeys, minQuorumIndependentSigners]
  · have hNeqBool : (ev.targetDigest != ca.bundleDigest bundleB) = true := by
      simp [hEqDigest]
    have hNotUnv : ev.targetState ≠ .unverified := by
      cases hSettled with
      | inl h => simp [h]
      | inr h => simp [h]
    have hVal : validateVerifiability ca (ca.bundleDigest bundleB) bundleB.claimantPubkeys ev ≠ .ok := by
      unfold validateVerifiability
      have hUnvFalse : (ev.targetState == .unverified) = false := by
        cases hs : ev.targetState <;> simp [hs] at hNotUnv ⊢
      simp [hUnvFalse, hNeqBool]
    simp [resolveVerifiability, beq_iff_eq, hVal]

theorem cross_domain_anti_replay
    (ca : CryptoAssumptions) (expectedDigest : Digest) (claimants : List PubKey)
    (ev : VerifiabilityEvidence)
    (hSettled : ev.targetState = .settledByOracle ∨ ev.targetState = .settledByConsensus)
    (hLogNoSettle :
      ∀ e ∈ ca.bip340Log, e.msg.domain = .bundleSigV1 ∨ e.msg.domain = .challengeV1) :
    resolveVerifiability ca expectedDigest claimants ev = .unverified := by
  have hNoIndep :
      validIndependentSigners ca claimants (settlementMessage ev) ev.attestations = [] := by
    cases hList : validIndependentSigners ca claimants (settlementMessage ev) ev.attestations with
    | nil => rfl
    | cons pk rest =>
        exfalso
        have hMem : pk ∈ validIndependentSigners ca claimants (settlementMessage ev) ev.attestations := by
          rw [hList]; simp
        rcases mem_validIndependentSigners ca claimants (settlementMessage ev) hMem with
          ⟨_, ⟨a, _, _, hVerif⟩⟩
        have hLog := ca.eufCmaBip340 pk (settlementMessage ev) a.sig hVerif
        have hDom := hLogNoSettle ⟨pk, settlementMessage ev⟩ hLog
        simp only [settlementMessage] at hDom
        cases hDom with
        | inl h1 => cases h1
        | inr h2 => cases h2
  cases hSettled with
  | inl hOracle =>
      apply oracle_short_signers_unverified ca expectedDigest claimants ev hOracle
      intro m _
      rw [hNoIndep]
      cases m <;> simp [distinctKeys, requiredOracleSigners, minQuorumIndependentSigners]
  | inr hCons =>
      apply consensus_short_signers_unverified ca expectedDigest claimants ev hCons
      rw [hNoIndep]
      simp [distinctKeys, minQuorumIndependentSigners]

-- ═══════════════════════════════════════════════════════════════════════════
-- NON-VACUITY WITNESSES: Valid Oracle & Consensus Bundles Are Accepted
-- ═══════════════════════════════════════════════════════════════════════════

def witnessBundle : Bundle :=
  { schema := "veritas_ai_bundle_v1"
  , createdAt := "2026-12-06T00:00:00Z"
  , contentSha256 := "content_sha256_hex"
  , contentBlake2b := "content_blake2b_hex"
  , contentName := "artifact.bin"
  , claimantPubkeys := ["claimant_pk"]
  , sealId := "blake2b_seal"
  , aiClaim := "Benchmark pass rate 0.995"
  }

def witnessIrrev : IrreversibilitySection :=
  { paramsVersion := canonicalParamsVersion
  , confirmationsBtc := 6
  , feeSats := 500
  , fidelityBondSats := 100000
  , scoreValid := true
  }

def witnessOracleEvidence (targetDigest : Digest) : VerifiabilityEvidence :=
  { targetState := .settledByOracle
  , mechanism := some .level0BondedOracle
  , evidenceRef := "txid_oracle_ref"
  , resolutionHash := "res_hash_hex"
  , windowBlocks := 0
  , targetDigest := targetDigest
  , attestations := [⟨"oracle_pk", "sig_oracle"⟩]
  , unverifiedNoticePresent := true
  }

def witnessConsensusEvidence (targetDigest : Digest) : VerifiabilityEvidence :=
  { targetState := .settledByConsensus
  , mechanism := some .voicePowerKuhnianWindow
  , evidenceRef := "txid_consensus_ref"
  , resolutionHash := ""
  , windowBlocks := minConsensusWindowBlocks
  , targetDigest := targetDigest
  , attestations := [⟨"quorum_pk_1", "sig_q1"⟩, ⟨"quorum_pk_2", "sig_q2"⟩]
  , unverifiedNoticePresent := true
  }

theorem non_vacuity_checkV1_oracle_accepted
    (ca : CryptoAssumptions)
    (hSig : ca.verifyBip340 "oracle_pk"
      (settlementMessage (witnessOracleEvidence (ca.bundleDigest witnessBundle))) "sig_oracle" = true) :
    let ev := witnessOracleEvidence (ca.bundleDigest witnessBundle)
    let doc : CheckDocument :=
      { bundle := witnessBundle
      , rootKeys := []
      , extraKeys := []
      , mass := .canonical witnessIrrev ev
      , sealOk := true
      , hashesOk := true
      , l1OpReturnOk := true
      , authorSigOk := true
      }
    checkV1 ca doc = .ok ∧
      resolveVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev = .settledByOracle := by
  intro ev doc
  have hVal : validateVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev = .ok := by
    have hNotClaimant : "oracle_pk" ∉ witnessBundle.claimantPubkeys := by decide
    have hSig' := hSig
    simp only [witnessOracleEvidence, witnessBundle] at hSig'
    simp [validateVerifiability, ev, witnessOracleEvidence, witnessBundle, anySelfCertified,
      Mechanism.isAllowedOracle, validIndependentSigners, hNotClaimant, hSig', distinctKeys,
      requiredOracleSigners]
    decide
  have hRes : resolveVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev = .settledByOracle := by
    unfold resolveVerifiability
    rw [hVal]
    rfl
  have hCheck : checkV1 ca doc = .ok := by
    unfold checkV1
    have hNotScalar : hasScalarTruth doc = false := rfl
    rw [hNotScalar]
    dsimp [doc]
    rw [show (witnessIrrev.paramsVersion != canonicalParamsVersion) = false by rfl]
    change (if (!witnessIrrev.scoreValid) = true then CheckReason.scoreMismatch else
      let vReason := validateVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev
      if vReason != CheckReason.ok then vReason
      else if (!true) = true then CheckReason.seal
      else if (!true) = true then CheckReason.hashMismatch
      else if (!true) = true then CheckReason.schema
      else if (!true) = true then CheckReason.signature
      else CheckReason.ok) = CheckReason.ok
    rw [hVal]
    rfl
  exact ⟨hCheck, hRes⟩

theorem non_vacuity_checkV1_consensus_accepted
    (ca : CryptoAssumptions)
    (hSig1 : ca.verifyBip340 "quorum_pk_1"
      (settlementMessage (witnessConsensusEvidence (ca.bundleDigest witnessBundle))) "sig_q1" = true)
    (hSig2 : ca.verifyBip340 "quorum_pk_2"
      (settlementMessage (witnessConsensusEvidence (ca.bundleDigest witnessBundle))) "sig_q2" = true) :
    let ev := witnessConsensusEvidence (ca.bundleDigest witnessBundle)
    let doc : CheckDocument :=
      { bundle := witnessBundle
      , rootKeys := []
      , extraKeys := []
      , mass := .canonical witnessIrrev ev
      , sealOk := true
      , hashesOk := true
      , l1OpReturnOk := true
      , authorSigOk := true
      }
    checkV1 ca doc = .ok ∧
      resolveVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev = .settledByConsensus := by
  intro ev doc
  have hVal : validateVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev = .ok := by
    have hNotC1 : "quorum_pk_1" ∉ witnessBundle.claimantPubkeys := by decide
    have hNotC2 : "quorum_pk_2" ∉ witnessBundle.claimantPubkeys := by decide
    have hRef : ("txid_consensus_ref" : String).isEmpty = false := rfl
    have hSig1' := hSig1
    have hSig2' := hSig2
    simp only [witnessConsensusEvidence, witnessBundle, minConsensusWindowBlocks] at hSig1' hSig2'
    simp [validateVerifiability, ev, witnessConsensusEvidence, witnessBundle, anySelfCertified,
      Mechanism.isAllowedConsensus, validIndependentSigners, hNotC1, hNotC2, hSig1', hSig2',
      distinctKeys, minQuorumIndependentSigners, minConsensusWindowBlocks, hRef]
  have hRes : resolveVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev = .settledByConsensus := by
    unfold resolveVerifiability
    rw [hVal]
    rfl
  have hCheck : checkV1 ca doc = .ok := by
    unfold checkV1
    have hNotScalar : hasScalarTruth doc = false := rfl
    rw [hNotScalar]
    dsimp [doc]
    rw [show (witnessIrrev.paramsVersion != canonicalParamsVersion) = false by rfl]
    change (if (!witnessIrrev.scoreValid) = true then CheckReason.scoreMismatch else
      let vReason := validateVerifiability ca (ca.bundleDigest witnessBundle) witnessBundle.claimantPubkeys ev
      if vReason != CheckReason.ok then vReason
      else if (!true) = true then CheckReason.seal
      else if (!true) = true then CheckReason.hashMismatch
      else if (!true) = true then CheckReason.schema
      else if (!true) = true then CheckReason.signature
      else CheckReason.ok) = CheckReason.ok
    rw [hVal]
    rfl
  exact ⟨hCheck, hRes⟩

end VeritasFormal
