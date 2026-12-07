/-
  VeritasFormal.StreamV1
  Abstract state-machine model and machine-checked constructive proofs for
  VERITAS-STREAM-V1 (`veritas_lite/stream.py`) and EQUIVOCATION_PROOF:
    1. Single immutable scheme per stream (M2: blocks v2->v1 and v1->v2 switches),
    2. `--require-pqc` enforces hybrid v2 + available PQC backend (BIP-340 + SLH-DSA),
    3. Tip checkpoint coverage even with `require_eos = false` (H4) + EOS completeness,
    4. Honest close transition (`is_eos: false -> true` at identical root/hash) is NOT equivocation (H1 Option A),
    5. Equivocation anti-framing under EUF-CMA + v1 PQC-field exclusion,
    6. Epistemic orthogonality (stream validity independent of chunk semantic truth labels).
-/

import VeritasFormal.Primitives

namespace VeritasFormal

/-- Checkpoint signature scheme (`veritas/stream-checkpoint/v1` vs `v2`). -/
inductive StreamScheme where
  | v1
  | v2
  deriving DecidableEq, Repr

/-- Exact wire domain tag for `StreamScheme`. -/
def StreamScheme.tag : StreamScheme → String
  | .v1 => "veritas/stream-checkpoint/v1"
  | .v2 => "veritas/stream-checkpoint/v2"

def genesisChunkHash : Digest := "0000000000000000000000000000000000000000000000000000000000000000"
def slhDsaAlgName : String := "SLH-DSA-SHA2-128s"

/-- Abstract chunk in a `VERITAS-STREAM-V1` log. `semanticTruth` models Axis 3 payload truth metadata ignored by Layer 1 verification. -/
structure StreamChunk where
  seq : Nat
  prevChunkHash : Digest
  chunkHash : Digest
  semanticTruth : Bool
  deriving DecidableEq, Repr

/-- Abstract checkpoint record matching `veritas_stream_checkpoint_v1`. -/
structure StreamCheckpoint where
  streamId : String
  seq : Nat
  treeSize : Nat
  treeRoot : Digest
  lastChunkHash : Digest
  isEos : Bool
  pubkey : PubKey
  scheme : StreamScheme
  schnorrSig : Sig
  pqcAlg : Option String
  pqcPubkey : Option PubKey
  pqcSig : Option Sig
  deriving DecidableEq, Repr

/-- Complete stream document (`veritas_stream_v1`). -/
structure StreamDoc where
  streamId : String
  chunks : List StreamChunk
  checkpoints : List StreamCheckpoint
  deriving DecidableEq, Repr

/-- Domain-separated message signed by a stream checkpoint (`v1` or `v2`). -/
structure StreamSignedMessage where
  scheme : StreamScheme
  streamId : String
  seq : Nat
  treeSize : Nat
  treeRoot : Digest
  lastChunkHash : Digest
  isEos : Bool
  pubkey : PubKey
  pqcAlg : Option String
  pqcPubkey : Option PubKey
  deriving DecidableEq, Repr

def checkpointMsg (cp : StreamCheckpoint) : StreamSignedMessage :=
  { scheme := cp.scheme
  , streamId := cp.streamId
  , seq := cp.seq
  , treeSize := cp.treeSize
  , treeRoot := cp.treeRoot
  , lastChunkHash := cp.lastChunkHash
  , isEos := cp.isEos
  , pubkey := cp.pubkey
  , pqcAlg := cp.pqcAlg
  , pqcPubkey := cp.pqcPubkey
  }

/-- Audit record of a stream checkpoint signature issued under EUF-CMA security. -/
structure StreamSignedEvent where
  signer : PubKey
  msg : StreamSignedMessage
  deriving DecidableEq, Repr

/--
  Explicit cryptographic assumptions parameterized into `VERITAS-STREAM-V1` proofs.
  Zero global axioms are declared.
-/
structure StreamCryptoAssumptions where
  merkleRoot : List Digest → Digest
  verifyConsistency : Nat → Nat → Digest → Digest → List Digest → Bool
  verifyBip340 : PubKey → StreamSignedMessage → Sig → Bool
  verifyPqc : PubKey → StreamSignedMessage → Sig → Bool
  pqcBackendAvailable : Bool
  bip340Log : List StreamSignedEvent
  pqcLog : List StreamSignedEvent
  eufCmaBip340 :
    ∀ pk msg sig, verifyBip340 pk msg sig = true → StreamSignedEvent.mk pk msg ∈ bip340Log
  eufCmaPqc :
    ∀ pk msg sig, verifyPqc pk msg sig = true → StreamSignedEvent.mk pk msg ∈ pqcLog

/-- True if any optional PQC field is present (must be false for `v1` checkpoints). -/
def hasAnyPqcField (cp : StreamCheckpoint) : Bool :=
  cp.pqcAlg.isSome || cp.pqcPubkey.isSome || cp.pqcSig.isSome

/-- Fail-closed verification of a single `veritas_stream_checkpoint_v1` record. -/
def verifyCheckpoint (ca : StreamCryptoAssumptions) (requirePqc : Bool) (cp : StreamCheckpoint) : Bool :=
  if cp.streamId == "" || cp.pubkey == "" then
    false
  else if cp.treeSize != cp.seq + 1 then
    false
  else
    match cp.scheme with
    | .v1 =>
        if requirePqc then
          false
        else if hasAnyPqcField cp then
          false
        else
          ca.verifyBip340 cp.pubkey (checkpointMsg cp) cp.schnorrSig
    | .v2 =>
        match cp.pqcAlg, cp.pqcPubkey, cp.pqcSig with
        | some alg, some pqcPk, some pqcSig =>
            if alg != slhDsaAlgName || pqcPk == "" || pqcSig == "" then
              false
            else if !ca.pqcBackendAvailable then
              false
            else
              ca.verifyBip340 cp.pubkey (checkpointMsg cp) cp.schnorrSig &&
              ca.verifyPqc pqcPk (checkpointMsg cp) pqcSig
        | _, _, _ => false

/-- Check chunk index continuity (`0, 1, ...`) and `prevChunkHash` chaining. -/
def chunksValid (expectedSeq : Nat) (expectedPrev : Digest) : List StreamChunk → Bool
  | [] => true
  | ch :: rest =>
      (ch.seq == expectedSeq) &&
      (ch.prevChunkHash == expectedPrev) &&
      (ch.chunkHash != "") &&
      chunksValid (expectedSeq + 1) ch.chunkHash rest

/-- Check checkpoint alignment with chunk hash and prefix RFC 6962 Merkle root. -/
def checkpointMatchesChunks
    (ca : StreamCryptoAssumptions) (chunks : List StreamChunk) (cp : StreamCheckpoint) : Bool :=
  match chunks[cp.seq]? with
  | none => false
  | some ch =>
      (cp.lastChunkHash == ch.chunkHash) &&
      (cp.treeRoot == ca.merkleRoot ((chunks.take cp.treeSize).map (·.chunkHash)))

def pqcKeyConsistent : StreamScheme → Option PubKey → Option PubKey → Bool
  | .v1, _, _ => true
  | .v2, some expPqc, some cpPqc => cpPqc == expPqc
  | .v2, _, _ => false

/-- Structural checkpoint loop enforcing M2 single-scheme lock, single curator, strict monotonicity, and post-EOS lock. -/
def checkCheckpointsLoop
    (ca : StreamCryptoAssumptions) (chunks : List StreamChunk) (streamId : String)
    (requirePqc : Bool)
    (streamPub : PubKey) (streamScheme : StreamScheme) (streamPqc : Option PubKey)
    (prevSeqPlusOne : Nat) (seenEos : Bool) : List StreamCheckpoint → Option (Nat × Bool)
  | [] => some (prevSeqPlusOne, seenEos)
  | cp :: rest =>
      if verifyCheckpoint ca requirePqc cp &&
         (cp.streamId == streamId) &&
         (cp.pubkey == streamPub) &&
         (cp.scheme == streamScheme) &&
         pqcKeyConsistent streamScheme streamPqc cp.pqcPubkey &&
         decide (prevSeqPlusOne ≤ cp.seq) &&
         !seenEos &&
         checkpointMatchesChunks ca chunks cp then
        checkCheckpointsLoop ca chunks streamId requirePqc streamPub streamScheme streamPqc
          (cp.seq + 1) cp.isEos rest
      else
        none

/-- Pure offline verifier matching `veritas_lite.stream.verify_stream`. -/
def verifyStream (ca : StreamCryptoAssumptions) (requireEos requirePqc : Bool) (doc : StreamDoc) : Bool :=
  if doc.streamId == "" || doc.chunks.isEmpty then
    false
  else if !chunksValid 0 genesisChunkHash doc.chunks then
    false
  else
    match doc.checkpoints with
    | [] => false
    | cp0 :: rest =>
        if verifyCheckpoint ca requirePqc cp0 &&
           (cp0.streamId == doc.streamId) &&
           checkpointMatchesChunks ca doc.chunks cp0 then
          match checkCheckpointsLoop ca doc.chunks doc.streamId requirePqc
                  cp0.pubkey cp0.scheme cp0.pqcPubkey (cp0.seq + 1) cp0.isEos rest with
          | none => false
          | some (lastSeqPlusOne, finalEos) =>
              (lastSeqPlusOne == doc.chunks.length) &&
              (if requireEos then finalEos else true)
        else
          false

-- ═══════════════════════════════════════════════════════════════════════════
-- EQUIVOCATION_PROOF & Anti-Framing
-- ═══════════════════════════════════════════════════════════════════════════

inductive EquivocationViolation where
  | sameSeq
  | postEos
  | inconsistentHistory
  deriving DecidableEq, Repr

structure EquivocationProof where
  streamId : String
  violation : EquivocationViolation
  checkpointA : StreamCheckpoint
  checkpointB : StreamCheckpoint
  actualPrefixRoot : Digest
  consistencyProof : List Digest
  deriving DecidableEq, Repr

def sameCuratorSigner (cpA cpB : StreamCheckpoint) : Bool :=
  if cpA.pubkey == cpB.pubkey then
    true
  else if cpA.scheme != .v2 || cpB.scheme != .v2 then
    false
  else
    match cpA.pqcPubkey, cpB.pqcPubkey with
    | some pa, some pb => pa != "" && pa == pb
    | _, _ => false

def verifyEquivocationProof
    (ca : StreamCryptoAssumptions) (requirePqc : Bool) (proof : EquivocationProof) : Bool :=
  if proof.streamId == "" then
    false
  else if !verifyCheckpoint ca requirePqc proof.checkpointA then
    false
  else if !verifyCheckpoint ca requirePqc proof.checkpointB then
    false
  else if !(proof.checkpointA.streamId == proof.streamId && proof.checkpointB.streamId == proof.streamId) then
    false
  else if !sameCuratorSigner proof.checkpointA proof.checkpointB then
    false
  else
    let (first, second) :=
      if proof.checkpointA.seq ≤ proof.checkpointB.seq then
        (proof.checkpointA, proof.checkpointB)
      else
        (proof.checkpointB, proof.checkpointA)
    match proof.violation with
    | .sameSeq =>
        (first.seq == second.seq) &&
        (first.treeRoot != second.treeRoot || first.lastChunkHash != second.lastChunkHash)
    | .postEos =>
        decide (first.seq < second.seq) && first.isEos
    | .inconsistentHistory =>
        decide (first.seq < second.seq) &&
        (proof.actualPrefixRoot != first.treeRoot) &&
        (!proof.consistencyProof.isEmpty) &&
        ca.verifyConsistency first.treeSize second.treeSize
          proof.actualPrefixRoot second.treeRoot proof.consistencyProof

-- ═══════════════════════════════════════════════════════════════════════════
-- Helper Lemmas (Constructive, Zero Classical.choice)
-- ═══════════════════════════════════════════════════════════════════════════

private theorem loop_some_scheme_and_verify
    (ca : StreamCryptoAssumptions) (chunks : List StreamChunk) (streamId : String)
    (requirePqc : Bool) (streamPub : PubKey) (streamScheme : StreamScheme)
    (streamPqc : Option PubKey) :
    ∀ (cps : List StreamCheckpoint) (prevSeq : Nat) (seenEos : Bool)
      (lastSeq : Nat) (finalEos : Bool),
      checkCheckpointsLoop ca chunks streamId requirePqc streamPub streamScheme streamPqc
        prevSeq seenEos cps = some (lastSeq, finalEos) →
      ∀ cp ∈ cps,
        cp.scheme = streamScheme ∧ verifyCheckpoint ca requirePqc cp = true := by
  intro cps
  induction cps with
  | nil =>
      intro _ _ _ _ _ cp hmem
      cases hmem
  | cons hd tl ih =>
      intro prevSeq seenEos lastSeq finalEos hloop cp hmem
      unfold checkCheckpointsLoop at hloop
      by_cases hcond :
          (verifyCheckpoint ca requirePqc hd &&
           (hd.streamId == streamId) &&
           (hd.pubkey == streamPub) &&
           (hd.scheme == streamScheme) &&
           pqcKeyConsistent streamScheme streamPqc hd.pqcPubkey &&
           decide (prevSeq ≤ hd.seq) &&
           !seenEos &&
           checkpointMatchesChunks ca chunks hd) = true
      · rw [hcond] at hloop
        simp only [if_true] at hloop
        have hver : verifyCheckpoint ca requirePqc hd = true := by
          simp only [Bool.and_eq_true] at hcond
          exact hcond.1.1.1.1.1.1.1
        have hsch : hd.scheme = streamScheme := by
          simp only [Bool.and_eq_true, beq_iff_eq] at hcond
          exact hcond.1.1.1.1.2
        cases hmem with
        | head => exact ⟨hsch, hver⟩
        | tail _ htl =>
            exact ih (hd.seq + 1) hd.isEos lastSeq finalEos hloop cp htl
      · simp [hcond] at hloop

private theorem loop_some_last_and_eos
    (ca : StreamCryptoAssumptions) (chunks : List StreamChunk) (streamId : String)
    (requirePqc : Bool) (streamPub : PubKey) (streamScheme : StreamScheme)
    (streamPqc : Option PubKey) :
    ∀ (cps : List StreamCheckpoint) (prevCp : StreamCheckpoint)
      (lastSeq : Nat) (finalEos : Bool),
      checkCheckpointsLoop ca chunks streamId requirePqc streamPub streamScheme streamPqc
        (prevCp.seq + 1) prevCp.isEos cps = some (lastSeq, finalEos) →
      ∃ lastCp,
        (prevCp :: cps).getLast? = some lastCp ∧
        lastSeq = lastCp.seq + 1 ∧
        finalEos = lastCp.isEos ∧
        ∀ cp ∈ (prevCp :: cps).dropLast, cp.isEos = false := by
  intro cps
  induction cps with
  | nil =>
      intro prevCp lastSeq finalEos hloop
      simp only [checkCheckpointsLoop] at hloop
      cases hloop
      refine ⟨prevCp, rfl, rfl, rfl, ?_⟩
      intro cp hmem
      simp [List.dropLast] at hmem
  | cons hd tl ih =>
      intro prevCp lastSeq finalEos hloop
      unfold checkCheckpointsLoop at hloop
      by_cases hcond :
          (verifyCheckpoint ca requirePqc hd &&
           (hd.streamId == streamId) &&
           (hd.pubkey == streamPub) &&
           (hd.scheme == streamScheme) &&
           pqcKeyConsistent streamScheme streamPqc hd.pqcPubkey &&
           decide (prevCp.seq + 1 ≤ hd.seq) &&
           !prevCp.isEos &&
           checkpointMatchesChunks ca chunks hd) = true
      · rw [hcond] at hloop
        simp only [if_true] at hloop
        have hPrevNotEos : prevCp.isEos = false := by
          simp only [Bool.and_eq_true, Bool.not_eq_true'] at hcond
          exact hcond.1.2
        rcases ih hd lastSeq finalEos hloop with ⟨lastCp, hget, hseq, heos, hdrop⟩
        refine ⟨lastCp, ?_, hseq, heos, ?_⟩
        · simpa [List.getLast?] using hget
        · intro cp hmem
          simp only [List.dropLast, List.mem_cons] at hmem
          cases hmem with
          | inl hEq => rw [hEq]; exact hPrevNotEos
          | inr hTail => exact hdrop cp hTail
      · simp [hcond] at hloop

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 1 (M2): Single Immutable Checkpoint Scheme per Stream
-- ═══════════════════════════════════════════════════════════════════════════

theorem stream_single_scheme_immutability
    (ca : StreamCryptoAssumptions) (requireEos requirePqc : Bool) (doc : StreamDoc)
    (hAcc : verifyStream ca requireEos requirePqc doc = true) :
    ∀ cp1 ∈ doc.checkpoints, ∀ cp2 ∈ doc.checkpoints, cp1.scheme = cp2.scheme := by
  unfold verifyStream at hAcc
  by_cases hpre : (doc.streamId == "" || doc.chunks.isEmpty) = true
  · simp [hpre] at hAcc
  · simp only [hpre, Bool.false_eq_true, if_false] at hAcc
    by_cases hchunks : (!chunksValid 0 genesisChunkHash doc.chunks) = true
    · simp [hchunks] at hAcc
    · simp only [hchunks, Bool.false_eq_true, if_false] at hAcc
      cases hCps : doc.checkpoints with
      | nil =>
          simp [hCps] at hAcc
      | cons cp0 rest =>
          simp only [hCps] at hAcc
          by_cases hFirst :
              (verifyCheckpoint ca requirePqc cp0 &&
               (cp0.streamId == doc.streamId) &&
               checkpointMatchesChunks ca doc.chunks cp0) = true
          · simp only [hFirst, if_true] at hAcc
            cases hLoop :
                checkCheckpointsLoop ca doc.chunks doc.streamId requirePqc
                  cp0.pubkey cp0.scheme cp0.pqcPubkey (cp0.seq + 1) cp0.isEos rest with
            | none =>
                simp [hLoop] at hAcc
            | some res =>
                rcases res with ⟨lastSeq, finalEos⟩
                have hall : ∀ cp ∈ (cp0 :: rest), cp.scheme = cp0.scheme := by
                  intro cp hmem
                  cases hmem with
                  | head => rfl
                  | tail _ htl =>
                      exact (loop_some_scheme_and_verify ca doc.chunks doc.streamId requirePqc
                        cp0.pubkey cp0.scheme cp0.pqcPubkey rest (cp0.seq + 1) cp0.isEos
                        lastSeq finalEos hLoop cp htl).1
                intro cp1 h1 cp2 h2
                rw [hall cp1 h1, hall cp2 h2]
          · simp [hFirst] at hAcc

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 2: `require_pqc = true` Enforces Hybrid v2 & Available Backend
-- ═══════════════════════════════════════════════════════════════════════════

private theorem verifyCheckpoint_requirePqc_spec
    (ca : StreamCryptoAssumptions) (cp : StreamCheckpoint)
    (hOk : verifyCheckpoint ca true cp = true) :
    ca.pqcBackendAvailable = true ∧
    cp.scheme = .v2 ∧
    ∃ alg pqcPk pqcSig,
      cp.pqcAlg = some alg ∧
      cp.pqcPubkey = some pqcPk ∧
      cp.pqcSig = some pqcSig ∧
      ca.verifyBip340 cp.pubkey (checkpointMsg cp) cp.schnorrSig = true ∧
      ca.verifyPqc pqcPk (checkpointMsg cp) pqcSig = true := by
  unfold verifyCheckpoint at hOk
  by_cases hEmpty : (cp.streamId == "" || cp.pubkey == "") = true
  · simp [hEmpty] at hOk
  · simp only [hEmpty, Bool.false_eq_true, if_false] at hOk
    by_cases hSize : (cp.treeSize != cp.seq + 1) = true
    · simp [hSize] at hOk
    · simp only [hSize, Bool.false_eq_true, if_false] at hOk
      cases hSch : cp.scheme with
      | v1 =>
          simp [hSch] at hOk
      | v2 =>
          simp only [hSch] at hOk
          cases hAlg : cp.pqcAlg with
          | none => simp [hAlg] at hOk
          | some alg =>
              cases hPk : cp.pqcPubkey with
              | none => simp [hAlg, hPk] at hOk
              | some pqcPk =>
                  cases hSig : cp.pqcSig with
                  | none => simp [hAlg, hPk, hSig] at hOk
                  | some pqcSig =>
                      simp only [hAlg, hPk, hSig] at hOk
                      by_cases hBad : (alg != slhDsaAlgName || pqcPk == "" || pqcSig == "") = true
                      · simp [hBad] at hOk
                      · simp only [hBad, Bool.false_eq_true, if_false] at hOk
                        by_cases hNoBk : (!ca.pqcBackendAvailable) = true
                        · simp [hNoBk] at hOk
                        · simp only [hNoBk, Bool.false_eq_true, if_false, Bool.and_eq_true] at hOk
                          have hAvail : ca.pqcBackendAvailable = true := by
                            cases hAv : ca.pqcBackendAvailable <;> simp [hAv] at hNoBk ⊢
                          refine ⟨hAvail, rfl, alg, pqcPk, pqcSig, rfl, rfl, rfl, hOk.1, hOk.2⟩

theorem stream_require_pqc_enforces_hybrid_v2
    (ca : StreamCryptoAssumptions) (requireEos : Bool) (doc : StreamDoc)
    (hAcc : verifyStream ca requireEos true doc = true) :
    ca.pqcBackendAvailable = true ∧
    ∀ cp ∈ doc.checkpoints,
      cp.scheme = .v2 ∧
      ∃ alg pqcPk pqcSig,
        cp.pqcAlg = some alg ∧
        cp.pqcPubkey = some pqcPk ∧
        cp.pqcSig = some pqcSig ∧
        ca.verifyBip340 cp.pubkey (checkpointMsg cp) cp.schnorrSig = true ∧
        ca.verifyPqc pqcPk (checkpointMsg cp) pqcSig = true := by
  unfold verifyStream at hAcc
  by_cases hpre : (doc.streamId == "" || doc.chunks.isEmpty) = true
  · simp [hpre] at hAcc
  · simp only [hpre, Bool.false_eq_true, if_false] at hAcc
    by_cases hchunks : (!chunksValid 0 genesisChunkHash doc.chunks) = true
    · simp [hchunks] at hAcc
    · simp only [hchunks, Bool.false_eq_true, if_false] at hAcc
      cases hCps : doc.checkpoints with
      | nil => simp [hCps] at hAcc
      | cons cp0 rest =>
          simp only [hCps] at hAcc
          by_cases hFirst :
              (verifyCheckpoint ca true cp0 &&
               (cp0.streamId == doc.streamId) &&
               checkpointMatchesChunks ca doc.chunks cp0) = true
          · simp only [hFirst, if_true] at hAcc
            have hVer0 : verifyCheckpoint ca true cp0 = true := by
              simp only [Bool.and_eq_true] at hFirst
              exact hFirst.1.1
            have hSpec0 := verifyCheckpoint_requirePqc_spec ca cp0 hVer0
            cases hLoop :
                checkCheckpointsLoop ca doc.chunks doc.streamId true
                  cp0.pubkey cp0.scheme cp0.pqcPubkey (cp0.seq + 1) cp0.isEos rest with
            | none => simp [hLoop] at hAcc
            | some res =>
                rcases res with ⟨lastSeq, finalEos⟩
                refine ⟨hSpec0.1, ?_⟩
                intro cp hmem
                cases hmem with
                | head => exact hSpec0.2
                | tail _ htl =>
                    have hVerCp : verifyCheckpoint ca true cp = true :=
                      (loop_some_scheme_and_verify ca doc.chunks doc.streamId true
                        cp0.pubkey cp0.scheme cp0.pqcPubkey rest (cp0.seq + 1) cp0.isEos
                        lastSeq finalEos hLoop cp htl).2
                    exact (verifyCheckpoint_requirePqc_spec ca cp hVerCp).2
          · simp [hFirst] at hAcc

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 3 (H4 + EOS): Tip Checkpoint Coverage & Terminal EOS Completeness
-- ═══════════════════════════════════════════════════════════════════════════

theorem stream_tip_coverage_and_eos
    (ca : StreamCryptoAssumptions) (requireEos requirePqc : Bool) (doc : StreamDoc)
    (hAcc : verifyStream ca requireEos requirePqc doc = true) :
    ∃ lastCp,
      doc.checkpoints.getLast? = some lastCp ∧
      lastCp.seq + 1 = doc.chunks.length ∧
      (requireEos = true → lastCp.isEos = true) ∧
      ∀ cp ∈ doc.checkpoints.dropLast, cp.isEos = false := by
  unfold verifyStream at hAcc
  by_cases hpre : (doc.streamId == "" || doc.chunks.isEmpty) = true
  · simp [hpre] at hAcc
  · simp only [hpre, Bool.false_eq_true, if_false] at hAcc
    by_cases hchunks : (!chunksValid 0 genesisChunkHash doc.chunks) = true
    · simp [hchunks] at hAcc
    · simp only [hchunks, Bool.false_eq_true, if_false] at hAcc
      cases hCps : doc.checkpoints with
      | nil => simp [hCps] at hAcc
      | cons cp0 rest =>
          simp only [hCps] at hAcc
          by_cases hFirst :
              (verifyCheckpoint ca requirePqc cp0 &&
               (cp0.streamId == doc.streamId) &&
               checkpointMatchesChunks ca doc.chunks cp0) = true
          · simp only [hFirst, if_true] at hAcc
            cases hLoop :
                checkCheckpointsLoop ca doc.chunks doc.streamId requirePqc
                  cp0.pubkey cp0.scheme cp0.pqcPubkey (cp0.seq + 1) cp0.isEos rest with
            | none => simp [hLoop] at hAcc
            | some res =>
                rcases res with ⟨lastSeq, finalEos⟩
                simp only [hLoop, Bool.and_eq_true, beq_iff_eq] at hAcc
                rcases loop_some_last_and_eos ca doc.chunks doc.streamId requirePqc
                    cp0.pubkey cp0.scheme cp0.pqcPubkey rest cp0 lastSeq finalEos hLoop with
                  ⟨lastCp, hget, hseq, heos, hdrop⟩
                refine ⟨lastCp, hget, ?_, ?_, hdrop⟩
                · rw [← hseq]; exact hAcc.1
                · intro hReq
                  have hFin : finalEos = true := by simpa [hReq] using hAcc.2
                  rw [← heos]; exact hFin
          · simp [hFirst] at hAcc

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 4 (H1 Option A): Honest Close (`is_eos: false -> true`) Is NOT Equivocation
-- ═══════════════════════════════════════════════════════════════════════════

theorem stream_honest_close_not_equivocation
    (ca : StreamCryptoAssumptions) (requirePqc : Bool) (proof : EquivocationProof)
    (hSameSeq : proof.checkpointA.seq = proof.checkpointB.seq)
    (hSameRoot : proof.checkpointA.treeRoot = proof.checkpointB.treeRoot)
    (hSameLast : proof.checkpointA.lastChunkHash = proof.checkpointB.lastChunkHash)
    (_hOpenA : proof.checkpointA.isEos = false)
    (_hCloseB : proof.checkpointB.isEos = true) :
    verifyEquivocationProof ca requirePqc proof = false := by
  unfold verifyEquivocationProof
  by_cases h1 : (proof.streamId == "") = true
  · simp [h1]
  · simp only [h1, Bool.false_eq_true, if_false]
    by_cases h2 : (!verifyCheckpoint ca requirePqc proof.checkpointA) = true
    · simp [h2]
    · simp only [h2, Bool.false_eq_true, if_false]
      by_cases h3 : (!verifyCheckpoint ca requirePqc proof.checkpointB) = true
      · simp [h3]
      · simp only [h3, Bool.false_eq_true, if_false]
        by_cases h4 : (!(proof.checkpointA.streamId == proof.streamId && proof.checkpointB.streamId == proof.streamId)) = true
        · simp [h4]
        · simp only [h4, Bool.false_eq_true, if_false]
          by_cases h5 : (!sameCuratorSigner proof.checkpointA proof.checkpointB) = true
          · simp [h5]
          · simp only [h5, Bool.false_eq_true, if_false]
            have hLe : proof.checkpointA.seq ≤ proof.checkpointB.seq := Nat.le_of_eq hSameSeq
            simp only [hLe, if_true]
            cases proof.violation with
            | sameSeq =>
                simp [hSameRoot, hSameLast]
            | postEos =>
                simp [hSameSeq]
            | inconsistentHistory =>
                simp [hSameSeq]

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 5 (Anti-Framing + Iter 1 + Soundness): Equivocation Proof Unforgeability
-- ═══════════════════════════════════════════════════════════════════════════

private theorem verifyCheckpoint_implies_logs
    (ca : StreamCryptoAssumptions) (requirePqc : Bool) (cp : StreamCheckpoint)
    (hOk : verifyCheckpoint ca requirePqc cp = true) :
    StreamSignedEvent.mk cp.pubkey (checkpointMsg cp) ∈ ca.bip340Log ∧
    (cp.scheme = .v1 → hasAnyPqcField cp = false) ∧
    (requirePqc = true →
      cp.scheme = .v2 ∧
      ∃ pqcPk,
        cp.pqcPubkey = some pqcPk ∧
        StreamSignedEvent.mk pqcPk (checkpointMsg cp) ∈ ca.pqcLog) := by
  have hBip : StreamSignedEvent.mk cp.pubkey (checkpointMsg cp) ∈ ca.bip340Log := by
    unfold verifyCheckpoint at hOk
    by_cases hEmpty : (cp.streamId == "" || cp.pubkey == "") = true
    · simp [hEmpty] at hOk
    · simp only [hEmpty, Bool.false_eq_true, if_false] at hOk
      by_cases hSize : (cp.treeSize != cp.seq + 1) = true
      · simp [hSize] at hOk
      · simp only [hSize, Bool.false_eq_true, if_false] at hOk
        cases hSch : cp.scheme with
        | v1 =>
            simp only [hSch] at hOk
            by_cases hReq : requirePqc = true
            · simp [hReq] at hOk
            · simp only [hReq, if_false] at hOk
              by_cases hPqc : hasAnyPqcField cp = true
              · simp [hPqc] at hOk
              · simp only [hPqc, if_false] at hOk
                exact ca.eufCmaBip340 cp.pubkey (checkpointMsg cp) cp.schnorrSig hOk
        | v2 =>
            simp only [hSch] at hOk
            cases hAlg : cp.pqcAlg with
            | none => simp [hAlg] at hOk
            | some alg =>
                cases hPk : cp.pqcPubkey with
                | none => simp [hAlg, hPk] at hOk
                | some pqcPk =>
                    cases hSig : cp.pqcSig with
                    | none => simp [hAlg, hPk, hSig] at hOk
                    | some pqcSig =>
                        simp only [hAlg, hPk, hSig] at hOk
                        by_cases hBad : (alg != slhDsaAlgName || pqcPk == "" || pqcSig == "") = true
                        · simp [hBad] at hOk
                        · simp only [hBad, Bool.false_eq_true, if_false] at hOk
                          by_cases hNoBk : (!ca.pqcBackendAvailable) = true
                          · simp [hNoBk] at hOk
                          · simp only [hNoBk, Bool.false_eq_true, if_false, Bool.and_eq_true] at hOk
                            exact ca.eufCmaBip340 cp.pubkey (checkpointMsg cp) cp.schnorrSig hOk.1
  have hv1 : cp.scheme = .v1 → hasAnyPqcField cp = false := by
    intro hSch
    unfold verifyCheckpoint at hOk
    by_cases hEmpty : (cp.streamId == "" || cp.pubkey == "") = true
    · simp [hEmpty] at hOk
    · simp only [hEmpty, Bool.false_eq_true, if_false] at hOk
      by_cases hSize : (cp.treeSize != cp.seq + 1) = true
      · simp [hSize] at hOk
      · simp only [hSize, Bool.false_eq_true, if_false, hSch] at hOk
        by_cases hReq : requirePqc = true
        · simp [hReq] at hOk
        · simp only [hReq, if_false] at hOk
          by_cases hPqc : hasAnyPqcField cp = true
          · simp [hPqc] at hOk
          · cases hF : hasAnyPqcField cp <;> simp [hF] at hPqc ⊢
  have hv2 : requirePqc = true →
      cp.scheme = .v2 ∧
      ∃ pqcPk, cp.pqcPubkey = some pqcPk ∧ StreamSignedEvent.mk pqcPk (checkpointMsg cp) ∈ ca.pqcLog := by
    intro hReq
    subst hReq
    rcases verifyCheckpoint_requirePqc_spec ca cp hOk with
      ⟨_, hSch, _, pqcPk, pqcSig, _, hPk, _, _, hPqcSig⟩
    exact ⟨hSch, pqcPk, hPk, ca.eufCmaPqc pqcPk (checkpointMsg cp) pqcSig hPqcSig⟩
  exact ⟨hBip, hv1, hv2⟩

def conflictingOrderedCheckpoints
    (ca : StreamCryptoAssumptions) (proof : EquivocationProof)
    (first second : StreamCheckpoint) : Prop :=
  (proof.violation = .sameSeq ∧
    first.seq = second.seq ∧
    (first.treeRoot ≠ second.treeRoot ∨ first.lastChunkHash ≠ second.lastChunkHash)) ∨
  (proof.violation = .postEos ∧ first.seq < second.seq ∧ first.isEos = true) ∨
  (proof.violation = .inconsistentHistory ∧
    first.seq < second.seq ∧
    proof.actualPrefixRoot ≠ first.treeRoot ∧
    proof.consistencyProof.isEmpty = false ∧
    ca.verifyConsistency first.treeSize second.treeSize
      proof.actualPrefixRoot second.treeRoot proof.consistencyProof = true)

theorem stream_equivocation_anti_framing
    (ca : StreamCryptoAssumptions) (requirePqc : Bool) (proof : EquivocationProof)
    (hVer : verifyEquivocationProof ca requirePqc proof = true) :
    sameCuratorSigner proof.checkpointA proof.checkpointB = true ∧
    StreamSignedEvent.mk proof.checkpointA.pubkey (checkpointMsg proof.checkpointA) ∈ ca.bip340Log ∧
    StreamSignedEvent.mk proof.checkpointB.pubkey (checkpointMsg proof.checkpointB) ∈ ca.bip340Log ∧
    (proof.checkpointA.scheme = .v1 → hasAnyPqcField proof.checkpointA = false) ∧
    (proof.checkpointB.scheme = .v1 → hasAnyPqcField proof.checkpointB = false) ∧
    (requirePqc = true →
      ∃ pkA pkB,
        proof.checkpointA.scheme = .v2 ∧
        proof.checkpointB.scheme = .v2 ∧
        proof.checkpointA.pqcPubkey = some pkA ∧
        proof.checkpointB.pqcPubkey = some pkB ∧
        StreamSignedEvent.mk pkA (checkpointMsg proof.checkpointA) ∈ ca.pqcLog ∧
        StreamSignedEvent.mk pkB (checkpointMsg proof.checkpointB) ∈ ca.pqcLog) ∧
    let (first, second) :=
      if proof.checkpointA.seq ≤ proof.checkpointB.seq then
        (proof.checkpointA, proof.checkpointB)
      else
        (proof.checkpointB, proof.checkpointA)
    conflictingOrderedCheckpoints ca proof first second := by
  unfold verifyEquivocationProof at hVer
  by_cases h1 : (proof.streamId == "") = true
  · simp [h1] at hVer
  · simp only [h1, Bool.false_eq_true, if_false] at hVer
    by_cases h2 : (!verifyCheckpoint ca requirePqc proof.checkpointA) = true
    · simp [h2] at hVer
    · simp only [h2, Bool.false_eq_true, if_false] at hVer
      by_cases h3 : (!verifyCheckpoint ca requirePqc proof.checkpointB) = true
      · simp [h3] at hVer
      · simp only [h3, Bool.false_eq_true, if_false] at hVer
        by_cases h4 : (!(proof.checkpointA.streamId == proof.streamId && proof.checkpointB.streamId == proof.streamId)) = true
        · simp [h4] at hVer
        · simp only [h4, Bool.false_eq_true, if_false] at hVer
          by_cases h5 : (!sameCuratorSigner proof.checkpointA proof.checkpointB) = true
          · simp [h5] at hVer
          · simp only [h5, Bool.false_eq_true, if_false] at hVer
            have hVerA : verifyCheckpoint ca requirePqc proof.checkpointA = true := by
              cases hA : verifyCheckpoint ca requirePqc proof.checkpointA <;> simp [hA] at h2 ⊢
            have hVerB : verifyCheckpoint ca requirePqc proof.checkpointB = true := by
              cases hB : verifyCheckpoint ca requirePqc proof.checkpointB <;> simp [hB] at h3 ⊢
            have hSameCur : sameCuratorSigner proof.checkpointA proof.checkpointB = true := by
              cases hS : sameCuratorSigner proof.checkpointA proof.checkpointB <;> simp [hS] at h5 ⊢
            rcases verifyCheckpoint_implies_logs ca requirePqc proof.checkpointA hVerA with ⟨hBipA, hv1A, hv2A⟩
            rcases verifyCheckpoint_implies_logs ca requirePqc proof.checkpointB hVerB with ⟨hBipB, hv1B, hv2B⟩
            refine ⟨hSameCur, hBipA, hBipB, hv1A, hv1B, ?_, ?_⟩
            · intro hReq
              rcases hv2A hReq with ⟨hSchA, pkA, hPkA, hLogA⟩
              rcases hv2B hReq with ⟨hSchB, pkB, hPkB, hLogB⟩
              exact ⟨pkA, pkB, hSchA, hSchB, hPkA, hPkB, hLogA, hLogB⟩
            · dsimp
              by_cases hOrd : proof.checkpointA.seq ≤ proof.checkpointB.seq
              · simp only [hOrd, if_true] at hVer ⊢
                cases hViol : proof.violation with
                | sameSeq =>
                    simp only [hViol, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne] at hVer
                    left
                    exact ⟨hViol, hVer.1, hVer.2⟩
                | postEos =>
                    simp only [hViol, Bool.and_eq_true, decide_eq_true_eq] at hVer
                    right; left
                    exact ⟨hViol, hVer⟩
                | inconsistentHistory =>
                    simp only [hViol, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, bne_iff_ne] at hVer
                    right; right
                    exact ⟨hViol, hVer.1.1.1, hVer.1.1.2, hVer.1.2, hVer.2⟩
              · simp only [hOrd, if_false] at hVer ⊢
                cases hViol : proof.violation with
                | sameSeq =>
                    simp only [hViol, Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq, bne_iff_ne] at hVer
                    left
                    exact ⟨hViol, hVer.1, hVer.2⟩
                | postEos =>
                    simp only [hViol, Bool.and_eq_true, decide_eq_true_eq] at hVer
                    right; left
                    exact ⟨hViol, hVer⟩
                | inconsistentHistory =>
                    simp only [hViol, Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, bne_iff_ne] at hVer
                    right; right
                    exact ⟨hViol, hVer.1.1.1, hVer.1.1.2, hVer.1.2, hVer.2⟩

-- ═══════════════════════════════════════════════════════════════════════════
-- THEOREM 6 (Axis 1 Epistemic Orthogonality): Invariance Under Truth Label Flip
-- ═══════════════════════════════════════════════════════════════════════════

def flipChunkTruth (ch : StreamChunk) : StreamChunk :=
  { ch with semanticTruth := !ch.semanticTruth }

def flipStreamTruth (doc : StreamDoc) : StreamDoc :=
  { doc with chunks := doc.chunks.map flipChunkTruth }

private theorem chunksValid_map_flip (chunks : List StreamChunk) :
    ∀ expectedSeq expectedPrev,
      chunksValid expectedSeq expectedPrev (chunks.map flipChunkTruth) =
        chunksValid expectedSeq expectedPrev chunks := by
  induction chunks with
  | nil =>
      intro _ _
      rfl
  | cons ch rest ih =>
      intro expectedSeq expectedPrev
      simp [chunksValid, flipChunkTruth, ih (expectedSeq + 1) ch.chunkHash]

private theorem map_hash_flip (chunks : List StreamChunk) :
    (chunks.map flipChunkTruth).map (·.chunkHash) = chunks.map (·.chunkHash) := by
  induction chunks with
  | nil => rfl
  | cons ch rest ih =>
      simp [flipChunkTruth, ih]

private theorem take_map_hash_flip (n : Nat) (chunks : List StreamChunk) :
    ((chunks.map flipChunkTruth).take n).map (·.chunkHash) =
      (chunks.take n).map (·.chunkHash) := by
  rw [← List.map_take, List.map_map]
  have hcomp : ((fun c : StreamChunk => c.chunkHash) ∘ flipChunkTruth) = (fun c : StreamChunk => c.chunkHash) := by
    funext c
    rfl
  rw [hcomp]

private theorem checkpointMatchesChunks_flip
    (ca : StreamCryptoAssumptions) (chunks : List StreamChunk) (cp : StreamCheckpoint) :
    checkpointMatchesChunks ca (chunks.map flipChunkTruth) cp =
      checkpointMatchesChunks ca chunks cp := by
  unfold checkpointMatchesChunks
  rw [List.getElem?_map, take_map_hash_flip]
  cases h : chunks[cp.seq]? with
  | none => rfl
  | some ch => simp [flipChunkTruth]

private theorem loop_flip
    (ca : StreamCryptoAssumptions) (chunks : List StreamChunk) (streamId : String)
    (requirePqc : Bool) (streamPub : PubKey) (streamScheme : StreamScheme)
    (streamPqc : Option PubKey) :
    ∀ (cps : List StreamCheckpoint) (prevSeq : Nat) (seenEos : Bool),
      checkCheckpointsLoop ca (chunks.map flipChunkTruth) streamId requirePqc
        streamPub streamScheme streamPqc prevSeq seenEos cps =
      checkCheckpointsLoop ca chunks streamId requirePqc
        streamPub streamScheme streamPqc prevSeq seenEos cps := by
  intro cps
  induction cps with
  | nil =>
      intro _ _
      rfl
  | cons hd tl ih =>
      intro prevSeq seenEos
      simp only [checkCheckpointsLoop, checkpointMatchesChunks_flip]
      cases _h :
          (verifyCheckpoint ca requirePqc hd &&
           (hd.streamId == streamId) &&
           (hd.pubkey == streamPub) &&
           (hd.scheme == streamScheme) &&
           pqcKeyConsistent streamScheme streamPqc hd.pqcPubkey &&
           decide (prevSeq ≤ hd.seq) &&
           !seenEos &&
           checkpointMatchesChunks ca chunks hd) <;>
        simp [ih]

private theorem isEmpty_map_flip (chunks : List StreamChunk) :
    (chunks.map flipChunkTruth).isEmpty = chunks.isEmpty := by
  cases chunks <;> rfl

theorem stream_epistemic_orthogonality
    (ca : StreamCryptoAssumptions) (requireEos requirePqc : Bool) (doc : StreamDoc) :
    verifyStream ca requireEos requirePqc (flipStreamTruth doc) =
      verifyStream ca requireEos requirePqc doc := by
  unfold verifyStream flipStreamTruth
  simp only [isEmpty_map_flip, List.length_map, chunksValid_map_flip]
  cases hpre : (doc.streamId == "" || doc.chunks.isEmpty)
  · simp only [hpre, Bool.false_eq_true, if_false]
    cases hch : !chunksValid 0 genesisChunkHash doc.chunks
    · simp only [hch, Bool.false_eq_true, if_false]
      cases doc.checkpoints with
      | nil => rfl
      | cons cp0 rest =>
          simp only [checkpointMatchesChunks_flip, loop_flip]
    · simp [hch]
  · simp [hpre]

-- ═══════════════════════════════════════════════════════════════════════════
-- CONCRETE NON-VACUITY & NEGATIVE WITNESSES
-- ═══════════════════════════════════════════════════════════════════════════

private def wChunk0 : StreamChunk :=
  { seq := 0, prevChunkHash := genesisChunkHash, chunkHash := "h0", semanticTruth := false }

private def wChunk1 : StreamChunk :=
  { seq := 1, prevChunkHash := "h0", chunkHash := "h1", semanticTruth := true }

private def wChunk1Fork : StreamChunk :=
  { seq := 1, prevChunkHash := "h0", chunkHash := "h1_fork", semanticTruth := false }

private def wCpV1Open : StreamCheckpoint :=
  { streamId := "s1"
  , seq := 1
  , treeSize := 2
  , treeRoot := "root_h0_h1"
  , lastChunkHash := "h1"
  , isEos := false
  , pubkey := "pk_curator"
  , scheme := .v1
  , schnorrSig := "sig_bip_v1_open"
  , pqcAlg := none
  , pqcPubkey := none
  , pqcSig := none
  }

private def wCpV1Eos : StreamCheckpoint :=
  { streamId := "s1"
  , seq := 1
  , treeSize := 2
  , treeRoot := "root_h0_h1"
  , lastChunkHash := "h1"
  , isEos := true
  , pubkey := "pk_curator"
  , scheme := .v1
  , schnorrSig := "sig_bip_v1_eos"
  , pqcAlg := none
  , pqcPubkey := none
  , pqcSig := none
  }

private def wCpV1Fork : StreamCheckpoint :=
  { streamId := "s1"
  , seq := 1
  , treeSize := 2
  , treeRoot := "root_h0_h1_fork"
  , lastChunkHash := "h1_fork"
  , isEos := true
  , pubkey := "pk_curator"
  , scheme := .v1
  , schnorrSig := "sig_bip_v1_fork"
  , pqcAlg := none
  , pqcPubkey := none
  , pqcSig := none
  }

private def wCpV2Step0 : StreamCheckpoint :=
  { streamId := "s1"
  , seq := 0
  , treeSize := 1
  , treeRoot := "root_h0"
  , lastChunkHash := "h0"
  , isEos := false
  , pubkey := "pk_curator"
  , scheme := .v2
  , schnorrSig := "sig_bip_v2_0"
  , pqcAlg := some slhDsaAlgName
  , pqcPubkey := some "pqc_pk_curator"
  , pqcSig := some "sig_pqc_v2_0"
  }

private def wCpV2Eos : StreamCheckpoint :=
  { streamId := "s1"
  , seq := 1
  , treeSize := 2
  , treeRoot := "root_h0_h1"
  , lastChunkHash := "h1"
  , isEos := true
  , pubkey := "pk_curator"
  , scheme := .v2
  , schnorrSig := "sig_bip_v2_eos"
  , pqcAlg := some slhDsaAlgName
  , pqcPubkey := some "pqc_pk_curator"
  , pqcSig := some "sig_pqc_v2_eos"
  }

private def witnessStreamMerkleRoot : List Digest → Digest
  | ["h0"] => "root_h0"
  | ["h0", "h1"] => "root_h0_h1"
  | ["h0", "h1_fork"] => "root_h0_h1_fork"
  | _ => "root_other"

private def witnessStreamCA : StreamCryptoAssumptions where
  merkleRoot := witnessStreamMerkleRoot
  verifyConsistency := fun m n prefRoot secRoot pf =>
    (m == 1 && n == 2 && prefRoot == "root_h0_rewritten" && secRoot == "root_h0_h1" && pf == ["h1"]) ||
    (m == 1 && n == 2 && prefRoot == "root_h0" && secRoot == "root_h0_h1" && pf == ["h1"])
  verifyBip340 := fun pk msg sig =>
    (pk == "pk_curator" &&
      ((msg == checkpointMsg wCpV1Open && sig == "sig_bip_v1_open") ||
       (msg == checkpointMsg wCpV1Eos && sig == "sig_bip_v1_eos") ||
       (msg == checkpointMsg wCpV1Fork && sig == "sig_bip_v1_fork") ||
       (msg == checkpointMsg wCpV2Step0 && sig == "sig_bip_v2_0") ||
       (msg == checkpointMsg wCpV2Eos && sig == "sig_bip_v2_eos")))
  verifyPqc := fun pk msg sig =>
    (pk == "pqc_pk_curator" &&
      ((msg == checkpointMsg wCpV2Step0 && sig == "sig_pqc_v2_0") ||
       (msg == checkpointMsg wCpV2Eos && sig == "sig_pqc_v2_eos")))
  pqcBackendAvailable := true
  bip340Log :=
    [ ⟨"pk_curator", checkpointMsg wCpV1Open⟩
    , ⟨"pk_curator", checkpointMsg wCpV1Eos⟩
    , ⟨"pk_curator", checkpointMsg wCpV1Fork⟩
    , ⟨"pk_curator", checkpointMsg wCpV2Step0⟩
    , ⟨"pk_curator", checkpointMsg wCpV2Eos⟩
    ]
  pqcLog :=
    [ ⟨"pqc_pk_curator", checkpointMsg wCpV2Step0⟩
    , ⟨"pqc_pk_curator", checkpointMsg wCpV2Eos⟩
    ]
  eufCmaBip340 := by
    intro pk msg sig h
    dsimp at h
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
    rcases h with ⟨rfl, hcases⟩
    rcases hcases with (((⟨rfl, _⟩ | ⟨rfl, _⟩) | ⟨rfl, _⟩) | ⟨rfl, _⟩) | ⟨rfl, _⟩ <;> simp
  eufCmaPqc := by
    intro pk msg sig h
    dsimp at h
    simp only [Bool.and_eq_true, Bool.or_eq_true, beq_iff_eq] at h
    rcases h with ⟨rfl, ⟨rfl, _⟩ | ⟨rfl, _⟩⟩ <;> simp

/-- Non-vacuity 1: Valid v1 stream passes `verifyStream` with `requireEos = true, requirePqc = false`. -/
theorem non_vacuity_stream_v1_accepted :
    verifyStream witnessStreamCA true false
      { streamId := "s1", chunks := [wChunk0, wChunk1], checkpoints := [wCpV1Eos] } = true := by
  decide

/-- Non-vacuity 2: Valid v2 hybrid stream passes `verifyStream` with `requireEos = true, requirePqc = true`. -/
theorem non_vacuity_stream_v2_accepted :
    verifyStream witnessStreamCA true true
      { streamId := "s1", chunks := [wChunk0, wChunk1], checkpoints := [wCpV2Step0, wCpV2Eos] } = true := by
  decide

/-- Non-vacuity 3: Honest close (`wCpV1Open` -> `wCpV1Eos`) passes checkpoints & stream and is NOT equivocation. -/
theorem non_vacuity_stream_honest_close :
    verifyCheckpoint witnessStreamCA false wCpV1Open = true ∧
    verifyCheckpoint witnessStreamCA false wCpV1Eos = true ∧
    verifyStream witnessStreamCA true false
      { streamId := "s1", chunks := [wChunk0, wChunk1], checkpoints := [wCpV1Eos] } = true ∧
    verifyEquivocationProof witnessStreamCA false
      { streamId := "s1"
      , violation := .sameSeq
      , checkpointA := wCpV1Open
      , checkpointB := wCpV1Eos
      , actualPrefixRoot := ""
      , consistencyProof := []
      } = false := by
  decide

/-- Non-vacuity 4: Conflicting same-seq checkpoints form a valid accepted `EQUIVOCATION_PROOF`. -/
theorem non_vacuity_stream_equivocation_accepted :
    verifyEquivocationProof witnessStreamCA false
      { streamId := "s1"
      , violation := .sameSeq
      , checkpointA := wCpV1Open
      , checkpointB := wCpV1Fork
      , actualPrefixRoot := ""
      , consistencyProof := []
      } = true := by
  decide

/-- Positive witness for O(log N) `EQUIVOCATION_INCONSISTENT_HISTORY` accepted under `requirePqc = true`. -/
example :
    verifyEquivocationProof witnessStreamCA true
      { streamId := "s1"
      , violation := .inconsistentHistory
      , checkpointA := wCpV2Step0
      , checkpointB := wCpV2Eos
      , actualPrefixRoot := "root_h0_rewritten"
      , consistencyProof := ["h1"]
      } = true := by
  decide

/-- Negative witness for O(log N) `EQUIVOCATION_INCONSISTENT_HISTORY`: consistent prefix (`actualPrefixRoot = first.treeRoot`) rejected. -/
example :
    verifyEquivocationProof witnessStreamCA true
      { streamId := "s1"
      , violation := .inconsistentHistory
      , checkpointA := wCpV2Step0
      , checkpointB := wCpV2Eos
      , actualPrefixRoot := "root_h0"
      , consistencyProof := ["h1"]
      } = false := by
  decide

/-- Negative witness 1 (M2): v2 -> v1 mid-stream downgrade is rejected. -/
example :
    verifyStream witnessStreamCA true false
      { streamId := "s1", chunks := [wChunk0, wChunk1], checkpoints := [wCpV2Step0, wCpV1Eos] } = false := by
  decide

/-- Negative witness 2 (M2): v1 -> v2 mid-stream upgrade is rejected. -/
example :
    verifyStream witnessStreamCA true false
      { streamId := "s1"
      , chunks := [wChunk0, wChunk1]
      , checkpoints := [{ wCpV2Step0 with scheme := .v1, pqcAlg := none, pqcPubkey := none, pqcSig := none }, wCpV2Eos]
      } = false := by
  decide

/-- Negative witness 3 (H4): Uncheckpointed trailing chunk (`wChunk1`) is rejected even with `requireEos = false`. -/
example :
    verifyStream witnessStreamCA false true
      { streamId := "s1", chunks := [wChunk0, wChunk1], checkpoints := [wCpV2Step0] } = false := by
  decide

/-- Negative witness 4 (Iter 1): v1 checkpoint carrying injected PQC metadata is rejected. -/
example :
    verifyCheckpoint witnessStreamCA false
      { wCpV1Open with pqcAlg := some slhDsaAlgName } = false := by
  decide

end VeritasFormal
