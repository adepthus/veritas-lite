/-
  VeritasFormal.ToolGate
  Pre-Execution Gate (`VeritasToolGate`) state-machine safety and
  Hybrid PQC (`veritas/bundle-sig/v2`) anti-downgrade policy verification.
-/

import VeritasFormal.Primitives

namespace VeritasFormal

-- ═══════════════════════════════════════════════════════════════════════════
-- PART A: Pre-Execution Gate (`VeritasToolGate`)
-- ═══════════════════════════════════════════════════════════════════════════

/-- Metadata required before any tool side effects can execute. -/
structure PrecommitRecord where
  toolName : String
  hypothesis : String
  falsifier : String
  inputDigest : Digest
  policyOk : Bool
  deriving DecidableEq, Repr

def PrecommitRecord.valid (rec : PrecommitRecord) : Prop :=
  rec.toolName ≠ "" ∧
  rec.hypothesis ≠ "" ∧
  rec.falsifier ≠ "" ∧
  rec.inputDigest ≠ "" ∧
  rec.policyOk = true

/-- Control states of `VeritasToolGate`. -/
inductive GateState where
  | idle
  | precommittedFsync (rec : PrecommitRecord)
  | executed (rec : PrecommitRecord)
  | rejected (reason : String)
  deriving DecidableEq, Repr

/-- Single-step state transition relation (`GateStep s1 s2`). -/
inductive GateStep : GateState → GateState → Prop where
  | commitFsync (rec : PrecommitRecord) :
      rec.valid →
      GateStep .idle (.precommittedFsync rec)
  | blockInvalid (rec : PrecommitRecord) (reason : String) :
      ¬ rec.valid →
      GateStep .idle (.rejected reason)
  | executeTool (rec : PrecommitRecord) :
      GateStep (.precommittedFsync rec) (.executed rec)

/-- Multi-step transition path from `idle` to `s`. -/
inductive Reachable : GateState → Prop where
  | init : Reachable .idle
  | step {s1 s2 : GateState} : Reachable s1 → GateStep s1 s2 → Reachable s2

theorem tool_gate_no_direct_jump (rec : PrecommitRecord) :
    ¬ GateStep .idle (.executed rec) := by
  intro h
  cases h

theorem tool_gate_no_exec_without_precommit (rec : PrecommitRecord)
    (hReach : Reachable (.executed rec)) :
    Reachable (.precommittedFsync rec) ∧ rec.valid := by
  cases hReach with
  | step hPrev hStep =>
      cases hStep with
      | executeTool =>
          refine ⟨hPrev, ?_⟩
          cases hPrev with
          | step hIdle hPreStep =>
              cases hPreStep with
              | commitFsync _ hVal => exact hVal

-- ═══════════════════════════════════════════════════════════════════════════
-- PART B: Hybrid PQC Envelope (`veritas/bundle-sig/v2`) & Anti-Downgrade
-- ═══════════════════════════════════════════════════════════════════════════

inductive BundleScheme where
  | v1
  | v2
  deriving DecidableEq, Repr

inductive VerifyPolicy where
  | legacyAllowV1
  | requireHybrid
  deriving DecidableEq, Repr

inductive HybridVerdict where
  | accepted
  | rejected (reason : CheckReason)
  deriving DecidableEq, Repr

structure HybridInput where
  scheme : BundleScheme
  pqcBackendAvailable : Bool
  bip340Valid : Bool
  pqcValid : Bool
  deriving DecidableEq, Repr

/-- Fail-closed hybrid signature policy evaluator. -/
def verifyHybrid (policy : VerifyPolicy) (inp : HybridInput) : HybridVerdict :=
  match policy, inp.scheme with
  | .requireHybrid, .v1 =>
      .rejected .pqcRequiredDowngradeRejected
  | .legacyAllowV1, .v1 =>
      if inp.bip340Valid then .accepted else .rejected .signature
  | _, .v2 =>
      if !inp.pqcBackendAvailable then
        .rejected .pqcBackendUnavailable
      else if inp.bip340Valid && inp.pqcValid then
        .accepted
      else
        .rejected .signature

theorem hybrid_accept_iff (inp : HybridInput) :
    verifyHybrid .requireHybrid inp = .accepted ↔
      (inp.scheme = .v2 ∧ inp.pqcBackendAvailable = true ∧ inp.bip340Valid = true ∧ inp.pqcValid = true) := by
  cases hs : inp.scheme <;>
  cases hb : inp.pqcBackendAvailable <;>
  cases h1 : inp.bip340Valid <;>
  cases h2 : inp.pqcValid <;>
  simp [verifyHybrid, hs, hb, h1, h2]

theorem hybrid_rejects_v1_downgrade (inp : HybridInput)
    (hv1 : inp.scheme = .v1) :
    verifyHybrid .requireHybrid inp = .rejected .pqcRequiredDowngradeRejected := by
  simp [verifyHybrid, hv1]

theorem v2_never_falls_back_without_pqc_backend (policy : VerifyPolicy) (inp : HybridInput)
    (hv2 : inp.scheme = .v2)
    (hNoBackend : inp.pqcBackendAvailable = false) :
    verifyHybrid policy inp = .rejected .pqcBackendUnavailable := by
  cases policy <;> simp [verifyHybrid, hv2, hNoBackend]

theorem hybrid_rejects_either_sig_failure (policy : VerifyPolicy) (inp : HybridInput)
    (hv2 : inp.scheme = .v2)
    (hBackend : inp.pqcBackendAvailable = true)
    (hFail : inp.bip340Valid = false ∨ inp.pqcValid = false) :
    verifyHybrid policy inp = .rejected .signature := by
  cases policy <;> cases hFail with
  | inl h => simp [verifyHybrid, hv2, hBackend, h]
  | inr h => simp [verifyHybrid, hv2, hBackend, h]

-- ═══════════════════════════════════════════════════════════════════════════
-- NON-VACUITY WITNESSES: Valid ToolGate Execution & Valid Hybrid Acceptance
-- ═══════════════════════════════════════════════════════════════════════════

def witnessPrecommit : PrecommitRecord :=
  { toolName := "eval_policy"
  , hypothesis := "Evaluate candidate policy"
  , falsifier := "Abort if pass_rate < 0.99"
  , inputDigest := "sha256_input_digest"
  , policyOk := true
  }

theorem non_vacuity_tool_gate_executes :
    Reachable (.executed witnessPrecommit) := by
  have hValid : witnessPrecommit.valid := by
    simp [PrecommitRecord.valid, witnessPrecommit]
  exact Reachable.step
    (Reachable.step Reachable.init (GateStep.commitFsync witnessPrecommit hValid))
    (GateStep.executeTool witnessPrecommit)

theorem non_vacuity_hybrid_v2_accepts :
    verifyHybrid .requireHybrid
      { scheme := .v2, pqcBackendAvailable := true, bip340Valid := true, pqcValid := true } = .accepted := by
  decide

end VeritasFormal
