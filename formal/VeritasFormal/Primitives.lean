/-
  VeritasFormal.Primitives
  Abstract protocol types, domain separators, constants, and explicit
  cryptographic assumption parameterization (no global axioms).
-/

namespace VeritasFormal

abbrev Digest := String
abbrev PubKey := String
abbrev Sig := String

/-- Cryptographic signing domains separating bundle envelopes, challenges, and settlements. -/
inductive SigningDomain where
  | bundleSigV1
  | bundleSigV2
  | challengeV1
  | settleV1
  | challengeV2
  | settleV2
  deriving DecidableEq, Repr

/-- Exact wire domain tags matching `veritas_lite`. -/
def SigningDomain.tag : SigningDomain → String
  | .bundleSigV1 => "veritas/bundle-sig/v1"
  | .bundleSigV2 => "veritas/bundle-sig/v2"
  | .challengeV1 => "veritas/challenge/v1"
  | .settleV1    => "veritas/settle/v1"
  | .challengeV2 => "veritas/challenge/v2"
  | .settleV2    => "veritas/settle/v2"

theorem SigningDomain.tag_injective :
    ∀ a b : SigningDomain, a.tag = b.tag → a = b := by
  intro a b h
  cases a <;> cases b <;> simp [SigningDomain.tag] at h <;> rfl

/-- Discrete verifiability states `M_verifiability` (orthogonal to PoW irreversibility). -/
inductive VerifiabilityState where
  | unverified
  | challenged
  | settledByOracle
  | settledByConsensus
  deriving DecidableEq, Repr

/-- Supported external verification mechanisms and forbidden PoW-derived mechanisms. -/
inductive Mechanism where
  | bitvmFraudProof
  | multipartyWitnessQuorum
  | level0BondedOracle
  | voicePowerKuhnianWindow
  | forbiddenSelfDerived (name : String)
  | other (name : String)
  deriving DecidableEq, Repr

def Mechanism.isAllowedOracle : Mechanism → Bool
  | .bitvmFraudProof => true
  | .multipartyWitnessQuorum => true
  | .level0BondedOracle => true
  | _ => false

def Mechanism.isAllowedConsensus : Mechanism → Bool
  | .voicePowerKuhnianWindow => true
  | _ => false

/-- Machine-readable `CHECK-V1` / verifier outcome tokens. -/
inductive CheckReason where
  | ok
  | schema
  | scalarTruth
  | legacyNoncanonical
  | selfCertified
  | scoreMismatch
  | hashMismatch
  | seal
  | signature
  | pqcRequiredDowngradeRejected
  | pqcBackendUnavailable
  deriving DecidableEq, Repr

/-- Protocol constants mirrored from `veritas_lite/_engine/constants.py` and `veritas_check.py`. -/
def minQuorumIndependentSigners : Nat := 2
def minConsensusWindowBlocks : Nat := 144
def canonicalParamsVersion : String := "irreversibility_params_v1"

def forbiddenScalarKeys : List String :=
  [ "mass"
  , "truth"
  , "truth_score"
  , "truth_value"
  , "truth_mass"
  , "epistemic_score"
  , "epistemic_truth"
  , "m_e"
  ]

/-- Domain-separated message authenticated by BIP-340 / PQC signatures. -/
structure SignedMessage where
  domain : SigningDomain
  targetDigest : Digest
  payload : String
  deriving DecidableEq, Repr

/-- Explicit audit record of a signature issued under EUF-CMA security. -/
structure SignedEvent where
  signer : PubKey
  msg : SignedMessage
  deriving DecidableEq, Repr

/-- Immutable Layer 1 author commitment fields (`AUTHOR_COMMITMENT_FIELDS`). -/
structure Bundle where
  schema : String
  createdAt : String
  contentSha256 : Digest
  contentBlake2b : Digest
  contentName : String
  claimantPubkeys : List PubKey
  sealId : String
  aiClaim : String
  deriving DecidableEq, Repr

/--
  Explicit cryptographic assumptions parameterized into protocol theorems.
  No global Lean axiom is declared anywhere in the formalization.
-/
structure CryptoAssumptions where
  bundleDigest : Bundle → Digest
  verifyBip340 : PubKey → SignedMessage → Sig → Bool
  verifyPqc : PubKey → SignedMessage → Sig → Bool
  bip340Log : List SignedEvent
  pqcLog : List SignedEvent
  collisionResistant :
    ∀ b1 b2 : Bundle, bundleDigest b1 = bundleDigest b2 → b1 = b2
  eufCmaBip340 :
    ∀ pk msg sig, verifyBip340 pk msg sig = true → SignedEvent.mk pk msg ∈ bip340Log
  eufCmaPqc :
    ∀ pk msg sig, verifyPqc pk msg sig = true → SignedEvent.mk pk msg ∈ pqcLog

end VeritasFormal
