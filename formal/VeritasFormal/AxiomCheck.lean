/-
  VeritasFormal.AxiomCheck
  Prints kernel axioms for every theorem during `lake build`.
  CI fails if `sorryAx` or any non-standard axiom appears.
-/

import VeritasFormal.CheckV1
import VeritasFormal.ToolGate
import VeritasFormal.StreamV1

namespace VeritasFormal

#print axioms SigningDomain.tag_injective
#print axioms scalar_truth_always_rejected
#print axioms root_scalar_key_rejected
#print axioms extra_scalar_key_rejected
#print axioms scalar_mass_field_rejected
#print axioms epistemic_orthogonality
#print axioms anti_self_certification_oracle
#print axioms anti_self_certification_consensus
#print axioms anti_self_certification_under_euf_cma
#print axioms duplicate_single_key_fails_oracle_quorum
#print axioms duplicate_single_key_fails_consensus_quorum
#print axioms consensus_requires_min_window
#print axioms anti_transplant_binding
#print axioms anti_transplant_under_euf_cma
#print axioms cross_domain_anti_replay
#print axioms tool_gate_no_direct_jump
#print axioms tool_gate_no_exec_without_precommit
#print axioms hybrid_accept_iff
#print axioms hybrid_rejects_v1_downgrade
#print axioms v2_never_falls_back_without_pqc_backend
#print axioms hybrid_rejects_either_sig_failure
#print axioms non_vacuity_checkV1_oracle_accepted
#print axioms non_vacuity_checkV1_consensus_accepted
#print axioms non_vacuity_tool_gate_executes
#print axioms non_vacuity_hybrid_v2_accepts
#print axioms stream_single_scheme_immutability
#print axioms stream_require_pqc_enforces_hybrid_v2
#print axioms stream_tip_coverage_and_eos
#print axioms stream_honest_close_not_equivocation
#print axioms stream_equivocation_anti_framing
#print axioms stream_epistemic_orthogonality
#print axioms non_vacuity_stream_v1_accepted
#print axioms non_vacuity_stream_v2_accepted
#print axioms non_vacuity_stream_honest_close
#print axioms non_vacuity_stream_equivocation_accepted

end VeritasFormal
