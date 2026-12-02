# Origin (`ORIGIN.md`)

`veritas-lite` grew out of a simple, recurring human problem: **records that lack an independent, tamper-evident anchor in time fail at the exact moment a dispute arises.**

Long before modern AI agents existed, paper and digital records alike suffered from the same structural weakness — whoever controls the storage medium can quietly revise, backdate, or omit prior commitments after the fact. With autonomous AI systems and fast-moving ML pipelines, that weakness scales by orders of magnitude: inside mutable local memory or centralized logs, rewriting reasoning traces, evaluation inputs, or action histories costs essentially nothing.

The project began as an experiment in anchoring local timestamps to Bitcoin's Proof-of-Work timechain and evolved through rigorous internal critique into three clear engineering principles:

1. **Separate irreversibility from truth.** Anchoring bytes in time proves commitment sequence and revision cost (`M_irreversibility`), never semantic truth (`M_verifiability`).
2. **Forbid self-certification.** No proposer — human or machine — should be able to unilaterally declare its own commitment externally settled.
3. **Keep human custody sovereign and verification local.** Any auditor should be able to verify a bundle, a dataset manifest, or an agent's causal chain offline with a binary `OK` / `FAIL` verdict and zero dependence on a central server.

`veritas-lite` is the minimal, open-source realization of those three principles.
