# -*- coding: utf-8 -*-
"""Internal modular decomposition of the Veritas Core Engine.

DAG dependency order (strictly acyclic):
    constants -> seals
    constants -> op_return
    constants -> attestation -> verifiability -> mass
"""
from __future__ import annotations
