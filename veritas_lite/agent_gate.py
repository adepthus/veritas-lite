# -*- coding: utf-8 -*-
"""Pre-Execution Gate & Agent Flight Recorder Middleware (`veritas_lite.agent_gate`).

License: Apache-2.0 (see LICENSE and NOTICE).

Addresses the Pre-Commit Selective Logging threat: instead of trusting an agent to
log its reasoning *after* seeing a tool's outcome, `VeritasToolGate` wraps tool
execution (plain Python functions, MCP handlers, LangGraph / Agents SDK tools) so
that **no tool executes until a pre-execution commitment** (`hypothesis`, `falsifier`,
and canonical `args` hash) is verified against the existing chain and durably
`fsync`-committed to the append-only JSONL Flight Recorder.

Fail-closed guarantees:
  1. Missing/empty `hypothesis` or `falsifier` -> refuses tool execution (`PreExecutionGateError`).
  2. Tampered or broken existing Flight Recorder JSONL -> refuses tool execution (`PreExecutionGateError`).
  3. Optional `policy_fn(tool_name, payload, hypothesis, falsifier)` returns False -> refuses execution.
  4. Optional `require_signed_precommit=True` enforces BIP-340 Schnorr signing on every pre/post step.
  5. Both normal return values and raised exceptions are causally sealed in a linked post-execution step.
"""
from __future__ import annotations

import array
import asyncio
import base64
import collections
import copy
import dataclasses
import datetime
import decimal
import enum
import functools
import inspect
import io
import json
import logging
import math
import pathlib
import threading
import uuid
from typing import Any, Callable, Dict, Optional, Set, Tuple

_LOG = logging.getLogger(__name__)

from ._file_lock import _sidecar_file_lock, reject_symlink_path
from .crypto_core import xonly_pubkey_from_privkey
from .veritas_ai_bundle import build_ai_bundle, write_ai_bundle
from .veritas_iteration_loop import (
    IterationLoopError,
    IterationStep,
    append_step_jsonl,
    sha256_hex,
    verify_chain_jsonl,
)

PRE_EXECUTION_OUTPUT_SENTINEL = sha256_hex("veritas/pre-execution-pending/v1")


class PreExecutionGateError(RuntimeError):
    """Raised when a tool call is blocked before execution (fail-closed)."""


def _qualified_name(obj: Any) -> str:
    mod = getattr(obj, "__module__", None) or ""
    qual = getattr(obj, "__qualname__", None) or getattr(obj, "__name__", None) or type(obj).__name__
    return f"{mod}.{qual}" if mod else qual


def _canonical_sort_key(normalized: Any) -> str:
    return json.dumps(
        normalized,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    )


def _snapshot_value(obj: Any, label: str) -> Any:
    try:
        return copy.deepcopy(obj)
    except Exception as exc:
        raise PreExecutionGateError(f"Cannot snapshot {label} for pre-execution gate: {exc}") from exc


def _normalize_for_json(
    obj: Any,
    _seen: Optional[Set[int]] = None,
    *,
    _depth: int = 0,
    max_depth: int = 64,
) -> Any:
    """Canonically normalize arbitrary Python objects into deterministic JSON-safe values.

    Never falls back to `repr()` or memory addresses (`0x7f...`).
    """
    if _depth > max_depth:
        raise PreExecutionGateError(f"Object nesting depth exceeds maximum ({max_depth})")
    if obj is None:
        return None
    if isinstance(obj, enum.Enum):
        return {
            "__type__": "enum",
            "cls": _qualified_name(type(obj)),
            "name": obj.name,
            "value": _normalize_for_json(obj.value, _seen, _depth=_depth + 1, max_depth=max_depth),
        }
    if isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj):
            return {"__type__": "float", "v": "NaN"}
        if math.isinf(obj):
            return {"__type__": "float", "v": "Infinity" if obj > 0 else "-Infinity"}
        if obj == 0.0:
            return 0.0
        return obj
    if isinstance(obj, str):
        return obj
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return {
            "__type__": "bytes_b64",
            "v": base64.b64encode(bytes(obj)).decode("ascii"),
        }
    if isinstance(obj, io.BytesIO):
        return {
            "__type__": "BytesIO",
            "v": base64.b64encode(obj.getvalue()).decode("ascii"),
        }
    if isinstance(obj, io.StringIO):
        return {
            "__type__": "StringIO",
            "v": obj.getvalue(),
        }
    if isinstance(obj, io.IOBase):
        raise PreExecutionGateError(
            f"Unserializable IO object {type(obj).__name__} rejected by pre-execution gate"
        )
    if inspect.isgenerator(obj) or inspect.iscoroutine(obj) or inspect.isasyncgen(obj):
        raise PreExecutionGateError(
            f"Unserializable stateful {type(obj).__name__} rejected by pre-execution gate"
        )
    if isinstance(obj, pathlib.PurePath):
        return {"__type__": "path", "v": str(obj)}
    if isinstance(obj, uuid.UUID):
        return {"__type__": "uuid", "v": str(obj)}
    if isinstance(obj, decimal.Decimal):
        return {"__type__": "decimal", "v": str(obj)}
    if isinstance(obj, (datetime.datetime, datetime.date, datetime.time)):
        return {"__type__": type(obj).__name__, "v": obj.isoformat()}
    if isinstance(obj, type):
        return {"__type__": "type", "cls": _qualified_name(obj)}

    if _seen is None:
        _seen = set()
    obj_id = id(obj)
    if obj_id in _seen:
        return {"__type__": "cycle", "cls": _qualified_name(type(obj))}

    _seen.add(obj_id)
    try:
        if isinstance(obj, dict):
            if all(type(k) is str for k in obj.keys()) and "__type__" not in obj:
                return {
                    k: _normalize_for_json(obj[k], _seen, _depth=_depth + 1, max_depth=max_depth)
                    for k in sorted(obj.keys())
                }
            pairs = [
                [
                    _normalize_for_json(k, _seen, _depth=_depth + 1, max_depth=max_depth),
                    _normalize_for_json(v, _seen, _depth=_depth + 1, max_depth=max_depth),
                ]
                for k, v in obj.items()
            ]
            pairs.sort(key=_canonical_sort_key)
            return {"__type__": "dict", "items": pairs}

        if isinstance(obj, list):
            return [_normalize_for_json(item, _seen, _depth=_depth + 1, max_depth=max_depth) for item in obj]

        if isinstance(obj, tuple):
            return {
                "__type__": "tuple",
                "v": [_normalize_for_json(item, _seen, _depth=_depth + 1, max_depth=max_depth) for item in obj],
            }

        if isinstance(obj, collections.deque):
            return {
                "__type__": "deque",
                "maxlen": obj.maxlen,
                "v": [_normalize_for_json(item, _seen, _depth=_depth + 1, max_depth=max_depth) for item in obj],
            }

        if isinstance(obj, array.array):
            return {
                "__type__": "array",
                "typecode": obj.typecode,
                "v": [_normalize_for_json(item, _seen, _depth=_depth + 1, max_depth=max_depth) for item in obj],
            }

        if isinstance(obj, (set, frozenset)):
            items = [_normalize_for_json(item, _seen, _depth=_depth + 1, max_depth=max_depth) for item in obj]
            items.sort(key=_canonical_sort_key)
            return {
                "__type__": "frozenset" if isinstance(obj, frozenset) else "set",
                "v": items,
            }

        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            fields = {
                f.name: _normalize_for_json(getattr(obj, f.name), _seen, _depth=_depth + 1, max_depth=max_depth)
                for f in sorted(dataclasses.fields(obj), key=lambda field: field.name)
            }
            return {
                "__type__": "dataclass",
                "cls": _qualified_name(type(obj)),
                "fields": fields,
            }

        if isinstance(obj, BaseException):
            return {
                "__type__": "exception",
                "cls": _qualified_name(type(obj)),
                "args": [_normalize_for_json(a, _seen, _depth=_depth + 1, max_depth=max_depth) for a in obj.args],
            }

        if inspect.ismethod(obj):
            return {
                "__type__": "method",
                "self": _normalize_for_json(obj.__self__, _seen, _depth=_depth + 1, max_depth=max_depth),
                "name": _qualified_name(obj.__func__),
            }

        if inspect.isfunction(obj) or inspect.isbuiltin(obj):
            return {
                "__type__": "callable",
                "cls": _qualified_name(type(obj)),
                "name": _qualified_name(obj),
            }

        attrs: Dict[str, Any] = {}
        has_dict = hasattr(obj, "__dict__")
        if has_dict:
            raw_dict = vars(obj)
            for k in sorted(raw_dict.keys(), key=str):
                attrs[str(k)] = _normalize_for_json(raw_dict[k], _seen, _depth=_depth + 1, max_depth=max_depth)
        slot_names: Set[str] = set()
        for base in type(obj).__mro__:
            slots = getattr(base, "__slots__", ())
            if isinstance(slots, str):
                slot_names.add(slots)
            else:
                slot_names.update(slots)
        effective_slots = {s for s in slot_names if s not in ("__dict__", "__weakref__")}
        if not has_dict and not effective_slots:
            raise PreExecutionGateError(
                f"Opaque unserializable object {_qualified_name(type(obj))!r} "
                "(no __dict__ or non-empty __slots__) rejected by pre-execution gate"
            )
        for slot in sorted(effective_slots):
            if slot in attrs:
                continue
            if hasattr(obj, slot):
                attrs[slot] = _normalize_for_json(getattr(obj, slot), _seen, _depth=_depth + 1, max_depth=max_depth)
        return {
            "__type__": "object",
            "cls": _qualified_name(type(obj)),
            "attrs": attrs,
        }
    finally:
        _seen.discard(obj_id)


def _canonical_json_bytes(obj: Any) -> bytes:
    """Serialize arbitrary tool arguments/results deterministically to UTF-8 JSON."""
    normalized = _normalize_for_json(obj)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
        allow_nan=False,
    ).encode("utf-8")


def _canonical_payload_sha256(domain: str, payload: Any) -> str:
    return sha256_hex(f"{domain}\n".encode("utf-8") + _canonical_json_bytes(payload))


def _is_async_callable(fn: Any) -> bool:
    if inspect.iscoroutinefunction(fn):
        return True
    if isinstance(fn, type):
        return False
    return inspect.iscoroutinefunction(getattr(fn, "__call__", None))


class VeritasToolGate:
    """Pre-execution cryptographic gate and causal flight recorder for tool-calling agents.

    Usage::

        gate = VeritasToolGate("agent_flight.jsonl", privkey=privkey_bytes)

        @gate.guard("sql_query", default_falsifier="result rows <= 100 and read-only")
        def sql_query(query: str) -> list[dict]:
            ...

        rows = sql_query(
            "SELECT id FROM orders LIMIT 5",
            _veritas_hypothesis="Fetch 5 recent order IDs for summary",
        )

    Concurrency note:
        ``self._lock`` guards ``precommit`` and ``record_outcome`` separately
        so slow tool calls never deadlock. Under concurrent execution, JSONL
        entries may interleave as ``[PRE:A], [PRE:B], [POST:B], [POST:A]``;
        each ``POST`` entry remains causally linked to its ``PRE`` step via
        ``input_sha256 = pre_step.rolling_hash``.
    """

    def __init__(
        self,
        chain_path: str,
        *,
        privkey: Optional[bytes] = None,
        require_signed_precommit: bool = False,
        policy_fn: Optional[Callable[[str, Dict[str, Any], str, str], bool]] = None,
    ) -> None:
        if not chain_path or not str(chain_path).strip():
            raise ValueError("chain_path must be a non-empty file path")
        if require_signed_precommit and privkey is None:
            raise ValueError("require_signed_precommit=True requires a 32-byte privkey")
        self.chain_path = reject_symlink_path(str(chain_path))
        self._privkey = bytes(privkey) if privkey is not None else None
        self.require_signed_precommit = bool(require_signed_precommit)
        self.policy_fn = policy_fn
        self._lock = threading.RLock()
        self.signer_pubkey: Optional[str] = (
            xonly_pubkey_from_privkey(self._privkey).hex() if self._privkey is not None else None
        )

    def precommit(
        self,
        tool_name: str,
        args_payload: Dict[str, Any],
        *,
        hypothesis: str,
        falsifier: str,
    ) -> IterationStep:
        """Seal and fsync a pre-execution commitment BEFORE the tool runs (fail-closed)."""
        tool = str(tool_name or "").strip()
        if not tool:
            raise PreExecutionGateError("tool_name cannot be empty")
        hyp = str(hypothesis or "").strip()
        fal = str(falsifier or "").strip()
        if not hyp:
            raise PreExecutionGateError(f"Tool '{tool}' blocked: non-empty hypothesis is required before execution")
        if not fal:
            raise PreExecutionGateError(f"Tool '{tool}' blocked: non-empty falsifier is required before execution")
        if self.require_signed_precommit and self._privkey is None:
            raise PreExecutionGateError(f"Tool '{tool}' blocked: signed pre-commit required but privkey is absent")

        committed_args = _snapshot_value(args_payload, "args_payload")
        policy_args = _snapshot_value(committed_args, "args_payload")
        if self.policy_fn is not None:
            try:
                allowed = bool(self.policy_fn(tool, policy_args, hyp, fal))
            except Exception as exc:
                raise PreExecutionGateError(f"Tool '{tool}' blocked by policy_fn error: {exc}") from exc
            if not allowed:
                raise PreExecutionGateError(f"Tool '{tool}' blocked by policy_fn")

        input_hash = _canonical_payload_sha256("veritas/tool-input/v1", {"tool": tool, "args": committed_args})
        proc_hash = _canonical_payload_sha256("veritas/tool-precommit/v1", {"phase": "PRE_EXECUTION", "tool": tool})

        require_sigs = bool(self.require_signed_precommit or self._privkey is not None)
        with self._lock:
            try:
                return append_step_jsonl(
                    self.chain_path,
                    hypothesis=f"[PRE:{tool}] {hyp}",
                    falsifier=fal,
                    input_sha256=input_hash,
                    procedure_sha256=proc_hash,
                    output_sha256=PRE_EXECUTION_OUTPUT_SENTINEL,
                    privkey=self._privkey,
                    require_signatures=require_sigs,
                    expected_pubkey=self.signer_pubkey,
                )
            except (IterationLoopError, ValueError, OSError) as exc:
                raise PreExecutionGateError(
                    f"Tool '{tool}' blocked: pre-execution flight-recorder commit failed ({exc})"
                ) from exc

    def record_outcome(
        self,
        tool_name: str,
        pre_step: IterationStep,
        result_payload: Any,
        *,
        ok: bool = True,
        error_type: Optional[str] = None,
    ) -> IterationStep:
        """Append the post-execution outcome step causally linked to `pre_step`."""
        tool = str(tool_name or "").strip()
        if ok:
            status = "OK"
        elif error_type == "CancelledError":
            status = "CANCELLED"
        else:
            status = f"ERROR:{error_type or 'Exception'}"
        proc_hash = _canonical_payload_sha256(
            "veritas/tool-postexec/v1",
            {"phase": "POST_EXECUTION", "tool": tool, "status": status, "pre_step_index": pre_step.index},
        )
        out_hash = _canonical_payload_sha256(
            "veritas/tool-output/v1",
            {"tool": tool, "ok": bool(ok), "error_type": error_type, "result": result_payload},
        )
        require_sigs = bool(self.require_signed_precommit or self._privkey is not None)
        with self._lock:
            return append_step_jsonl(
                self.chain_path,
                hypothesis=f"[POST:{tool}:{status}] outcome for pre-commit #{pre_step.index}",
                falsifier=pre_step.falsifier,
                input_sha256=pre_step.rolling_hash,
                procedure_sha256=proc_hash,
                output_sha256=out_hash,
                privkey=self._privkey,
                require_signatures=require_sigs,
                expected_pubkey=self.signer_pubkey,
            )

    def _commit_outcome_sync(
        self,
        tool_name: str,
        pre_step: IterationStep,
        result_payload: Any,
        *,
        ok: bool = True,
        error_type: Optional[str] = None,
    ) -> IterationStep:
        try:
            return self.record_outcome(
                tool_name,
                pre_step,
                result_payload,
                ok=ok,
                error_type=error_type,
            )
        except (IterationLoopError, ValueError, OSError) as audit_exc:
            raise PreExecutionGateError(
                f"Tool '{tool_name}' post-execution audit commit failed: {audit_exc}"
            ) from audit_exc

    async def _commit_outcome_async(
        self,
        tool_name: str,
        pre_step: IterationStep,
        result_payload: Any,
        *,
        ok: bool = True,
        error_type: Optional[str] = None,
    ) -> IterationStep:
        try:
            return await asyncio.to_thread(
                self.record_outcome,
                tool_name,
                pre_step,
                result_payload,
                ok=ok,
                error_type=error_type,
            )
        except (IterationLoopError, ValueError, OSError) as audit_exc:
            raise PreExecutionGateError(
                f"Tool '{tool_name}' post-execution audit commit failed: {audit_exc}"
            ) from audit_exc

    def call_tool(
        self,
        tool_name: str,
        fn: Callable[..., Any],
        *args: Any,
        hypothesis: str,
        falsifier: str,
        **kwargs: Any,
    ) -> Any:
        """Execute a synchronous tool behind the fail-closed pre-execution gate."""
        snap_pre_args = _snapshot_value(args, "args")
        snap_pre_kwargs = _snapshot_value(kwargs, "kwargs")
        exec_args = _snapshot_value(snap_pre_args, "args")
        exec_kwargs = _snapshot_value(snap_pre_kwargs, "kwargs")
        payload = {"args": list(snap_pre_args), "kwargs": dict(snap_pre_kwargs)}
        pre_step = self.precommit(tool_name, payload, hypothesis=hypothesis, falsifier=falsifier)
        try:
            result = fn(*exec_args, **exec_kwargs)
        except BaseException as exc:
            self._commit_outcome_sync(
                tool_name,
                pre_step,
                exc,
                ok=False,
                error_type=type(exc).__name__,
            )
            raise
        result_snap = _snapshot_value(result, "result")
        self._commit_outcome_sync(tool_name, pre_step, result_snap, ok=True)
        return result_snap

    async def call_tool_async(
        self,
        tool_name: str,
        fn: Callable[..., Any],
        *args: Any,
        hypothesis: str,
        falsifier: str,
        **kwargs: Any,
    ) -> Any:
        """Execute an async tool (e.g. MCP / LangGraph handler) behind the pre-execution gate."""
        snap_pre_args = _snapshot_value(args, "args")
        snap_pre_kwargs = _snapshot_value(kwargs, "kwargs")
        exec_args = _snapshot_value(snap_pre_args, "args")
        exec_kwargs = _snapshot_value(snap_pre_kwargs, "kwargs")
        payload = {"args": list(snap_pre_args), "kwargs": dict(snap_pre_kwargs)}
        pre_step = await asyncio.to_thread(
            self.precommit,
            tool_name,
            payload,
            hypothesis=hypothesis,
            falsifier=falsifier,
        )
        try:
            result = await fn(*exec_args, **exec_kwargs)
        except BaseException as exc:
            is_cancel = isinstance(exc, asyncio.CancelledError)
            err_payload = {"cancelled": True, "exception": exc} if is_cancel else exc
            err_name = "CancelledError" if is_cancel else type(exc).__name__
            commit_task = asyncio.create_task(
                self._commit_outcome_async(
                    tool_name,
                    pre_step,
                    err_payload,
                    ok=False,
                    error_type=err_name,
                )
            )

            def _consume_commit_exc(task: "asyncio.Task[Any]") -> None:
                if task.cancelled():
                    return
                task_exc = task.exception()
                if task_exc is not None:
                    _LOG.warning(
                        "Tool '%s' post-execution audit commit task failed after cancellation: %s",
                        tool_name,
                        task_exc,
                    )

            commit_task.add_done_callback(_consume_commit_exc)
            await asyncio.shield(commit_task)
            raise
        result_snap = _snapshot_value(result, "result")
        await self._commit_outcome_async(tool_name, pre_step, result_snap, ok=True)
        return result_snap

    def guard(
        self,
        tool_name: Optional[str] = None,
        *,
        default_falsifier: Optional[str] = None,
        hypothesis_fn: Optional[Callable[[tuple, dict], str]] = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator enforcing pre-execution commitment on sync or async tools.

        Callers pass `_veritas_hypothesis="..."` (and optionally `_veritas_falsifier="..."`)
        as keyword arguments, or configure `hypothesis_fn` / `default_falsifier`.
        Those underscore kwargs are stripped before invoking the underlying tool.
        """
        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            resolved_name = tool_name or getattr(fn, "__name__", None) or type(fn).__name__

            def _extract_meta(args: tuple, kwargs: dict) -> Tuple[str, str, dict]:
                call_kwargs = dict(kwargs)
                hyp = call_kwargs.pop("_veritas_hypothesis", None)
                fal = call_kwargs.pop("_veritas_falsifier", None)
                if hyp is None and hypothesis_fn is not None:
                    hyp = hypothesis_fn(args, call_kwargs)
                if fal is None:
                    fal = default_falsifier
                return str(hyp or ""), str(fal or ""), call_kwargs

            if _is_async_callable(fn):
                @functools.wraps(fn)
                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    hyp, fal, call_kwargs = _extract_meta(args, kwargs)
                    return await self.call_tool_async(
                        resolved_name,
                        fn,
                        *args,
                        hypothesis=hyp,
                        falsifier=fal,
                        **call_kwargs,
                    )

                return async_wrapper

            @functools.wraps(fn)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                hyp, fal, call_kwargs = _extract_meta(args, kwargs)
                return self.call_tool(
                    resolved_name,
                    fn,
                    *args,
                    hypothesis=hyp,
                    falsifier=fal,
                    **call_kwargs,
                )

            return sync_wrapper

        return decorator

    def wrap_tool(
        self,
        fn: Callable[..., Any],
        *,
        name: Optional[str] = None,
        default_falsifier: Optional[str] = None,
        hypothesis_fn: Optional[Callable[[tuple, dict], str]] = None,
    ) -> Callable[..., Any]:
        """Functional adapter wrapping an existing tool callable (MCP / LangGraph / SDK)."""
        return self.guard(
            tool_name=name,
            default_falsifier=default_falsifier,
            hypothesis_fn=hypothesis_fn,
        )(fn)

    def _verify_locked(self) -> Tuple[bool, int, str]:
        return verify_chain_jsonl(
            self.chain_path,
            require_signatures=bool(self.require_signed_precommit or self._privkey is not None),
            expected_pubkey=self.signer_pubkey,
        )

    def verify(self) -> Tuple[bool, int, str]:
        """Fail-closed audit of the persisted Flight Recorder JSONL chain."""
        with self._lock, _sidecar_file_lock(self.chain_path):
            return self._verify_locked()

    def export_bundle(
        self,
        out_path: str,
        *,
        ai_claim: str = "",
        extra: Optional[Dict[str, Any]] = None,
        sign_pqc_privkey: Optional[bytes] = None,
    ) -> Dict[str, Any]:
        """Build and write a two-layer signed `veritas_ai_bundle_v1` over the chain file."""
        with self._lock, _sidecar_file_lock(self.chain_path):
            ok, count, msg = self._verify_locked()
            if not ok:
                raise PreExecutionGateError(f"Refusing to export bundle for invalid chain: {msg}")
            bundle = build_ai_bundle(
                content_path=self.chain_path,
                ai_claim=ai_claim or f"Pre-execution gated agent flight recorder ({count} steps)",
                sign_privkey=self._privkey,
                extra=extra,
                sign_pqc_privkey=sign_pqc_privkey,
            )
            write_ai_bundle(bundle, out_path)
            return bundle
