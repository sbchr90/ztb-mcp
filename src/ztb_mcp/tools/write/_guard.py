"""Safety rails every write tool goes through (guard v2).

How a write tool is built (see triage.py):

1. A **plan function** `_plan_x(ctx, <tool args by name>) -> Plan` fetches the current state from ZTB
   and describes the exact request. It runs server-side; nothing in it comes from LLM-written text
   except the validated tool arguments. It sets `tenant_ref=await tenant_of(ctx)`, and it reports
   what it found: `blockers` (stop the call), failed required `checks` (stale or incomplete reads,
   also stop it), `warnings`, `diff`, and `no_change` when the request is already satisfied.
2. The tool takes two hidden parameters that the MCP SDK fills before the tool body runs (they are
   not part of the input schema): `plan: Annotated[Plan, Resolve(_plan_x)]` and
   `answer: options.confirmation_for(_plan_x)`. The latter asks the user (MCP elicitation) when the
   plan needs confirmation, and after a "yes" builds the plan again from a fresh read so that a
   change made while the user was reading is caught. The SDK uses the transport the protocol
   version needs (a mid-call request, or an input-required round trip on 2026-07-28+), pins the
   answer to the exact question text (so a changed preview is asked again), and refuses clients
   without elicitation support.
3. The body is `return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)`.

What `execute()` does, in order (every stop before step 5 sends nothing):
1. rejects tool arguments the tool doesn't have (the SDK itself ignores them);
2. `blocked` if: a blocker or failed required check, a denylisted request, a tenant mismatch,
   `expected_plan_id` differing from the fresh plan's `plan_id`, a confirmation prompt too large to
   review, or a plan that changed between confirmation and sending;
3. `no_change` if the request is already satisfied; `preview` on a dry run;
4. `cancelled` unless the user (or, with --write-confirmation client, the client) confirmed;
5. sends the request (or the plan's steps) through `ZTBClient.write()`, retried only if the plan
   says it is `safe_to_repeat`. A lost response (timeout, 5xx) is never resent: the plan's
   `verify` reads the target back and reports `verified`, `failed` (nothing applied) or `unknown`.
   The read-back also runs after a normal reply. For endpoints that answer 200 and silently ignore
   values (`Plan.ok_may_be_ignored`), a `failed` read-back then raises a ToolError (phase `failed`).

Every terminal phase emits one JSON audit event on the `ztb_mcp.audit` logger (no bodies).
Phases map onto the stable `status`: preview/blocked/no_change on a dry run -> "dry_run";
blocked/no_change/cancelled on a live call -> "cancelled"; accepted/verified/partial -> "applied";
failed/unknown raise a ToolError whose text carries operation_id, phase and verify_with.

`WriteOptions.tool()` registers a tool only if the operator enabled it (`--enable-write-tools`).
For updates, `_merge.merge_update()` changes only the fields a caller passed, on top of the raw
stored object, so fields the LLM never sees (passwords, keys) are sent back unchanged.

No `from __future__ import annotations` here or in write modules: the SDK resolves the hidden
parameters with typing.get_type_hints, which cannot see closure-local names in string annotations.
"""

import hashlib
import inspect
import json
import logging
import re
import typing
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import cached_property
from typing import Annotated, Any, Literal, NotRequired, TypedDict

from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Elicit, Resolve
from mcp.types import ClientCapabilities, ElicitationCapability, FormElicitationCapability, ToolAnnotations
from pydantic import BaseModel, Field

from ...client import ZTBError
from ...denylist import forbidden
from ...shaping import clean, redact
from .._common import cluster_index, get_client, now_iso

audit_log = logging.getLogger("ztb_mcp.audit")

SCHEMA_VERSION = 1  # part of every plan_id: bump when the meaning of a plan changes
Confirmation = Literal["elicit", "client"]
Phase = Literal[
    "preview",
    "blocked",
    "no_change",
    "cancelled",
    "staged",
    "accepted",
    "in_progress",
    "verified",
    "partial",
    "failed",
    "unknown",
]
Mode = Literal["immediate", "staged", "job"]
MAX_IDS = 100  # cap on IDs per bulk call: keeps confirmations readable and blast radius bounded
MAX_PROMPT_CHARS = 40_000  # a longer confirmation is never cut: the call is blocked instead
# Long text in the *current state* is shortened for display (never the request itself):
_STATE_TEXT_CHARS = 300
_TARGET_LINE_TEXT_CHARS = 120  # in the one-line-per-target view (Plan.preview_fields)
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_NOT_ASKED = "confirmation not needed"
# Keys whose values change without anyone changing the object: left out of a plan's identity.
_VOLATILE_KEY = re.compile(
    r"^(count|hit_?count|hits|uptime|rx_\w*|tx_\w*|\w*_bytes|last_\w*|first_occur+ence|\w*_seen"
    r"|retrieved_at|observed_at)$",
    re.IGNORECASE,
)
PLAN_ID_PATTERN = r"^p_[0-9a-f]{24}$"

DryRun = Annotated[
    bool,
    Field(
        description="true: only show the planned request, its plan_id and the current state; change nothing"
    ),
]
ExpectedPlanId = Annotated[
    str | None,
    Field(
        pattern=PLAN_ID_PATTERN,
        description="plan_id from a dry run of the same call: the change is refused if the plan "
        "(target state, request or tenant) differs now. Does not replace the user's confirmation",
    ),
]


# ---- plan --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Check:
    """One precondition a plan verified. A failed required check blocks the write."""

    name: str
    passed: bool
    required: bool = True
    detail: str | None = None
    observed_at: str | None = None  # source time of the evidence (not part of the plan_id)

    def public(self) -> dict[str, Any]:
        out: dict[str, Any] = {"name": self.name, "passed": self.passed, "required": self.required}
        if self.detail:
            out["detail"] = self.detail
        if self.observed_at:
            out["observed_at"] = self.observed_at
        return out


def freshness_check(name: str, observed_at: str | None, max_age_s: float, *, required: bool = True) -> Check:
    """Passes if `observed_at` (ISO time from the API) is at most `max_age_s` old."""
    when = _parse_time(observed_at)
    if when is None:
        return Check(name, False, required, "no observation time", observed_at)
    age = (datetime.now(UTC) - when).total_seconds()
    if age > max_age_s:
        return Check(name, False, required, f"stale: observed more than {int(max_age_s)} s ago", observed_at)
    return Check(name, True, required, None, observed_at)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


@dataclass(frozen=True)
class Step:
    """One request of a multi-step plan, sent in order; a failure stops the rest."""

    method: str
    path: str
    body: Any = None
    params: dict[str, Any] | None = None
    label: str = ""
    safe_to_repeat: bool = False
    created_id: Callable[[Any], Any] | None = None  # picks the new object's ID from the response

    def preview(self) -> dict[str, Any]:
        out: dict[str, Any] = {"method": self.method, "path": self.path}
        if self.label:
            out["label"] = self.label
        if self.params:
            out["params"] = self.params
        if self.body is not None:
            out["body"] = redact(self.body)
        return out


@dataclass(frozen=True)
class Verification:
    """A fresh read-back after a write. `phase`: verified (desired state seen), failed (prior state
    intact: nothing was applied), partial (some targets), or unknown."""

    phase: Literal["verified", "failed", "partial", "unknown"]
    evidence: Any = None
    results: list[dict[str, Any]] | None = None
    created_ids: list[Any] | None = None  # IDs of objects a create made, found by the read-back
    # Something the user must know although the write went through (e.g. a stored key was cleared).
    # Server-written text only, never API content.
    message: str | None = None


@dataclass(frozen=True)
class Plan:
    """One planned write, built server-side by a tool's plan function."""

    tool: str
    action: str  # human-readable, e.g. "ignore 2 alarm(s)"
    method: str
    path: str
    current: Any  # state of the affected objects, fetched from ZTB just now
    body: Any = None
    params: dict[str, Any] | None = None
    targets: Any = None  # IDs for the audit log and the result
    confirm: bool = True  # ask the user before sending
    # Adds volatile values (timestamps) to the body: `finalize(body, preview)`. With preview=True it
    # must return the same fields with placeholder values, so previews show everything that is sent.
    # The plan itself must be deterministic: it is rebuilt on every input-required round, and the SDK
    # re-asks a question whose text changed.
    finalize: Callable[[Any, bool], Any] | None = None
    tenant_ref: str | None = None  # the tenant the plan was built for (see tenant_of)
    identity: Any = None  # the state the plan depends on; default: `current` without volatile keys
    diff: tuple[dict[str, Any], ...] | None = None  # [{field, before, after}], redacted
    blockers: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()
    dependencies: tuple[Any, ...] = ()  # other objects the change relies on or affects
    mode: Mode = "immediate"  # ZTB has no staging or commit: config writes apply immediately
    checks: tuple[Check, ...] = ()
    recovery: tuple[str, ...] = ()  # how to undo or repair, for the user
    safe_to_repeat: bool = False  # sending it twice has the same effect: transient errors may retry
    # The endpoint may answer 200 and store nothing (ZTB ignores some values silently): a `failed`
    # read-back after a 2xx is then an error, not "accepted". Only for read-backs of stored values
    # that change at once, never for asynchronous effects (a switchover, an upgrade).
    ok_may_be_ignored: bool = False
    # Read-back: `verify(ctx, plan)`. A verify that declares a `response` keyword also gets the
    # write's response body (None when it was lost), e.g. to report per-row errors of a 200.
    verify: Callable[..., Awaitable[Verification]] | None = None
    verify_with: dict[str, Any] | None = None  # {tool, arguments}: a read tool that re-checks later
    steps: tuple[Step, ...] = ()  # multi-step plans: sent in order instead of method/path/body
    no_change: bool = False  # the request is already satisfied
    show_body: bool = True  # False for read-modify-write updates: only the diff reaches the LLM
    preview_fields: tuple[str, ...] | None = None  # per-target fields shown in the confirmation
    # Values that change on their own (hit counts, live telemetry), returned in results as
    # `observed` but never shown in the confirmation or hashed into the plan_id: a question whose
    # text changes is asked again, and a counter must not count as drift.
    observed: Any = None

    def body_for(self, *, preview: bool) -> Any:
        return self.finalize(self.body, preview) if self.finalize else self.body

    def identity_value(self) -> Any:
        return strip_volatile(self.current) if self.identity is None else self.identity

    def __post_init__(self) -> None:
        if self.steps and self.ok_may_be_ignored:
            # _send_steps reports per step and has no read-back-after-OK check (yet).
            raise ValueError("ok_may_be_ignored is not supported for multi-step plans")

    @cached_property
    def plan_id(self) -> str:
        """sha256 over the full structured change: tenant, tool, request, targets, the state it was
        planned against (minus volatile values), dependencies and steps."""
        payload = {
            "schema": SCHEMA_VERSION,
            "tenant": self.tenant_ref,
            "tool": self.tool,
            "method": self.method,
            "path": self.path,
            "params": self.params,
            "body": self.body_for(preview=True),
            "targets": self.targets,
            "identity": self.identity_value(),
            "dependencies": self.dependencies,
            "mode": self.mode,
            "steps": [s.preview() | {"body": s.body} for s in self.steps],
            "checks": [(c.name, c.passed, c.required) for c in self.checks],
            "blockers": list(self.blockers),
            "warnings": list(self.warnings),
            "no_change": self.no_change,
        }
        text = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
        return "p_" + hashlib.sha256(text.encode()).hexdigest()[:24]

    def own_blockers(self) -> list[str]:
        """Blockers the plan itself found (no I/O)."""
        out = list(self.blockers)
        out += [
            f"check failed: {c.name}" + (f" ({c.detail})" if c.detail else "")
            for c in self.checks
            if c.required and not c.passed
        ]
        for method, path in [(self.method, self.path)] + [(s.method, s.path) for s in self.steps]:
            reason = forbidden(method, path)
            if reason:
                out.append(reason)
        if self.tenant_ref is None:
            out.append("the tenant could not be identified, so the plan can't be bound to it")
        return out


def strip_volatile(value: Any) -> Any:
    """`value` without keys that change on their own (counters, last-seen times)."""
    if isinstance(value, dict):
        return {k: strip_volatile(v) for k, v in value.items() if not _VOLATILE_KEY.match(str(k))}
    if isinstance(value, list):
        return [strip_volatile(v) for v in value]
    return value


async def tenant_of(ctx: Context) -> str | None:
    """The tenant reference of the current login (plans store it; execute re-checks it)."""
    client = get_client(ctx)
    try:
        await client.login()
    except ZTBError as exc:
        raise ToolError(str(exc)) from exc
    return client.tenant_ref


async def scope_checks(
    ctx: Context, *, site_id: str | None = None, cluster_id: int | None = None
) -> tuple[Check, ...]:
    """Checks that a cluster belongs to exactly one site (and to `site_id`, if given), read from the
    complete site index. An incomplete index or a conflicting mapping fails the check."""
    index = await cluster_index(ctx)
    checks = [Check("site index complete", index.complete, True, index.reason)]
    if cluster_id is not None:
        if cluster_id in index.conflicts:
            checks.append(
                Check(
                    "cluster belongs to one site", False, True, f"cluster {cluster_id} is under several sites"
                )
            )
        else:
            site = index.sites.get(cluster_id)
            checks.append(
                Check(
                    "cluster exists",
                    site is not None,
                    True,
                    None if site else f"cluster {cluster_id} not found",
                )
            )
            if site is not None and site_id is not None:
                same = site.get("site_id") == site_id
                checks.append(
                    Check(
                        "cluster belongs to site", same, True, None if same else "cluster is at another site"
                    )
                )
    elif site_id is not None:
        known = any(row.get("id") == site_id for row in index.site_rows if isinstance(row, dict))
        checks.append(Check("site exists", known, True, None if known else f"site {site_id} not found"))
    return tuple(checks)


# ---- results -----------------------------------------------------------------------------------


class WriteResult(TypedDict):
    status: Literal["applied", "dry_run", "cancelled"]
    action: str
    request: dict[str, Any]
    current: NotRequired[Any]
    response: NotRequired[Any]
    message: NotRequired[str]
    phase: NotRequired[Phase]
    plan_id: NotRequired[str]
    operation_id: NotRequired[str]
    tenant_ref: NotRequired[str | None]
    targets: NotRequired[Any]
    diff: NotRequired[list[dict[str, Any]]]
    blockers: NotRequired[list[str]]
    warnings: NotRequired[list[str]]
    dependencies: NotRequired[list[Any]]
    mode: NotRequired[Mode]
    checks: NotRequired[list[dict[str, Any]]]
    recovery: NotRequired[list[str]]
    results: NotRequired[list[dict[str, Any]]]
    created_ids: NotRequired[list[Any]]
    evidence: NotRequired[Any]
    verify_with: NotRequired[dict[str, Any]]
    observed: NotRequired[Any]


class Confirm(BaseModel):
    confirm: bool = Field(default=False, title="Apply this change?", description="Tick to apply the change")


@dataclass(frozen=True)
class Approval:
    """The hidden `answer` parameter: the user's answer, plus the plan rebuilt after a "yes"."""

    result: ElicitationResult[Confirm]
    fresh: Plan | None = None


def write_annotations(*, destructive: bool, idempotent: bool) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=False,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=True,
    )


# ---- confirmation text -------------------------------------------------------------------------


def _sanitize(value: Any, *, cut: int | None = None) -> Any:
    """Strip control and bidi characters from text shown to the user (and shorten state text)."""
    if isinstance(value, str):
        text = _CONTROL.sub("", value)
        return text if cut is None or len(text) <= cut else text[:cut] + "…"
    if isinstance(value, dict):
        return {_sanitize(str(k)): _sanitize(v, cut=cut) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize(v, cut=cut) for v in value]
    return value


def _dump(value: Any, *, indent: int | None = 2) -> str:
    return json.dumps(value, indent=indent, ensure_ascii=False, default=str)


def _render_state(plan: Plan) -> str:
    compact_view = bool(plan.preview_fields) and isinstance(plan.current, list)
    state = _sanitize(clean(plan.current), cut=_TARGET_LINE_TEXT_CHARS if compact_view else _STATE_TEXT_CHARS)
    if compact_view:
        lines = []
        for item in state:
            if isinstance(item, dict):
                item = {k: item[k] for k in plan.preview_fields if k in item}
            lines.append("- " + _dump(item, indent=None))
        return "\n".join(lines)
    return _dump(state)


def confirmation_message(plan: Plan) -> str:
    """The question the user confirms. Never truncated: execute() blocks a plan whose question is
    longer than MAX_PROMPT_CHARS instead."""
    if plan.steps:
        request = "\n".join(
            f"{i}. {s.method} {s.path}" + (f" ({s.label})" if s.label else "")
            for i, s in enumerate(plan.steps, 1)
        )
    else:
        request = f"{plan.method} {plan.path}"
    message = f"ztb-mcp wants to: {plan.action}\n\nRequest: {request}\n\nPlan ID: {plan.plan_id}"
    if plan.diff is not None:
        message += f"\n\nChanges:\n{_dump(_sanitize(redact(list(plan.diff))))}"
    if plan.warnings:
        message += "\n\nWarnings:\n" + "\n".join(f"- {_sanitize(w)}" for w in plan.warnings)
    if plan.dependencies:
        message += f"\n\nAlso affects:\n{_dump(_sanitize(clean(list(plan.dependencies))))}"
    message += f"\n\nAffected objects (current state, from the ZTB API):\n{_render_state(plan)}"
    if plan.body is not None and plan.show_body:
        message += f"\n\nRequest body:\n{_dump(_sanitize(clean(plan.body_for(preview=True))))}"
    for i, step in enumerate(plan.steps, 1):
        if step.body is not None:
            message += f"\n\nStep {i} body:\n{_dump(_sanitize(clean(step.body)))}"
    return message


def _supports_form_elicitation(ctx: Context) -> bool:
    wanted = ClientCapabilities(elicitation=ElicitationCapability(form=FormElicitationCapability()))
    return ctx.request_context.session.check_client_capability(wanted)


# ---- options and registration ------------------------------------------------------------------


def _is_hidden(annotation: Any) -> bool:
    """Context or SDK-resolved parameters (not part of the tool's input schema)."""
    if typing.get_origin(annotation) is Annotated:
        args = typing.get_args(annotation)
        if any(isinstance(m, Resolve) for m in args[1:]):
            return True
        annotation = args[0]
    return isinstance(annotation, type) and issubclass(annotation, Context)


@dataclass(frozen=True)
class WriteOptions:
    """How the operator started the server: which write tools exist, and how they are confirmed."""

    enabled: frozenset[str]
    confirmation: Confirmation = "elicit"
    # tool name -> the argument names its input schema has (filled at registration)
    arguments: dict[str, frozenset[str]] = field(default_factory=dict, compare=False, hash=False)

    def tool(
        self, mcp: MCPServer, allowed: tuple[str, ...], *, destructive: bool, idempotent: bool
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator: register the tool only if enabled. `allowed` is the module's TOOLS list."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            if fn.__name__ not in allowed:
                raise RuntimeError(f"{fn.__name__} is missing from its module's TOOLS")
            hints = typing.get_type_hints(fn, include_extras=True)
            names = frozenset(n for n in inspect.signature(fn).parameters if not _is_hidden(hints.get(n)))
            for required in ("dry_run", "expected_plan_id"):
                if required not in names:
                    raise RuntimeError(f"{fn.__name__} must take a {required} parameter")
            self.arguments[fn.__name__] = names
            if fn.__name__ in self.enabled:
                mcp.tool(annotations=write_annotations(destructive=destructive, idempotent=idempotent))(fn)
            return fn

        return decorator

    def reject_unknown_arguments(self, ctx: Context, plan: Plan) -> None:
        """The SDK silently drops arguments a tool doesn't have, so a misspelt field would vanish
        while the rest of the change went through. Write tools refuse them instead."""
        known = self.arguments.get(plan.tool)
        params = getattr(ctx.request_context, "params", None)
        raw = params.get("arguments") if isinstance(params, Mapping) else None
        if known is None or not isinstance(raw, Mapping):
            return
        unknown = sorted(str(k) for k in raw if k not in known)
        if unknown:
            raise ToolError(
                f"Unknown argument(s) for {plan.tool}: {', '.join(unknown)}. Nothing was changed. "
                f"Valid arguments: {', '.join(sorted(known))}."
            )

    def confirmation_for(self, plan_fn: Callable[..., Any]) -> Any:
        """The annotation for a tool's hidden `answer` parameter.

        Two resolvers: `ask` shows the confirmation prompt when one is needed (not for dry runs,
        blocked plans or low-impact writes), and `approve` rebuilds the plan from a fresh read after
        the user said yes, so execute() can refuse if the state changed meanwhile.
        """
        options = self

        async def ask(
            ctx: Context,
            plan: Annotated[Plan, Resolve(plan_fn)],
            dry_run: bool,
            expected_plan_id: str | None,
        ) -> Elicit[Confirm] | str:
            options.reject_unknown_arguments(ctx, plan)
            if dry_run or not plan.confirm or options.confirmation == "client" or plan.no_change:
                # client mode: the operator chose to rely on the MCP client's own per-call approval
                return _NOT_ASKED
            if await blockers(ctx, options, plan, expected_plan_id):
                return _NOT_ASKED  # execute() reports why; the user is never asked about a blocked plan
            if not _supports_form_elicitation(ctx):
                _audit(plan, "blocked", _new_operation_id(), reason="no_elicitation")
                raise ToolError(
                    "This change needs the user's confirmation, but this MCP client cannot show "
                    "confirmation prompts (MCP elicitation). Nothing was changed. The server operator "
                    "can restart ztb-mcp with --write-confirmation client to rely on the client's own "
                    "tool approval instead."
                )
            return Elicit(confirmation_message(plan), Confirm)

        hints = typing.get_type_hints(plan_fn, include_extras=True)
        plan_args = [n for n in inspect.signature(plan_fn).parameters if not _is_hidden(hints.get(n))]
        if {"ctx", "plan", "answer"} & set(plan_args):
            raise RuntimeError(
                f"{plan_fn.__name__}: annotate its Context parameter, and don't name tool arguments "
                "ctx, plan or answer"
            )

        async def approve(ctx: Context, plan: Plan, answer: Any, **args: Any) -> Approval:
            if _said_yes(answer):
                return Approval(answer, await plan_fn(ctx, **args))
            return Approval(answer)

        # `approve` takes the plan function's arguments by name; the SDK reads them from the signature.
        positional = inspect.Parameter.POSITIONAL_OR_KEYWORD
        approve.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
            [
                inspect.Parameter("ctx", positional),
                inspect.Parameter("plan", positional),
                inspect.Parameter("answer", positional),
                *(inspect.Parameter(n, inspect.Parameter.KEYWORD_ONLY) for n in plan_args),
            ]
        )
        approve.__annotations__ = {
            "ctx": Context,
            "plan": Annotated[Plan, Resolve(plan_fn)],
            "answer": Annotated[ElicitationResult[Confirm], Resolve(ask)],
            "return": Approval,
        }
        base = plan_fn.__name__.lstrip("_")
        ask.__name__ = ask.__qualname__ = f"confirm_{base}"
        approve.__name__ = approve.__qualname__ = f"approve_{base}"
        return Annotated[Approval, Resolve(approve)]


def _said_yes(answer: Any) -> bool:
    return (
        isinstance(answer, AcceptedElicitation) and isinstance(answer.data, Confirm) and answer.data.confirm
    )


def _confirmed(options: WriteOptions, plan: Plan, answer: Any) -> bool:
    if isinstance(answer, Approval):
        answer = answer.result
    if not isinstance(answer, AcceptedElicitation):
        return False  # declined or cancelled
    if isinstance(answer.data, Confirm):
        return answer.data.confirm
    # No question was asked: only allowed when none was needed.
    return answer.data == _NOT_ASKED and (not plan.confirm or options.confirmation == "client")


# ---- audit -------------------------------------------------------------------------------------


def _new_operation_id() -> str:
    return "op_" + uuid.uuid4().hex[:16]


def _audit(plan: Plan, phase: str, operation_id: str, **extra: Any) -> None:
    """One JSON line per terminal phase. Never contains bodies, API text or secrets."""
    targets = (
        plan.targets if isinstance(plan.targets, list) else ([] if plan.targets is None else [plan.targets])
    )
    event = {
        "event": "ztb_write",
        "ts": now_iso(),
        "operation_id": operation_id,
        "tenant_ref": plan.tenant_ref,
        "tool": plan.tool,
        "method": plan.method,
        "path": plan.path,
        "targets": targets[:MAX_IDS],
        "plan_id": plan.plan_id,
        "phase": phase,
        **{k: v for k, v in extra.items() if v is not None},
    }
    audit_log.info(json.dumps(event, default=str))


# ---- execute -----------------------------------------------------------------------------------


async def blockers(
    ctx: Context, options: WriteOptions, plan: Plan, expected_plan_id: str | None
) -> list[str]:
    """Everything that stops this plan from being sent (empty: it may go ahead)."""
    out = plan.own_blockers()
    client = get_client(ctx)
    try:
        await client.login()  # refreshes the token if needed, which re-derives the tenant
    except ZTBError as exc:
        raise ToolError(str(exc)) from exc
    if plan.tenant_ref is not None and client.tenant_ref != plan.tenant_ref:
        out.append("the server is now logged in to a different tenant than the plan was built for")
    if expected_plan_id is not None and expected_plan_id != plan.plan_id:
        out.append(
            f"the plan changed since {expected_plan_id} (now {plan.plan_id}): the target state, the "
            "request or the tenant differs. Run a dry run again and review it"
        )
    if plan.confirm and options.confirmation == "elicit":
        size = len(confirmation_message(plan))
        if size > MAX_PROMPT_CHARS:
            out.append(
                f"the change is too large to review in one confirmation ({size} characters, limit "
                f"{MAX_PROMPT_CHARS}): split it into smaller calls"
            )
    return out


def _request(plan: Plan, *, sent_body: Any = None) -> dict[str, Any]:
    if plan.steps:
        return {"method": plan.method, "path": plan.path, "steps": [s.preview() for s in plan.steps]}
    request: dict[str, Any] = {"method": plan.method, "path": plan.path}
    if plan.params:
        request["params"] = plan.params
    if plan.body is not None and plan.show_body:
        request["body"] = redact(plan.body_for(preview=True) if sent_body is None else sent_body)
    return request


def _result(plan: Plan, status: str, phase: str, operation_id: str, **extra: Any) -> WriteResult:
    out: dict[str, Any] = {
        "status": status,
        "action": plan.action,
        "request": _request(plan),
        "phase": phase,
        "plan_id": plan.plan_id,
        "operation_id": operation_id,
        "tenant_ref": plan.tenant_ref,
        "mode": plan.mode,
    }
    if plan.targets is not None:
        out["targets"] = plan.targets
    if plan.diff is not None:
        out["diff"] = redact(list(plan.diff))
    if plan.warnings:
        out["warnings"] = list(plan.warnings)
    if plan.dependencies:
        out["dependencies"] = clean(list(plan.dependencies))
    if plan.checks:
        out["checks"] = [c.public() for c in plan.checks]
    if plan.recovery:
        out["recovery"] = list(plan.recovery)
    if plan.verify_with:
        out["verify_with"] = plan.verify_with
    if plan.observed is not None:
        out["observed"] = clean(plan.observed)
    out.update({k: v for k, v in extra.items() if v is not None})
    return out  # type: ignore[return-value]


async def _read_back(ctx: Context, plan: Plan, response: Any = None) -> Verification | None:
    if plan.verify is None:
        return None
    try:
        if "response" in inspect.signature(plan.verify).parameters:
            return await plan.verify(ctx, plan, response=response)
        return await plan.verify(ctx, plan)
    except Exception as exc:  # noqa: BLE001 - a failed read-back is "unknown", never a resend
        return Verification("unknown", {"read_back_error": str(exc)[:200]})


def _sentence(text: str) -> str:
    return text[:1].upper() + text[1:]


def _verify_hint(plan: Plan) -> str:
    if not plan.verify_with:
        return "check the current state"
    return f"check with {plan.verify_with.get('tool')} {json.dumps(plan.verify_with.get('arguments') or {})}"


async def execute(
    ctx: Context,
    options: WriteOptions,
    plan: Plan,
    answer: Any,
    dry_run: bool,
    expected_plan_id: str | None = None,
) -> WriteResult:
    """Run a planned write: block, report no change, preview (dry run), stop (not confirmed), or send."""
    operation_id = _new_operation_id()
    options.reject_unknown_arguments(ctx, plan)
    found = await blockers(ctx, options, plan, expected_plan_id)
    if found:
        _audit(plan, "blocked", operation_id, reason="blockers")
        return _result(
            plan,
            "dry_run" if dry_run else "cancelled",
            "blocked",
            operation_id,
            blockers=found,
            current=clean(plan.current),
            message="Blocked: nothing was changed. Resolve the blockers, or split the change, and retry.",
        )
    if plan.no_change:
        _audit(plan, "no_change", operation_id)
        return _result(
            plan,
            "dry_run" if dry_run else "cancelled",
            "no_change",
            operation_id,
            current=clean(plan.current),
            message="Already in the requested state: nothing needs to change and nothing was sent.",
        )
    if dry_run:
        _audit(plan, "preview", operation_id)
        return _result(plan, "dry_run", "preview", operation_id, current=clean(plan.current))
    if not _confirmed(options, plan, answer):
        _audit(plan, "cancelled", operation_id)
        return _result(
            plan,
            "cancelled",
            "cancelled",
            operation_id,
            message="The user did not confirm the change. Nothing was changed; do not retry unless asked.",
        )
    fresh = answer.fresh if isinstance(answer, Approval) else None
    late = await blockers(ctx, options, fresh, None) if fresh is not None else []
    if late:
        _audit(plan, "blocked", operation_id, reason="blocked_after_confirmation")
        return _result(
            plan,
            "cancelled",
            "blocked",
            operation_id,
            blockers=late,
            current=clean(fresh.current),
            message="Blocked after confirmation: a fresh read found a blocker. Nothing was changed.",
        )
    if fresh is not None and fresh.plan_id != plan.plan_id:
        _audit(plan, "blocked", operation_id, reason="changed_after_confirmation")
        return _result(
            plan,
            "cancelled",
            "blocked",
            operation_id,
            blockers=[
                f"the state changed while the user was confirming (plan {plan.plan_id} is now "
                f"{fresh.plan_id}): nothing was sent. Plan again and ask the user again"
            ],
            current=clean(fresh.current),
        )
    if plan.steps:
        return await _send_steps(ctx, plan, operation_id)
    return await _send_one(ctx, plan, operation_id)


async def _send_one(ctx: Context, plan: Plan, operation_id: str) -> WriteResult:
    body = plan.body_for(preview=False)
    try:
        response = await get_client(ctx).write(
            plan.method, plan.path, json=body, params=plan.params, safe_to_repeat=plan.safe_to_repeat
        )
    except ZTBError as exc:
        if not exc.outcome_unknown:
            _audit(plan, "failed", operation_id, http_status=exc.status)
            if exc.sent is False:
                raise ToolError(f"{exc}. The request never reached ZTB; nothing was changed.") from exc
            raise ToolError(f"{exc}. ZTB rejected the request; nothing was changed.") from exc
        verification = await _read_back(ctx, plan)
        phase = verification.phase if verification else "unknown"
        _audit(plan, phase, operation_id, http_status=exc.status, reason="response_lost")
        if verification is not None and verification.phase in ("verified", "partial"):
            return _result(
                plan,
                "applied",
                verification.phase,
                operation_id,
                results=verification.results,
                evidence=verification.evidence,
                created_ids=verification.created_ids,
                message=f"{exc}. The response was lost, but a fresh read shows the change was applied "
                "(phase verified/partial). It was not sent again; do not resend."
                + (f" {verification.message}" if verification.message else ""),
            )
        if verification is not None and verification.phase == "failed":
            raise ToolError(
                f"{exc}. A fresh read shows the change was not applied (phase failed, operation "
                f"{operation_id}). It was not resent; retrying is safe if the user still wants it."
            ) from exc
        raise ToolError(
            f"{exc}. The change may or may not have been applied (phase unknown, operation {operation_id}). "
            f"It was not resent: {_verify_hint(plan)} before retrying."
        ) from exc
    verification = await _read_back(ctx, plan, response)
    phase = "accepted"
    if verification is not None and verification.phase in ("verified", "partial"):
        phase = verification.phase
    if plan.ok_may_be_ignored and verification is not None and verification.phase == "failed":
        # ZTB answered OK but a fresh read shows nothing changed (it ignores some values silently).
        _audit(plan, "failed", operation_id, reason="not_applied_after_ok")
        hint = _verify_hint(plan)
        if plan.method == "POST":
            hint = f"Don't resend a create blindly: {hint}"
        else:
            hint = _sentence(hint)
        raise ToolError(
            f"ZTB answered OK, but a fresh read shows the change was not applied (phase failed, "
            f"operation {operation_id}). ZTB ignores some values without an error. "
            f"{hint} before trying again."
        )
    _audit(plan, phase, operation_id)
    out = _result(
        plan,
        "applied",
        phase,
        operation_id,
        response=clean(response),
        results=verification.results if verification else None,
        evidence=verification.evidence if verification else None,
        created_ids=verification.created_ids if verification else None,
        message=verification.message if verification else None,
    )
    if body is not None and plan.show_body:
        out["request"]["body"] = redact(body)  # what was actually sent
    return out


async def _send_steps(ctx: Context, plan: Plan, operation_id: str) -> WriteResult:
    """Send each step in order. A failure stops the rest; earlier steps stay applied (partial)."""
    client = get_client(ctx)
    results: list[dict[str, Any]] = []
    created: list[Any] = []
    for number, step in enumerate(plan.steps, 1):
        entry: dict[str, Any] = {"step": number, "method": step.method, "path": step.path}
        if step.label:
            entry["label"] = step.label
        try:
            response = await client.write(
                step.method, step.path, json=step.body, params=step.params, safe_to_repeat=step.safe_to_repeat
            )
        except ZTBError as exc:
            entry["phase"] = "unknown" if exc.outcome_unknown else "failed"
            entry["error"] = str(exc)[:200]
            results.append(entry)
            if number == 1 and not exc.outcome_unknown:
                _audit(plan, "failed", operation_id, http_status=exc.status, step=number)
                raise ToolError(f"{exc}. Step 1 failed; nothing was changed.") from exc
            phase = "partial" if number > 1 else "unknown"
            _audit(plan, phase, operation_id, http_status=exc.status, step=number)
            if phase == "unknown":
                raise ToolError(
                    f"{exc}. Step 1 may or may not have been applied (phase unknown, operation "
                    f"{operation_id}). Nothing else was sent: {_verify_hint(plan)}."
                ) from exc
            return _result(
                plan,
                "applied",
                "partial",
                operation_id,
                results=results,
                created_ids=created,
                message=f"Step {number} failed; steps 1-{number - 1} were applied and the rest not sent. "
                "See recovery and created_ids to repair or undo.",
            )
        created_id = step.created_id(response) if step.created_id else None
        if created_id is not None:
            created.append(created_id)
            entry["created_id"] = created_id
        entry["phase"] = "accepted"
        results.append(entry)
    verification = await _read_back(ctx, plan)
    phase = "accepted"
    if verification is not None and verification.phase in ("verified", "partial"):
        phase = verification.phase
    _audit(plan, phase, operation_id)
    return _result(
        plan,
        "applied",
        phase,
        operation_id,
        results=results,
        created_ids=created,
        evidence=verification.evidence if verification else None,
    )


def check_ids(ids: list[Any], what: str) -> list[Any]:
    """De-duplicate and bound a list of target IDs."""
    unique = list(dict.fromkeys(ids))
    if not unique:
        raise ToolError(f"Give at least one {what} ID")
    if len(unique) > MAX_IDS:
        raise ToolError(f"At most {MAX_IDS} {what} IDs per call")
    return unique
