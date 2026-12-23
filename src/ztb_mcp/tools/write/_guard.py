"""Safety rails every write tool goes through.

How a write tool is built (see triage.py):

1. A **plan function** `_plan_x(ctx, <tool args by name>) -> Plan` fetches the current state from ZTB
   and describes the exact request. It runs server-side; nothing in it comes from LLM-written text
   except the validated tool arguments.
2. The tool takes two hidden parameters that the MCP SDK fills before the tool body runs (they are
   not part of the input schema): `plan: Annotated[Plan, Resolve(_plan_x)]` and
   `answer: options.confirmation_for(_plan_x)`. The latter asks the user (MCP elicitation) when the
   plan needs confirmation. The SDK uses the transport the protocol version needs (a mid-call
   request, or an input-required round trip on 2026-07-28+), pins the answer to the exact question
   text (so a changed preview is asked again), and refuses clients without elicitation support.
3. The body is `return await execute(ctx, options, plan, answer, dry_run)`: dry run, cancel, or send.

`WriteOptions.tool()` registers a tool only if the operator enabled it (`--enable-write-tools`).
`merge_update()` changes only the fields a caller passed, on top of the raw stored object, so
fields the LLM never sees (passwords, keys) are sent back unchanged.

No `from __future__ import annotations` here or in write modules: the SDK resolves the hidden
parameters with typing.get_type_hints, which cannot see closure-local names in string annotations.
"""

import json
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any, Literal, NotRequired, TypedDict

from mcp.server.elicitation import AcceptedElicitation, ElicitationResult
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Elicit, Resolve
from mcp.types import ClientCapabilities, ElicitationCapability, FormElicitationCapability, ToolAnnotations
from pydantic import BaseModel, Field

from ...client import ZTBError
from ...shaping import clean, redact
from .._common import get_client

audit_log = logging.getLogger("ztb_mcp.audit")

Confirmation = Literal["elicit", "client"]
MAX_IDS = 100  # cap on IDs per bulk call: keeps confirmations readable and blast radius bounded
_PREVIEW_CHARS = 4000
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_NOT_ASKED = "confirmation not needed"

DryRun = Annotated[
    bool,
    Field(description="true: only show the planned request and the current state; change nothing"),
]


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
    targets: Any = None  # IDs for the audit log
    confirm: bool = True  # ask the user before sending
    # Adds volatile values (timestamps) to the body: `finalize(body, preview)`. With preview=True it
    # must return the same fields with placeholder values, so previews show everything that is sent.
    # The plan itself must be deterministic: it is rebuilt on every input-required round, and the SDK
    # re-asks a question whose text changed.
    finalize: Callable[[Any, bool], Any] | None = None

    def body_for(self, *, preview: bool) -> Any:
        return self.finalize(self.body, preview) if self.finalize else self.body


class WriteResult(TypedDict):
    status: Literal["applied", "dry_run", "cancelled"]
    action: str
    request: dict[str, Any]
    current: NotRequired[Any]
    response: NotRequired[Any]
    message: NotRequired[str]


class Confirm(BaseModel):
    confirm: bool = Field(default=False, title="Apply this change?", description="Tick to apply the change")


def write_annotations(*, destructive: bool, idempotent: bool) -> ToolAnnotations:
    return ToolAnnotations(
        read_only_hint=False,
        destructive_hint=destructive,
        idempotent_hint=idempotent,
        open_world_hint=True,
    )


def _sanitize(value: Any) -> Any:
    """Strip control and bidi characters from API-sourced text shown to the user."""
    if isinstance(value, str):
        return _CONTROL.sub("", value)[:300]
    if isinstance(value, dict):
        return {_sanitize(str(k)): _sanitize(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_sanitize(v) for v in value]
    return value


def _render(value: Any) -> str:
    text = json.dumps(_sanitize(clean(value)), indent=2, ensure_ascii=False, default=str)
    if len(text) > _PREVIEW_CHARS:
        text = text[:_PREVIEW_CHARS] + "\n… (truncated)"
    return text


def confirmation_message(plan: Plan) -> str:
    message = (
        f"ztb-mcp wants to: {plan.action}\n\n"
        f"Request: {plan.method} {plan.path}\n\n"
        f"Affected objects (current state, from the ZTB API):\n{_render(plan.current)}"
    )
    if plan.body is not None:
        message += f"\n\nRequest body:\n{_render(plan.body_for(preview=True))}"
    return message


def _supports_form_elicitation(ctx: Context) -> bool:
    wanted = ClientCapabilities(elicitation=ElicitationCapability(form=FormElicitationCapability()))
    return ctx.request_context.session.check_client_capability(wanted)


@dataclass(frozen=True)
class WriteOptions:
    """How the operator started the server: which write tools exist, and how they are confirmed."""

    enabled: frozenset[str]
    confirmation: Confirmation = "elicit"

    def tool(
        self, mcp: MCPServer, allowed: tuple[str, ...], *, destructive: bool, idempotent: bool
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Decorator: register the tool only if enabled. `allowed` is the module's TOOLS list."""

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            if fn.__name__ not in allowed:
                raise RuntimeError(f"{fn.__name__} is missing from its module's TOOLS")
            if fn.__name__ in self.enabled:
                mcp.tool(annotations=write_annotations(destructive=destructive, idempotent=idempotent))(fn)
            return fn

        return decorator

    def confirmation_for(self, plan_fn: Callable[..., Any]) -> Any:
        """The annotation for a tool's hidden `answer` parameter: asks the user when needed."""
        mode = self.confirmation

        async def ask(
            ctx: Context, plan: Annotated[Plan, Resolve(plan_fn)], dry_run: bool
        ) -> Elicit[Confirm] | str:
            if dry_run or not plan.confirm or mode == "client":
                # client mode: the operator chose to rely on the MCP client's own per-call approval
                return _NOT_ASKED
            if not _supports_form_elicitation(ctx):
                raise ToolError(
                    "This change needs the user's confirmation, but this MCP client cannot show "
                    "confirmation prompts (MCP elicitation). Nothing was changed. The server operator "
                    "can restart ztb-mcp with --write-confirmation client to rely on the client's own "
                    "tool approval instead."
                )
            return Elicit(confirmation_message(plan), Confirm)

        ask.__name__ = ask.__qualname__ = f"confirm_{plan_fn.__name__.lstrip('_')}"
        return Annotated[ElicitationResult[Confirm], Resolve(ask)]


def _audit(plan: Plan, outcome: str) -> None:
    audit_log.info(
        "write tool=%s method=%s path=%s targets=%s outcome=%s",
        plan.tool,
        plan.method,
        plan.path,
        json.dumps(plan.targets, default=str)[:500],
        outcome,
    )


def _confirmed(options: WriteOptions, plan: Plan, answer: ElicitationResult[Confirm]) -> bool:
    if not isinstance(answer, AcceptedElicitation):
        return False  # declined or cancelled
    if isinstance(answer.data, Confirm):
        return answer.data.confirm
    # No question was asked: only allowed when none was needed.
    return answer.data == _NOT_ASKED and (not plan.confirm or options.confirmation == "client")


async def execute(
    ctx: Context, options: WriteOptions, plan: Plan, answer: ElicitationResult[Confirm], dry_run: bool
) -> WriteResult:
    """Run a planned write: return the plan (dry run), stop (not confirmed), or send it."""
    request: dict[str, Any] = {"method": plan.method, "path": plan.path}
    if plan.params:
        request["params"] = plan.params
    if plan.body is not None:
        request["body"] = redact(plan.body_for(preview=True))

    if dry_run:
        return {
            "status": "dry_run",
            "action": plan.action,
            "request": request,
            "current": clean(plan.current),
        }
    if not _confirmed(options, plan, answer):
        _audit(plan, "cancelled")
        return {
            "status": "cancelled",
            "action": plan.action,
            "request": request,
            "message": "The user did not confirm the change. Nothing was changed; do not retry unless asked.",
        }
    try:
        body = plan.body_for(preview=False)
        response = await get_client(ctx).write(plan.method, plan.path, json=body, params=plan.params)
    except ZTBError as exc:
        _audit(plan, f"error:{exc.status}")
        if exc.status is not None and 400 <= exc.status < 500:
            raise ToolError(f"{exc}. ZTB rejected the request; nothing was changed.") from exc
        raise ToolError(
            f"{exc}. The change may or may not have been applied: check the current state before retrying."
        ) from exc
    _audit(plan, "applied")
    if body is not None:
        request["body"] = redact(body)  # what was actually sent
    return {"status": "applied", "action": plan.action, "request": request, "response": clean(response)}


def merge_update(raw: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """Copy of the raw stored object with only the given (non-None) fields replaced."""
    merged = dict(raw)
    merged.update({k: v for k, v in changes.items() if v is not None})
    return merged


def check_ids(ids: list[Any], what: str) -> list[Any]:
    """De-duplicate and bound a list of target IDs."""
    unique = list(dict.fromkeys(ids))
    if not unique:
        raise ToolError(f"Give at least one {what} ID")
    if len(unique) > MAX_IDS:
        raise ToolError(f"At most {MAX_IDS} {what} IDs per call")
    return unique
