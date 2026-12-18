"""FastAPI / Starlette integration helpers.

No FastAPI dependency required for the helper functions.

Recommended pattern: call ``redact_body()`` at the endpoint boundary
(POST/PUT handlers that accept user-submitted text). This gives explicit
control over which fields are redacted and which are passed through, and
surfaces the key dict to the caller for later ``restore_body()``.

Usage (endpoint-level) with guard-by-default restore:
    from argus_redact.compose import make_anchor, prompt_anchor
    from argus_redact.integrations.fastapi_middleware import redact_body, restore_body

    @app.post("/chat")
    async def chat(req: Request):
        body = await req.json()
        redacted, key = redact_body(body, mode="fast", lang="zh")
        anchor = make_anchor(key)
        system_prompt = prompt_anchor(key, anchor=anchor)
        llm_output = call_llm(redacted["text"], system=system_prompt)
        restored = restore_body({"result": llm_output}, key, field="result",
                                anchor=anchor, guard=True)
        return restored
"""

from __future__ import annotations

import warnings
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from argus_redact.compose.anchor import Anchor

from argus_redact import redact
from argus_redact.exceptions import SecurityWarning
from argus_redact.glue.guarded_restore import guarded_restore
from argus_redact.pure.security_events import COMPLETE


def _validate_message(i: int, msg: object) -> None:
    """Raise TypeError if msg is not a valid chat message dict with a str content.

    Called per-element in the messages loop; centralises the three inline guards
    so the loop body stays focused on redaction logic.
    """
    if not isinstance(msg, dict):
        raise TypeError(
            f"redact_body: messages[{i}] is {type(msg).__name__}, not a dict; "
            f"each message must be a dict with a string 'content' key. "
            f"Bare-string message elements are not supported — nothing was redacted."
        )
    if "content" not in msg:
        raise TypeError(
            f"redact_body: messages[{i}] has no 'content' key "
            f"(keys present: {list(msg.keys())}); "
            f"tool/function-call messages and other non-content shapes are not "
            f"supported — nothing was redacted."
        )
    if not isinstance(msg["content"], str):
        raise TypeError(
            f"redact_body: messages[{i}]['content'] is "
            f"{type(msg['content']).__name__}, not str; "
            f"multimodal (list) content is not supported — nothing was redacted."
        )


def redact_body(
    body: dict,
    *,
    field: str = "text",
    mode: str = "fast",
    lang: str | list[str] = "zh",
    salt: int | bytes | None = None,
    on_missing_field: str = "warn",
) -> tuple[dict, dict]:
    """Redact PII in a request body dict.

    Looks for `field` in body. If field is "messages", redacts each
    message's "content". Returns (redacted_body, key).

    on_missing_field controls the absent-field branch — when `field` is not in
    `body` there is nothing to redact, so the body would be returned unchanged
    with an empty key, a false all-clear a forwarding proxy could ship upstream
    in plaintext:
        "warn" (default): emit a SecurityWarning naming the field, then return
            the body unchanged. Keeps a benign metadata-only body working (an
            OpenAI-style {model, temperature, ...} with no user-text field) while
            surfacing the fail-open. A proxy that IGNORES warnings still forwards.
        "raise": raise TypeError naming the field so a security-conscious
            deployment genuinely fails CLOSED instead of forwarding an
            un-redacted body — mirroring the sibling restore_body, which raises
            on the identical condition. Set this once at the call/config site.
    An unknown value is itself rejected (ValueError) rather than silently
    treated as "warn": a typo in a security switch must not fail open.
    """
    if on_missing_field not in ("warn", "raise"):
        raise ValueError(
            f"redact_body: on_missing_field must be 'warn' or 'raise', got {on_missing_field!r}"
        )
    result = dict(body)
    combined_key: dict = {}

    if field == "messages" and "messages" in body:
        redacted_messages = []
        for i, msg in enumerate(body["messages"]):
            _validate_message(i, msg)
            new_msg = dict(msg)
            redacted_text, combined_key = redact(
                msg["content"],
                mode=mode,
                lang=lang,
                salt=salt,
                key=combined_key if combined_key else None,
            )
            new_msg["content"] = redacted_text
            redacted_messages.append(new_msg)
        result["messages"] = redacted_messages
    elif field in body:
        value = body[field]
        if not isinstance(value, str):
            # Fail CLOSED: a present-but-non-str field would otherwise be returned
            # un-redacted, silently leaking any PII inside the list/dict. Raise so
            # the caller fixes the field or uses redact_json() for nested shapes.
            raise TypeError(
                f"redact_body: body[{field!r}] is {type(value).__name__}, not str; "
                f"nothing was redacted. Pass a string field, or use redact_json() "
                f"for nested/list structures."
            )
        redacted_text, combined_key = redact(
            value,
            mode=mode,
            lang=lang,
            salt=salt,
        )
        result[field] = redacted_text
    else:
        # A body missing the named field would be handed back UN-REDACTED with an
        # empty key — a false all-clear indistinguishable from "nothing to
        # redact", so a proxy forwarding this output ships any PII in the actual
        # (mis-named) field in plaintext while the tuple looks successful.
        # `on_missing_field` chooses the failure mode: "raise" (opt-in) fails
        # CLOSED like the sibling `restore_body`, so a proxy that ignores warnings
        # still cannot leak; "warn" (default) surfaces the fail-open without
        # breaking a benign metadata-only body. Either way the field is named.
        if on_missing_field == "raise":
            raise TypeError(
                f"redact_body: field {field!r} not found in body; nothing was "
                f"redacted (on_missing_field='raise' → failing closed)."
            )
        # Default "warn": fail LOUD, not silent — matching `redact_json`'s
        # SecurityWarning convention. (Set on_missing_field='raise' to fail closed.)
        warnings.warn(
            f"redact_body: field {field!r} not found in body; nothing was redacted "
            f"and the body is returned unchanged — any PII in other fields is NOT "
            f"redacted. Set on_missing_field='raise' to fail closed.",
            SecurityWarning,
            stacklevel=2,
        )
        return result, {}

    return result, combined_key


def restore_body(
    response: dict | str,
    key: dict,
    *,
    field: str | None = None,
    anchor: Anchor | None = None,
    guard: bool | None = True,
    redacted: str | None = None,
    strict: bool = False,
    detailed: bool = False,
    aliases: dict[str, tuple[str, ...]] | None = None,
    display_marker: str | None = None,
) -> "dict | str | tuple[dict | str, dict]":
    """Restore PII in a response body.

    If response is a string, restore directly.
    If response is a dict, restore the specified field.

    Guard-by-default flow (Pattern B):
        anchor: Anchor instance from make_anchor(key). Required when guard=True.
        guard: When True, enables nonce-based provenance check (P+S). The LLM
            response must echo the nonce embedded in the anchor_prompt for
            restore to succeed; otherwise restore is fail-closed.
        redacted: Optional — the redacted prompt text. When provided, the
            supplementary heuristic (H) check fires and an INJECTION_SUSPECTED
            event is emitted when suspicious patterns are detected.
        detailed: When True, returns (result, {"security_events": [...]}).
        aliases: {fake: (alternate, ...)} forwarded to guarded_restore so a
            cross-language alias form the model emitted still restores.
        display_marker: decoration marker to strip before key lookup; forwarded
            to guarded_restore.
    """
    if not key:
        # An empty key means there was nothing to restore — a vacuous COMPLETE,
        # carrying the same {"security_events", "outcome"} shape guarded_restore
        # returns so callers never special-case this branch.
        if detailed:
            return response, {"security_events": [], "outcome": COMPLETE}
        return response

    # Bound once: the str and dict branches below differ ONLY in which string they
    # restore and how the result is repackaged. Two near-identical call sites meant a
    # new guarded_restore kwarg had to be threaded twice — the copy-paste drift this
    # release exists to remove.
    guard_kwargs: dict[str, Any] = {
        "redacted": redacted,
        "anchor": anchor,
        "guard": guard,
        "strict": strict,
        "detailed": detailed,
        "aliases": aliases,
        "display_marker": display_marker,
    }

    if isinstance(response, str):
        return guarded_restore(response, key, **guard_kwargs)

    if isinstance(response, dict) and field:
        if field in response and isinstance(response[field], str):
            result = dict(response)
            out = guarded_restore(response[field], key, **guard_kwargs)
            if detailed:
                if not isinstance(out, tuple):
                    raise TypeError("internal: detailed guarded_restore did not return a tuple")
                result[field], details = out
                return result, details
            if not isinstance(out, str):
                raise TypeError("internal: detailed=False guarded_restore did not return a str")
            result[field] = out
            return result

        # Fail CLOSED: a present-but-non-str or missing field would otherwise be
        # returned unchanged with an empty security_events list — a false
        # all-clear that hides the fact that nothing was restored.
        raise TypeError(f"restore_body: field {field!r} missing or not a str; nothing was restored")

    # Fail CLOSED for every remaining shape too: a dict with a falsy/omitted
    # field, or a response that is neither str nor dict, would otherwise fall
    # through and be handed straight back with an empty security_events list —
    # the same false all-clear the field-truthy branch above guards against, but
    # nested inside `and field` so it never fired for the no-field case.
    raise TypeError(
        f"restore_body: response is a {type(response).__name__} with no restorable "
        f"field (field={field!r}); nothing was restored. Pass a str response, or a "
        f"dict with field= naming a str field."
    )
