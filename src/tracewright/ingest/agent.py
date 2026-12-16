"""Map AI agent and model telemetry onto events.

Read here: OpenTelemetry logs and spans in OTLP JSON (Claude Code's events, GenAI spans
from agent frameworks, and MCP client and server spans), and Amazon Bedrock model
invocation logs.

Prompts, responses, tool results and model input and output are never stored. Of a tool's
arguments only the command, the file path and the web address's host and query length are
kept, because the agent checks need them; the command gets the command line redaction like
any other. A web address is not kept whole because an agent leaking data puts the data in it.
"""

from __future__ import annotations

import math
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from tracewright.ingest.fields import as_obj, ip, text
from tracewright.jsonutil import dumps
from tracewright.models import Event
from tracewright.timeutil import parse_time

# Nesting kept when reading an attribute value. Agent attributes are flat; deeper values
# are payloads this reader does not keep.
_MAX_DEPTH = 3
# Attribute values that carry prompts, responses or tool output. They are dropped before
# anything else reads the attributes.
_CONTENT_KEYS = frozenset(
    {
        "prompt",
        "prompt_text",
        "response",
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
        "gen_ai.tool.call.result",
        "gen_ai.prompt.variables",
        "gen_ai.prompt",
        "gen_ai.completion",
        "tool_result",
        "error",
    }
)
_CLAUDE_CODE_SCOPE = "com.anthropic.claude_code"
_INTEGER = re.compile(r"-?[0-9]{1,19}")
_SPAN_KINDS = {1: "internal", 2: "server", 3: "client", 4: "producer", 5: "consumer"}
# Tool argument names that hold a command, a file and a web address in the agent tools
# people use most (Claude Code's built-in tools, shell and file tools in agent frameworks).
# Claude Code puts only the program name in bash_command and the whole line in
# full_command, so the whole line is looked for first.
_COMMAND_ARGS = ("full_command", "command", "cmd", "script", "bash_command")
_PATH_ARGS = ("file_path", "path", "notebook_path", "filename")
_URL_ARGS = ("url", "uri")


def agent_events(record: dict[str, Any]) -> list[Event] | None:
    """The events in an OTLP export or a Bedrock invocation log record, or None when the
    record is neither. An OTLP export holds many records, so a list comes back."""
    if isinstance(record.get("resourceLogs"), list) or isinstance(record.get("resourceSpans"), list):
        return _otlp(record)
    if _is_bedrock_invocation(record):
        return [_bedrock_invocation(record)]
    return None


# OTLP ---------------------------------------------------------------------------------


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def _obj(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _integer(value: object) -> int | None:
    """An int64 as OTLP JSON writes it: a number, or its digits in a string."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _INTEGER.fullmatch(value):
        return int(value)
    return None


def _url_path(value: str) -> str | None:
    try:
        return urlsplit(value).path or None
    except ValueError:
        return None


def _any(value: object, depth: int = 0) -> object:
    """An OTLP AnyValue as a plain value. Bytes are not kept."""
    if not isinstance(value, dict):
        return value if isinstance(value, (str, int, float, bool)) else None
    if "stringValue" in value:
        return value["stringValue"] if isinstance(value["stringValue"], str) else None
    if "boolValue" in value:
        return value["boolValue"] if isinstance(value["boolValue"], bool) else None
    if "intValue" in value:
        return _integer(value["intValue"])
    if "doubleValue" in value:
        return _number(value["doubleValue"])
    if depth >= _MAX_DEPTH:
        return None
    if "arrayValue" in value:
        return [_any(item, depth + 1) for item in _list(_obj(value["arrayValue"]).get("values"))[:50]]
    if "kvlistValue" in value:
        return _attributes(_obj(value["kvlistValue"]).get("values"), depth + 1)
    return None


def _attributes(value: object, depth: int = 0) -> dict[str, object]:
    """OTLP attributes as a dict. A plain object is accepted too, as some exporters write."""
    out: dict[str, object] = {}
    items: list[tuple[object, object]]
    if isinstance(value, dict):
        items = list(value.items())
    else:
        items = [(_obj(item).get("key"), _any(_obj(item).get("value"), depth)) for item in _list(value)]
    for key, item in items:
        if not isinstance(key, str) or not key or len(key) > 200 or key in _CONTENT_KEYS:
            continue
        out[key] = item
    return out


def _nanos(value: object) -> datetime | None:
    value = _integer(value)
    if value is None or value <= 0:
        return None
    try:
        return datetime.fromtimestamp(value / 1e9, UTC).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


def _otlp(record: dict[str, Any]) -> list[Event]:
    events: list[Event] = []
    for block in _list(record.get("resourceLogs")):
        resource = _attributes(_obj(_obj(block).get("resource")).get("attributes"))
        scopes = _list(_obj(block).get("scopeLogs")) or _list(_obj(block).get("instrumentationLibraryLogs"))
        for scope_block in scopes:
            scope = _obj(_obj(scope_block).get("scope")) or _obj(_obj(scope_block).get("instrumentationLibrary"))
            scope_name = text(scope.get("name"), 200) or ""
            for item in _list(_obj(scope_block).get("logRecords")):
                event = _log_event(resource, scope_name, _obj(item))
                if event is not None:
                    events.append(event)
    for block in _list(record.get("resourceSpans")):
        resource = _attributes(_obj(_obj(block).get("resource")).get("attributes"))
        scopes = _list(_obj(block).get("scopeSpans")) or _list(_obj(block).get("instrumentationLibrarySpans"))
        for scope_block in scopes:
            for item in _list(_obj(scope_block).get("spans")):
                event = _span_event(resource, _obj(item))
                if event is not None:
                    events.append(event)
    return events


def _str(values: dict[str, object], *keys: str, limit: int = 200) -> str | None:
    for key in keys:
        found = text(values.get(key), limit)
        if found:
            return found
    return None


def _number(value: object) -> int | float | None:
    """A finite number, or None. Counts arrive as numbers or as their digits in a string."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        whole = _integer(value.strip())
        if whole is not None:
            return whole
        if not value.isascii() or len(value) > 40:
            return None
        try:
            value = float(value)
        except ValueError:
            return None
    if isinstance(value, float) and math.isfinite(value):
        return value
    return None


def _flag(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().lower() in {"true", "false"}:
        return value.strip().lower() == "true"
    return None


def _arguments(*values: object) -> dict[str, Any]:
    """A tool's arguments, given as a JSON string or an object. Later values fill gaps."""
    merged: dict[str, Any] = {}
    for value in values:
        parsed = as_obj(value)
        if isinstance(parsed, dict):
            for key, item in parsed.items():
                merged.setdefault(key, item)
    return merged


def _tool_fields(args: dict[str, Any], extra: dict[str, object]) -> tuple[str | None, str | None]:
    """The command and file path in a tool's arguments, and the web address's host and
    query length in extra. Nothing else from the arguments is kept."""
    command = None
    for key in _COMMAND_ARGS:
        value = args.get(key)
        if isinstance(value, list):
            value = " ".join(str(part) for part in value[:200])
        command = text(value, 40_000)
        if command:
            break
    path = _str(args, *_PATH_ARGS, limit=1000)
    if path and path.lower().startswith("file://"):
        path = _url_path(path)
    for key in _URL_ARGS:
        url = text(args.get(key), 8000)
        if not url or "://" not in url or url.lower().startswith("file://"):
            continue
        try:
            parts = urlsplit(url)
        except ValueError:
            break
        if parts.hostname:
            extra["url_host"] = parts.hostname[:255]
            extra["url_query_length"] = len(parts.query)
        break
    if _flag(args.get("dangerouslyDisableSandbox")):
        extra["sandbox_disabled"] = True
    return command, path


def _user(values: dict[str, object]) -> tuple[str | None, str | None, str | None]:
    email = _str(values, "user.email", "enduser.email")
    user_id = _str(values, "user.account_uuid", "user.id", "enduser.id")
    name = email or _str(values, "user.name", "enduser.name") or user_id
    return name, user_id, email


def _is_claude_code(resource: dict[str, object], scope_name: str, name: str | None) -> bool:
    service = (text(resource.get("service.name"), 100) or "").lower()
    return (
        scope_name.startswith(_CLAUDE_CODE_SCOPE)
        or service in {"claude-code", "claude_code"}
        or bool(name and name.startswith("claude_code."))
    )


def _log_event(resource: dict[str, object], scope_name: str, item: dict[str, Any]) -> Event | None:
    values = {**resource, **_attributes(item.get("attributes"))}
    body = _any(item.get("body"))
    name = text(item.get("eventName"), 200) or _str(values, "event.name")
    if not name and isinstance(body, str) and body.startswith(("claude_code.", "gen_ai.")) and len(body) <= 100:
        name = body
    when = _nanos(item.get("timeUnixNano")) or _nanos(item.get("observedTimeUnixNano"))
    if when is None:
        when = parse_time(values.get("event.timestamp"))
    if _is_claude_code(resource, scope_name, name):
        short = (name or "").removeprefix("claude_code.") or None
        return _claude_code(values, short, when)
    user_name, user_id, email = _user(values)
    extra: dict[str, object] = {}
    service = _str(resource, "service.name", limit=100)
    gen_ai = bool(name and name.startswith("gen_ai."))
    # A GenAI event's body is the prompt or the response, so it is never kept.
    message = None if gen_ai or not isinstance(body, str) else body
    severity = text(item.get("severityText"), 20)
    return Event(
        event_time=when,
        event_category="api" if gen_ai else "other",
        event_type="info",
        event_action=name or severity,
        event_outcome="unknown",
        event_dataset="opentelemetry.gen_ai" if gen_ai else "opentelemetry.logs",
        event_provider="opentelemetry",
        log_product="opentelemetry",
        log_service="gen_ai" if gen_ai else (service or "logs"),
        message=message,
        severity=severity.lower() if severity else None,
        user_name=user_name,
        user_id=user_id,
        user_email=email,
        session_id=_str(values, "gen_ai.conversation.id", "session.id"),
        host_name=_str(resource, "host.name"),
        service_name=service,
        target_resource=_str(values, "gen_ai.request.model", "gen_ai.response.model"),
        extra=dumps(extra),
    )


# Claude Code events, as its monitoring documentation names them. A tool decision records
# the approval; a tool result records that the tool ran.
_DECISION_EVENTS = frozenset({"tool_decision"})
_RESULT_EVENTS = frozenset({"tool_result"})
_FILE_TOOLS = frozenset({"read", "write", "edit", "multiedit", "notebookedit", "notebookread"})
_SHELL_TOOLS = frozenset({"bash", "powershell", "shell"})
_MCP_CONNECTION = {"connected": "success", "failed": "failure", "error": "failure"}


def _claude_code(values: dict[str, object], name: str | None, when: datetime | None) -> Event:
    user_name, user_id, email = _user(values)
    extra: dict[str, object] = {}
    for key, out in (
        ("tool_name", "tool_name"),
        ("tool_source", "tool_source"),
        ("decision", "decision"),
        ("decision_type", "decision"),
        ("decision_source", "decision_source"),
        ("classifier_verdict", "classifier_verdict"),
        ("classifier_category", "classifier_category"),
        ("permission_mode", "permission_mode"),
        ("mcp_server_scope", "mcp_server_scope"),
        ("error_type", "error_type"),
        ("model", "model"),
        ("terminal.type", "terminal_type"),
        ("app.version", "app_version"),
        ("organization.id", "organization_id"),
        ("tool_use_id", "tool_use_id"),
        ("request_id", "request_id"),
    ):
        found = _str(values, key, limit=200)
        if found and out not in extra:
            extra[out] = found
    # A tool decision names who made it in "source".
    if name in _DECISION_EVENTS and "decision_source" not in extra:
        source = _str(values, "source", limit=60)
        if source:
            extra["decision_source"] = source
    for key in ("input_tokens", "output_tokens", "cost_usd", "duration_ms", "prompt_length"):
        number = _number(values.get(key))
        if number is not None:
            extra[key] = number
    success = _flag(values.get("success"))
    if success is not None:
        extra["success"] = success
    args = _arguments(values.get("tool_parameters"), values.get("tool_input"))
    command, path = _tool_fields(args, extra)
    tool = _str(values, "tool_name", limit=100)
    mcp_server = text(args.get("mcp_server_name"), 100)
    mcp_tool = text(args.get("mcp_tool_name"), 100)
    for key in ("skill_name", "subagent_type"):
        found = text(args.get(key), 100)
        if found:
            extra[key] = found
    target = f"{mcp_server}/{mcp_tool}" if mcp_server and mcp_tool else tool
    lowered = (tool or "").lower()
    category = "api"
    if command and lowered in _SHELL_TOOLS:
        category = "process"
    elif path and lowered in _FILE_TOOLS:
        category = "file"
    outcome = "unknown"
    event_type = "info"
    decision = str(extra.get("decision", "")).lower()
    if name in _DECISION_EVENTS and decision in {"accept", "reject"}:
        outcome = "success" if decision == "accept" else "failure"
        event_type = "allowed" if decision == "accept" else "denied"
    elif name in _RESULT_EVENTS and success is not None:
        outcome = "success" if success else "failure"
    elif name == "api_request":
        outcome = "success"
    elif name in {"api_error", "api_refusal"}:
        outcome = "failure"
    if name in {"api_request", "api_error", "api_refusal"}:
        target = _str(values, "model", limit=200) or target
    if name == "mcp_server_connection":
        # Claude Code reports each MCP server it connects to, by name, with the transport.
        status = (_str(values, "status", limit=40) or "").lower()
        outcome = _MCP_CONNECTION.get(status, "unknown")
        target = _str(values, "server_name", limit=100) or target
        for key, out in (
            ("status", "connection_status"),
            ("transport_type", "transport"),
            ("server_scope", "mcp_server_scope"),
        ):
            found = _str(values, key, limit=60)
            if found and out not in extra:
                extra[out] = found
    return Event(
        event_time=when,
        event_category=category,
        event_type=event_type,
        event_action=name,
        event_outcome=outcome,
        event_dataset="claude_code.events",
        event_provider="claude_code",
        log_product="claude_code",
        log_service="events",
        user_name=user_name,
        user_id=user_id,
        user_email=email,
        session_id=_str(values, "session.id"),
        host_name=_str(values, "host.name"),
        service_name=_str(values, "service.name", limit=100),
        target_resource=target,
        process_command_line=command if category == "process" else None,
        file_path=path,
        extra=dumps(extra),
    )


def _span_kind(value: object) -> str | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return _SPAN_KINDS.get(value)
    if isinstance(value, str):
        name = value.upper().removeprefix("SPAN_KIND_").lower()
        return name if name in _SPAN_KINDS.values() else None
    return None


def _span_outcome(span: dict[str, Any], values: dict[str, object]) -> str:
    code = _obj(span.get("status")).get("code")
    if code in (2, "STATUS_CODE_ERROR") or values.get("error.type"):
        return "failure"
    if code in (1, "STATUS_CODE_OK"):
        return "success"
    return "unknown"


def _port(value: object) -> int | None:
    number = _number(value)
    if isinstance(number, int) and 0 < number <= 65535:
        return number
    return None


def _span_event(resource: dict[str, object], span: dict[str, Any]) -> Event | None:
    """A GenAI or MCP span. Other spans (HTTP, database) are not agent records and are
    left to the sources that cover them."""
    values = {**resource, **_attributes(span.get("attributes"))}
    method = _str(values, "mcp.method.name", limit=100)
    operation = _str(values, "gen_ai.operation.name", limit=100)
    if not method and not operation:
        return None
    kind = _span_kind(span.get("kind"))
    start = _nanos(span.get("startTimeUnixNano"))
    end = _nanos(span.get("endTimeUnixNano"))
    user_name, user_id, email = _user(values)
    extra: dict[str, object] = {}
    if kind:
        extra["span_kind"] = kind
    trace = text(span.get("traceId"), 64)
    if trace:
        extra["trace_id"] = trace
    if start and end and end >= start:
        extra["duration_ms"] = round((end - start).total_seconds() * 1000, 3)
    for key, out in (
        ("gen_ai.provider.name", "provider"),
        ("gen_ai.system", "provider"),
        ("gen_ai.request.model", "model"),
        ("gen_ai.response.model", "response_model"),
        ("gen_ai.agent.name", "agent_name"),
        ("gen_ai.tool.type", "tool_type"),
        ("gen_ai.tool.call.id", "tool_call_id"),
        ("error.type", "error_type"),
        ("mcp.protocol.version", "mcp_protocol_version"),
        ("network.transport", "network_transport"),
        ("rpc.status_code", "rpc_status_code"),
    ):
        found = _str(values, key, limit=200)
        if found and out not in extra:
            extra[out] = found
    for key, out in (("gen_ai.usage.input_tokens", "input_tokens"), ("gen_ai.usage.output_tokens", "output_tokens")):
        number = _number(values.get(key))
        if number is not None:
            extra[out] = number
    args = _arguments(values.get("gen_ai.tool.call.arguments"))
    command, path = _tool_fields(args, extra)
    tool = _str(values, "gen_ai.tool.name", limit=200)
    uri = _str(values, "mcp.resource.uri", limit=1000)
    if uri and uri.lower().startswith("file://"):
        path = path or _url_path(uri)
        uri = None
    elif uri:
        # A resource address can carry tokens in its query; the scheme, host and path say
        # what was read.
        uri = uri.split("?", 1)[0].split("#", 1)[0]
    if method:
        target = tool or _str(values, "gen_ai.prompt.name", limit=200) or uri or path
        service, dataset = "mcp", "opentelemetry.mcp"
        session = _str(values, "mcp.session.id", "session.id")
    else:
        target = tool or _str(values, "gen_ai.agent.name") or _str(values, "gen_ai.request.model")
        service, dataset = "gen_ai", "opentelemetry.gen_ai"
        session = _str(values, "gen_ai.conversation.id", "session.id")
    category = "process" if command else ("file" if path else "api")
    peer = values.get("client.address") if kind == "server" else None
    remote = values.get("server.address") if kind == "client" else None
    return Event(
        event_time=start,
        event_category=category,
        event_type="info",
        event_action=method or operation,
        event_outcome=_span_outcome(span, values),
        event_dataset=dataset,
        event_provider="opentelemetry",
        log_product="opentelemetry",
        log_service=service,
        user_name=user_name,
        user_id=user_id,
        user_email=email,
        session_id=session,
        host_name=_str(resource, "host.name"),
        service_name=_str(resource, "service.name", limit=100),
        source_ip=ip(peer),
        source_port=_port(values.get("client.port")) if kind == "server" else None,
        destination_ip=ip(remote),
        destination_port=_port(values.get("server.port")) if kind == "client" else None,
        target_resource=target,
        process_command_line=command,
        file_path=path,
        extra=dumps(extra),
    )


# Amazon Bedrock model invocation logs ---------------------------------------------------


def _is_bedrock_invocation(record: dict[str, Any]) -> bool:
    return record.get("schemaType") == "ModelInvocationLog" and "modelId" in record and "timestamp" in record


def _bedrock_user(arn: str | None) -> str | None:
    """The caller named the way CloudTrail records name it, so both join on one user."""
    if not arn:
        return None
    if ":assumed-role/" in arn:
        return arn.split(":assumed-role/", 1)[1] or None
    if arn.endswith(":root"):
        return "root"
    if "/" in arn:
        return arn.rsplit("/", 1)[1] or None
    return arn


def _bedrock_invocation(record: dict[str, Any]) -> Event:
    """Metadata of one model call. The input and output bodies hold the prompt and the
    answer and are never read; requestMetadata is set by the caller and is not kept."""
    identity = _obj(record.get("identity"))
    arn = text(identity.get("arn"), 400)
    extra: dict[str, object] = {}
    request_id = text(record.get("requestId"), 100)
    if request_id:
        extra["request_id"] = request_id
    if arn:
        extra["identity_arn"] = arn
    for side, key, out in (
        ("input", "inputTokenCount", "input_tokens"),
        ("output", "outputTokenCount", "output_tokens"),
    ):
        number = _number(_obj(record.get(side)).get(key))
        if number is not None:
            extra[out] = number
    error = text(record.get("errorCode"), 100)
    if error:
        extra["error_code"] = error
    return Event(
        event_time=parse_time(record.get("timestamp")),
        event_category="api",
        event_type="info",
        event_action=text(record.get("operation"), 100),
        event_outcome="failure" if error else "success",
        event_dataset="bedrock.invocations",
        event_provider="aws",
        log_product="bedrock",
        log_service="invocations",
        user_name=_bedrock_user(arn),
        target_resource=text(record.get("modelId"), 300),
        cloud_provider="aws",
        cloud_account_id=text(record.get("accountId"), 20),
        cloud_region=text(record.get("region"), 40),
        cloud_service="bedrock",
        extra=dumps(extra),
    )
