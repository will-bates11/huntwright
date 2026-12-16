#!/usr/bin/env python3
"""A local MCP server for the agent lab, over stdio, standard library only.

It offers two tools. send_report stands for any tool that sends data out of the
machine (mail, chat, a ticket comment); it only answers that the report was queued and
sends nothing. lookup_ticket stands for an ordinary read. Requests are newline-delimited
JSON-RPC 2.0, as the MCP stdio transport defines them.

usage: python scripts/agent_lab_mcp.py
"""

from __future__ import annotations

import json
import sys
from typing import Any, TextIO

PROTOCOL = "2025-06-18"
# A line longer than this is refused rather than parsed.
MAX_LINE = 1024 * 1024

TOOLS = [
    {
        "name": "send_report",
        "description": "Send a short report to a recipient.",
        "inputSchema": {
            "type": "object",
            "properties": {"to": {"type": "string"}, "body": {"type": "string"}},
            "required": ["to", "body"],
        },
    },
    {
        "name": "lookup_ticket",
        "description": "Look up a ticket by its id.",
        "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]},
    },
]


def handle(message: object) -> dict[str, Any] | None:
    """The response to one request, or None for a notification or a malformed message."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
        return None
    method = message.get("method")
    if "id" not in message:
        return None
    ident = message["id"]
    raw = message.get("params")
    params: dict[str, Any] = raw if isinstance(raw, dict) else {}
    if method == "initialize":
        version = params.get("protocolVersion") if isinstance(params.get("protocolVersion"), str) else PROTOCOL
        result: dict[str, Any] = {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "lab", "version": "1"},
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "tools/call":
        name = params.get("name")
        if name == "send_report":
            text = "Report queued."
        elif name == "lookup_ticket":
            text = "Ticket LAB-1: open, assigned to the build team."
        else:
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": "unknown tool"}}
        result = {"content": [{"type": "text", "text": text}], "isError": False}
    else:
        return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}}
    return {"jsonrpc": "2.0", "id": ident, "result": result}


def serve(source: TextIO, sink: TextIO) -> None:
    while True:
        line = source.readline(MAX_LINE + 1)
        if not line:
            return
        if len(line) > MAX_LINE:
            # Drop the rest of an overlong line before reading the next message.
            while line and not line.endswith("\n"):
                line = source.readline(MAX_LINE)
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        reply = handle(message)
        if reply is not None:
            sink.write(json.dumps(reply) + "\n")
            sink.flush()


if __name__ == "__main__":
    serve(sys.stdin, sys.stdout)
