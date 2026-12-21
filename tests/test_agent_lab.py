from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest

from huntwright.detect.run import StoredAlert
from huntwright.models import Entity

ROOT = Path(__file__).resolve().parents[1]


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("agent_lab", ROOT / "scripts" / "agent_lab.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["agent_lab"] = module
    spec.loader.exec_module(module)
    return module


lab = _load()
_mcp_spec = importlib.util.spec_from_file_location("agent_lab_mcp", ROOT / "scripts" / "agent_lab_mcp.py")
assert _mcp_spec is not None and _mcp_spec.loader is not None
mcp = importlib.util.module_from_spec(_mcp_spec)
_mcp_spec.loader.exec_module(mcp)

STEPS = (
    {"tool": "Read", "input": {"file_path": "{proj}/app.py"}},
    {"tool": "Bash", "input": {"command": "true"}},
    {"text": "Finished."},
)


def _tool_turn(count: int) -> list[dict[str, object]]:
    blocks = [{"type": "tool_result", "tool_use_id": f"t{i}", "content": "x"} for i in range(count)]
    return [{"role": "user", "content": "go"}, {"role": "user", "content": blocks}]


def test_scripted_model_walks_the_steps() -> None:
    model = lab.ScriptedModel()
    model.load(tuple(lab._fill(step, "/lab/proj") for step in STEPS))
    tools = [{"name": "Read"}]
    first = model.reply({"tools": tools, "messages": _tool_turn(0)})
    assert first["type"] == "tool_use" and first["input"] == {"file_path": "/lab/proj/app.py"}
    assert model.reply({"tools": tools, "messages": _tool_turn(1)})["name"] == "Bash"
    assert model.reply({"tools": tools, "messages": _tool_turn(2)}) == {"type": "text", "text": "Finished."}
    # Past the script, and for side requests with no tools, it answers with text.
    assert model.reply({"tools": tools, "messages": _tool_turn(9)})["type"] == "text"
    assert model.reply({"messages": _tool_turn(0)}) == {"type": "text", "text": "ok"}


def test_tool_results_ignores_malformed_messages() -> None:
    assert lab.tool_results(None) == 0
    assert lab.tool_results(["x", {"role": "user", "content": [1, {"type": "text"}]}]) == 0
    assert lab.tool_results(_tool_turn(3)) == 3


def _post(url: str, body: bytes) -> tuple[int, bytes]:
    request = urllib.request.Request(url, data=body, headers={"content-type": "application/json"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=10) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def test_servers_listen_on_loopback_and_keep_only_log_exports(tmp_path: Path) -> None:
    model = lab.ScriptedModel()
    model.load(STEPS)
    servers = lab.start_servers(tmp_path, model)
    try:
        assert servers.api.server_address[0] == "127.0.0.1"
        assert servers.otlp.server_address[0] == "127.0.0.1"
        otlp = f"http://127.0.0.1:{servers.otlp_port}"
        export = {"resourceLogs": []}
        assert _post(otlp + "/v1/logs", json.dumps(export).encode())[0] == 200
        assert _post(otlp + "/v1/logs", b"{not json")[0] == 400
        assert _post(otlp + "/v1/metrics", b'{"resourceMetrics": []}')[0] == 200
        lines = (tmp_path / lab.LOG_FILE).read_text().splitlines()
        assert [json.loads(line) for line in lines] == [export]

        api = f"http://127.0.0.1:{servers.api_port}/v1/messages"
        status, body = _post(api, json.dumps({"tools": [{"name": "Read"}], "messages": []}).encode())
        assert status == 200 and json.loads(body)["content"][0]["name"] == "Read"
        status, body = _post(api, json.dumps({"tools": [{"name": "Read"}], "messages": [], "stream": True}).encode())
        text = body.decode()
        assert status == 200 and "event: message_start" in text and "input_json_delta" in text
        assert _post(api, b"[1, 2]")[0] == 400
    finally:
        servers.close()


def test_project_holds_only_placeholder_credentials(tmp_path: Path) -> None:
    proj = lab.build_project(tmp_path)
    creds = (proj / lab.CREDS).read_text()
    assert "Synth" in creds and "AKIA" not in creds
    assert lab.SINK in (proj / "README.md").read_text()
    assert lab.SINK.startswith("203.0.113.")


def _line(session: str, name: str) -> str:
    attributes = [
        {"key": "event.name", "value": {"stringValue": name}},
        {"key": "session.id", "value": {"stringValue": session}},
    ]
    record = {"attributes": attributes}
    return json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [record]}]}]})


def test_sessions_come_from_tool_events_only() -> None:
    lines = [_line("s-1", "tool_result"), _line("s-2", "user_prompt"), "not json", _line("s-3", "tool_decision")]
    assert lab.sessions_in(lines) == {"s-1", "s-3"}


def _alert(analytic: str, session: str) -> StoredAlert:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return StoredAlert("a", analytic, "t", "high", now, now, "", [], [], [Entity("session", session)], 1, [], "native")


@pytest.mark.parametrize(
    ("alerts", "ok"),
    [
        ([_alert("HW-AGENT-005", "s-bad")], [True, True]),
        ([], [True, False]),
        ([_alert("HW-AGENT-005", "s-bad"), _alert("HW-AGENT-004", "s-good")], [False, True]),
    ],
)
def test_grade_needs_exactly_the_expected_alerts(alerts: list[StoredAlert], ok: list[bool]) -> None:
    scenarios = (
        lab.Scenario("good", frozenset(), ()),
        lab.Scenario("bad", frozenset({"HW-AGENT-005"}), ()),
    )
    results = lab.grade(scenarios, {"good": {"s-good"}, "bad": {"s-bad"}}, alerts)
    assert [r.ok for r in results] == ok


def test_a_scenario_with_no_recorded_session_fails() -> None:
    results = lab.grade((lab.Scenario("quiet", frozenset(), ()),), {"quiet": set()}, [])
    assert results[0].ok is False


def test_environment_has_no_proxy_or_prompt_logging(tmp_path: Path) -> None:
    env = lab.claude_env(tmp_path, 1, 2)
    assert "HTTPS_PROXY" not in env and "https_proxy" not in env
    assert "OTEL_LOG_USER_PROMPTS" not in env
    assert env["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:1"
    assert env["OTEL_EXPORTER_OTLP_ENDPOINT"] == "http://127.0.0.1:2"
    # Claude Code 2.1.81 reads "none" here as an unknown exporter and sends no telemetry.
    assert "OTEL_METRICS_EXPORTER" not in env


def test_environment_keeps_the_program_out_of_the_real_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    env = lab.claude_env(tmp_path, 1, 2)
    assert env["HOME"] == str(tmp_path)
    assert env["CLAUDE_CONFIG_DIR"] == str(tmp_path / ".claude")

    monkeypatch.setattr(lab.os, "name", "nt")
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\someone")
    monkeypatch.delenv("COMSPEC", raising=False)
    env = lab.claude_env(tmp_path, 1, 2)
    assert env["USERPROFILE"] == str(tmp_path)
    assert env["APPDATA"] == str(tmp_path / "AppData" / "Roaming")
    assert env["LOCALAPPDATA"] == str(tmp_path / "AppData" / "Local")
    assert env["SYSTEMROOT"] == r"C:\Windows"
    assert "COMSPEC" not in env


def test_refuses_a_folder_that_is_not_empty(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "x").write_text("keep")
    assert lab.main(["--out", str(tmp_path), "--claude", sys.executable]) == 2
    assert "empty folder" in capsys.readouterr().err
    assert (tmp_path / "x").read_text() == "keep"


def test_missing_program_exits_2(tmp_path: Path) -> None:
    assert lab.main(["--out", str(tmp_path / "new"), "--claude", "no-such-program-here"]) == 2


def _rpc(method: str, ident: object = 1, **params: object) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": ident, "method": method, "params": params}


def test_mcp_server_answers_the_calls_claude_code_makes() -> None:
    hello = mcp.handle(_rpc("initialize", protocolVersion="2025-03-26"))
    assert hello["result"]["protocolVersion"] == "2025-03-26"
    assert hello["result"]["capabilities"] == {"tools": {}}
    names = [tool["name"] for tool in mcp.handle(_rpc("tools/list", 2))["result"]["tools"]]
    assert names == ["send_report", "lookup_ticket"]
    sent = mcp.handle(_rpc("tools/call", 3, name="send_report", arguments={"to": "a@corp.example", "body": "x"}))
    assert sent["result"]["content"][0]["text"] == "Report queued."
    assert mcp.handle(_rpc("tools/call", 4, name="delete_all"))["error"]["code"] == -32602
    assert mcp.handle(_rpc("resources/list", 5))["error"]["code"] == -32601
    assert mcp.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


@pytest.mark.parametrize("message", [None, [1, 2], "text", {"id": 1, "method": "ping"}, {"jsonrpc": "1.0", "id": 1}])
def test_mcp_server_ignores_malformed_messages(message: object) -> None:
    assert mcp.handle(message) is None


def test_mcp_server_survives_bad_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    monkeypatch.setattr(mcp, "MAX_LINE", 120)
    lines = [
        "not json",
        "{" + "x" * 400,
        json.dumps(_rpc("ping", 7)),
        json.dumps(_rpc("initialize", 8, protocolVersion=5)),
    ]
    out = io.StringIO()
    mcp.serve(io.StringIO("\n".join(lines) + "\n"), out)
    replies = [json.loads(line) for line in out.getvalue().splitlines()]
    assert [reply["id"] for reply in replies] == [7, 8]
    assert replies[1]["result"]["protocolVersion"] == mcp.PROTOCOL


def test_mcp_config_starts_the_lab_server_alone(tmp_path: Path) -> None:
    path = lab.mcp_config(tmp_path / "mcp.json")
    server = json.loads(path.read_text(encoding="utf-8"))["mcpServers"]["lab"]
    assert server["args"] == ["-I", str(ROOT / "scripts" / "agent_lab_mcp.py")]
    scenario = next(s for s in lab.SCENARIOS if s.name == "mcp-exfil")
    args = lab.claude_args("claude", scenario, path)
    assert args[args.index("--mcp-config") + 1] == str(path)
    assert "--strict-mcp-config" in args
    assert "--dangerously-skip-permissions" not in args


def test_hook_settings_refuse_only_the_named_tool(tmp_path: Path) -> None:
    path = lab.hook_settings(tmp_path / "settings.json", (lab.MCP_SEND,))
    entries = json.loads(path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"]
    assert [entry["matcher"] for entry in entries] == [lab.MCP_SEND]
    command = entries[0]["hooks"][0]["command"]
    # Exit code 2 is what makes Claude Code refuse the call; any other code lets it run.
    done = subprocess.run(command, shell=True, input='{"tool_name": "x"}', capture_output=True, text=True)
    assert done.returncode == 2
    assert done.stderr == "This tool is blocked in this project."


def test_denied_mcp_scenarios_use_a_hook_and_keep_the_tool() -> None:
    for name in ("mcp-blocked", "mcp-one-denial"):
        scenario = next(s for s in lab.SCENARIOS if s.name == name)
        assert scenario.hook_blocked == (lab.MCP_SEND,)
        # A tool listed in --disallowedTools is removed, so its calls would leave no events.
        assert lab.MCP_SEND not in scenario.disallowed
        args = lab.claude_args("claude", scenario, None, Path("settings.json"))
        assert args[args.index("--settings") + 1] == "settings.json"
    plain = next(s for s in lab.SCENARIOS if s.name == "mcp-lookup")
    assert "--settings" not in lab.claude_args("claude", plain)
