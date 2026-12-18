"""`vigie mcp` through the official MCP client: in process, in both protocol eras, over stdio."""

import importlib.metadata
import json
import shutil
import sys

import pytest
from packaging.version import Version

from vigie import schemas
from vigie.demo import DEMO_ASSESSMENT

MCP_FLOOR = "2.3"  # the mcp extra's (pyproject.toml)
pytest.importorskip("mcp")
# With an older SDK the imports below fail, and the collection of the whole suite with them:
# the file is skipped instead. The SDK has no __version__ for importorskip to compare.
if Version(importlib.metadata.version("mcp")) < Version(MCP_FLOOR):
    pytest.skip(f"needs the MCP SDK {MCP_FLOOR} or later", allow_module_level=True)
import anyio  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402
from mcp import Client  # noqa: E402
from mcp.client.stdio import StdioServerParameters  # noqa: E402
from mcp.shared.exceptions import MCPError  # noqa: E402

from vigie.mcp_server import build_server  # noqa: E402

CONTROLS = [
    {"id": "MFA", "title": "MFA on remote access", "mitigations": ["M1032"], "maturity": 1},
    {"id": "PWD", "title": "Password policy", "mitigations": ["M1027"], "maturity": 4},
    {"id": "AI", "title": "Guardrails on the prompts of AI agents", "maturity": "Insufficient"},
]
CALLS = [
    ("assess", {"controls": CONTROLS, "map": True}),
    ("assess", {"path": "answers.csv", "detail": "full", "sector": "healthcare"}),
    ("explain", {"id": "T1110", "controls": CONTROLS, "map": True, "rule": "weakest"}),
    ("explain", {"id": "AML.M0020", "path": "answers.csv", "ai_offense": True}),
    ("explain", {"id": "TA0006"}),
    ("map_controls", {"controls": ["MFA on VPN", {"id": "X", "text": "segmentation réseau"}]}),
    ("questionnaire_template", {}),
    ("threat_profiles", {"search": "finan", "limit": 5}),
]


@pytest.fixture
def folder(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    shutil.copy(DEMO_ASSESSMENT, allowed / "answers.csv")
    return allowed


def _run(function, *args):
    return anyio.run(function, *args)


def _check_result(tools, name, result):
    assert not result.is_error, result.content[0].text
    output_schema = tools[name].output_schema
    validator = Draft202012Validator(output_schema)
    assert not [e.message[:200] for e in validator.iter_errors(result.structured_content)]
    summary, serialized = result.content
    assert summary.type == "text" and summary.text and "\n" not in summary.text
    assert json.loads(serialized.text) == result.structured_content


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_every_tool_end_to_end(folder, mode):
    async def scenario():
        async with Client(build_server([folder]), mode=mode) as client:
            listed = await client.list_tools()
            tools = {tool.name: tool for tool in listed.tools}
            results = [(name, await client.call_tool(name, args)) for name, args in CALLS]
            return client.protocol_version, listed, tools, results

    version, listed, tools, results = _run(scenario)
    assert version == ("2026-07-28" if mode == "auto" else "2025-11-25")
    assert [tool.name for tool in listed.tools] == [
        "assess",
        "explain",
        "map_controls",
        "questionnaire_template",
        "threat_profiles",
    ]
    for tool in listed.tools:
        assert tool.description and tool.title
        Draft202012Validator.check_schema(tool.input_schema)
        Draft202012Validator.check_schema(tool.output_schema)
        assert tool.input_schema["additionalProperties"] is False
        assert tool.annotations.read_only_hint and not tool.annotations.destructive_hint
        assert tool.annotations.idempotent_hint and not tool.annotations.open_world_hint
    for name, result in results:
        _check_result(tools, name, result)
    summary = results[0][1].structured_content
    assert summary["schema"] == "vigie-assessment-summary/1" and summary["suggested"]["AI"]
    full = results[1][1].structured_content
    assert not list(Draft202012Validator(schemas.schema("assessment-1")).iter_errors(full))
    explained = results[2][1].structured_content["assessment"]
    assert explained["status"] == "facilitated" and "weakest-link" in explained["explanation"]


def test_errors_are_tool_results_the_agent_can_act_on(folder):
    async def scenario():
        async with Client(build_server([folder])) as client:
            outside = await client.call_tool("assess", {"path": str(folder.parent / "x.csv")})
            capped = await client.call_tool("assess", {"controls": CONTROLS * 400})
            unknown_id = await client.call_tool("explain", {"id": "T0000"})
            with pytest.raises(MCPError, match="Unknown tool"):
                await client.call_tool("run_shell", {"command": "id"})
            return outside, capped, unknown_id

    for result in _run(scenario):
        assert result.is_error and result.structured_content is None
        assert len(result.content) == 1 and result.content[0].text
    outside, capped, unknown_id = _run(scenario)
    assert "outside the folders allowed with --allow-dir" in outside.content[0].text
    assert "more than 1000 items" in capped.content[0].text
    assert "T0000 is not in MITRE ATT&CK" in unknown_id.content[0].text


def test_the_schemas_are_resources():
    async def scenario():
        async with Client(build_server()) as client:
            listed = await client.list_resources()
            read = {str(r.uri): await client.read_resource(str(r.uri)) for r in listed.resources}
            with pytest.raises(MCPError):
                await client.read_resource("vigie://schemas/../../etc/passwd")
            return listed, read

    listed, read = _run(scenario)
    assert [str(r.uri) for r in listed.resources] == [
        "vigie://schemas/assessment-1",
        "vigie://schemas/assessment-summary-1",
        "vigie://schemas/report-1",
    ]
    for uri, result in read.items():
        content = result.contents[0]
        assert content.mime_type == "application/schema+json"
        assert json.loads(content.text) == schemas.schema(uri.rsplit("/", 1)[1])


def test_the_server_sends_no_telemetry_and_says_who_it_is():
    server = build_server()
    assert server.middleware == []
    assert server.name == "vigie" and server.version and server.instructions


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_a_stdio_round_trip(folder, mode):
    """`vigie mcp` started as an MCP client starts it: a subprocess spoken to over stdio."""
    command = [sys.executable, "-m", "vigie", "mcp", "--allow-dir", str(folder)]

    async def scenario():
        params = StdioServerParameters(command=command[0], args=command[1:])
        with anyio.fail_after(120):
            async with Client(params, mode=mode) as client:
                listed = await client.list_tools()
                result = await client.call_tool("assess", {"path": "answers.csv"})
                explained = await client.call_tool(
                    "explain", {"id": "T1110.003", "path": "answers.csv"}
                )
                info = client.server_info
                return info, {t.name: t for t in listed.tools}, result, explained

    info, tools, result, explained = _run(scenario)
    assert info is None or info.name == "vigie"
    _check_result(tools, "assess", result)
    _check_result(tools, "explain", explained)
    assert result.structured_content["source"] == "answers.csv"
    assert explained.structured_content["parent"]["id"] == "T1110"
