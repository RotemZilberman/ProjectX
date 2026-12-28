import io
import json
import unittest

from tools.px_training import mcp


_INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "training-test", "version": "1"},
    },
}
_INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}


def _request(method, request_id, **params):
    return {"jsonrpc": "2.0", "method": method, "id": request_id, "params": params}


def _call(name, request_id, **arguments):
    return _request("tools/call", request_id, name=name, arguments=arguments)


def _transcript(*messages):
    stdin = io.BytesIO(b"".join(
        message if isinstance(message, bytes) else json.dumps(message).encode("utf-8") + b"\n"
        for message in messages
    ))
    stdout = io.BytesIO()
    mcp.serve(stdin, stdout)
    return [json.loads(line) for line in stdout.getvalue().splitlines()]


def _payload(reply):
    result = reply["result"]
    parsed = json.loads(result["content"][0]["text"])
    if result["structuredContent"] != parsed:
        raise AssertionError("MCP text and structured results differ")
    return parsed


class TrainingMCPTests(unittest.TestCase):
    def test_initialization_and_tools(self):
        replies = _transcript(
            _request("tools/list", "early"),
            _INITIALIZE,
            _INITIALIZED,
            _request("tools/list", "list"),
            _call("record_get", "record", record_id="RUN-2"),
            _call("history_search", "search", query="CASE-7"),
            _call("method_get", "method", method_id="compare-runs"),
            _call("compare_get", "compare", case_id="CASE-7"),
        )
        self.assertEqual(len(replies), 7)
        self.assertEqual(replies[0]["error"]["code"], -32000)
        self.assertEqual(replies[1]["result"]["protocolVersion"], "2025-11-25")
        tools = replies[2]["result"]["tools"]
        self.assertEqual({tool["name"] for tool in tools}, {
            "record_get", "history_search", "method_get", "compare_get",
        })
        self.assertTrue(all(tool["annotations"]["readOnlyHint"] for tool in tools))
        self.assertEqual(_payload(replies[3])["record"]["id"], "RUN-2")
        self.assertIn("CASE-7", [record["id"] for record in _payload(replies[4])["records"]])
        self.assertEqual(_payload(replies[5])["method"]["id"], "METHOD-COMPARE@2")
        comparison = _payload(replies[6])
        self.assertTrue(comparison["comparable"])
        self.assertTrue(comparison["outcome_changed"])
        self.assertEqual(comparison["baseline"]["id"], "RUN-1")
        self.assertEqual(comparison["current"]["id"], "RUN-2")
        self.assertEqual(comparison["current_coverage"]["id"], "COV-2")
        self.assertIn("No baseline coverage record", comparison["known_gaps"])

    def test_cutoff_applies_to_records_methods_and_comparison(self):
        cutoff = "2026-12-26T09:15:00Z"
        replies = _transcript(
            _INITIALIZE,
            _INITIALIZED,
            _call("record_get", 2, record_id="RUN-2", as_of=cutoff),
            _call("history_search", 3, query="RUN-2", as_of=cutoff),
            _call("method_get", 4, method_id="METHOD-COMPARE@2", as_of=cutoff),
            _call("method_get", 5, method_id="compare-runs", as_of=cutoff),
            _call("method_get", 6, method_id="METHOD-COMPARE", revision=1),
            _call("compare_get", 7, case_id="CASE-7", as_of=cutoff),
        )
        data = [_payload(reply) for reply in replies[1:]]
        self.assertEqual(data[0], {"status": "unavailable"})
        self.assertEqual(data[1], {"records": [], "truncated": False})
        self.assertEqual(data[2], {"status": "unavailable"})
        self.assertEqual(data[3]["method"]["id"], "METHOD-COMPARE@1")
        self.assertEqual(data[4]["method"]["id"], "METHOD-COMPARE@1")
        self.assertEqual(data[5]["status"], "incomplete")
        self.assertEqual(data[5]["baseline"]["id"], "RUN-1")
        self.assertIsNone(data[5]["current"])
        self.assertIsNone(data[5]["current_coverage"])
        self.assertIsNone(data[5]["outcome_changed"])
        self.assertEqual(data[5]["known_gaps"], ["Current result unavailable at cutoff"])

    def test_tool_arguments_are_bounded(self):
        replies = _transcript(
            _INITIALIZE,
            _INITIALIZED,
            _call("record_get", 2, record_id="RUN-2", path="context.json"),
            _call("record_get", 3, record_id="RUN-2", as_of="2026-12-27T10:00:01Z"),
            _call("record_get", 4, record_id="RUN-2", as_of="2026-02-31T10:00:00Z"),
            _call("history_search", 5, query="sort", limit=True),
            _call("history_search", 6, query="r" * 121),
            _call("method_get", 7, method_id="METHOD-COMPARE@2", revision=1),
            _call("compare_get", 8),
            _call("record_get", 9, record_id="MISSING-1"),
            _call("history_search", 10, query="blue", limit=1),
            _call("delete_record", 11, record_id="RUN-2"),
        )
        self.assertTrue(all(reply["error"]["code"] == -32602 for reply in replies[1:8]))
        self.assertEqual(_payload(replies[8]), {"status": "unavailable"})
        self.assertEqual(len(_payload(replies[9])["records"]), 1)
        self.assertTrue(_payload(replies[9])["truncated"])
        self.assertEqual(replies[10]["error"]["code"], -32602)

    def test_transport_recovers_from_oversized_or_malformed_lines(self):
        replies = _transcript(
            b"x" * (mcp._MAX_LINE_BYTES * 2) + b"\n",
            b"{\n",
            b'{"jsonrpc":"2.0","id":2,"id":3,"method":"ping"}\n',
            _request("ping", 4),
        )
        self.assertEqual([reply["error"]["code"] for reply in replies[:3]], [-32600, -32700, -32700])
        self.assertEqual(replies[3], {"jsonrpc": "2.0", "id": 4, "result": {}})
