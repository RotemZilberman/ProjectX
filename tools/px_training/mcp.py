"""Read-only MCP stdio endpoint for the bundled label sorter exercise."""

import json
import re
import sqlite3
import sys
from contextlib import closing
from datetime import datetime

from . import fixture, memory


_VERSIONS = ("2025-11-25", "2025-06-18")
_MAX_LINE_BYTES = 16_384
_CUTOFF_PATTERN = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
_ID_PATTERN = r"[A-Z][A-Z0-9-]{0,47}"
_METHOD_PATTERN = r"[A-Za-z][A-Za-z0-9-]{0,47}(?:@[1-9][0-9]{0,2})?"
_QUERY_PATTERN = r"[ A-Za-z0-9-]{1,120}"
_AS_OF = {"type": "string", "pattern": f"^{_CUTOFF_PATTERN}$"}
_ID = {"type": "string", "pattern": f"^{_ID_PATTERN}$"}
_ANNOTATIONS = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False}
_UNAVAILABLE = {"status": "unavailable"}


def _tool(name, description, required, properties):
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "required": required,
            "properties": {**properties, "as_of": _AS_OF},
            "additionalProperties": False,
        },
        "annotations": _ANNOTATIONS,
    }


_TOOLS = {
    spec["name"]: spec for spec in (
        _tool("record_get", "Look up a bundled evidence record.", ["record_id"], {"record_id": _ID}),
        _tool("history_search", "Search bundled evidence records by words or IDs.", ["query"], {
            "query": {"type": "string", "pattern": f"^{_QUERY_PATTERN}$"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 8},
        }),
        _tool("method_get", "Look up a bundled method revision by ID or method name.", ["method_id"], {
            "method_id": {"type": "string", "pattern": f"^{_METHOD_PATTERN}$"},
            "revision": {"type": "integer", "minimum": 1, "maximum": 999},
        }),
        _tool("compare_get", "Compare the recorded results for bundled CASE-7.", ["case_id"], {"case_id": _ID}),
    )
}


class _RequestError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _invalid_params():
    return _RequestError(-32602, "Invalid params")


def _check_arguments(tool, arguments, cutoff):
    schema = _TOOLS[tool]["inputSchema"]
    if not isinstance(arguments, dict):
        raise _invalid_params()
    if arguments.keys() - schema["properties"].keys() or set(schema["required"]) - arguments.keys():
        raise _invalid_params()
    for key, value in arguments.items():
        field = schema["properties"][key]
        if field["type"] == "string":
            if not isinstance(value, str) or not re.fullmatch(field["pattern"], value):
                raise _invalid_params()
        elif type(value) is not int or not field["minimum"] <= value <= field["maximum"]:
            raise _invalid_params()
    as_of = arguments.get("as_of", cutoff)
    try:
        datetime.strptime(as_of, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise _invalid_params() from None
    if as_of > cutoff:
        raise _invalid_params()
    return as_of


def _method_get(db, arguments, as_of):
    method_id, _, inline_revision = arguments["method_id"].partition("@")
    revision = arguments.get("revision")
    if inline_revision:
        if revision is not None and revision != int(inline_revision):
            raise _invalid_params()
        revision = int(inline_revision)
    methods = memory.pack(db, as_of, max_bytes=16_000)["methods"]
    matches = [
        method for method in methods
        if method_id in (method["method"], method["id"].partition("@")[0])
    ]
    if not matches:
        return _UNAVAILABLE
    method = max(matches, key=lambda method: method["revision"])
    if revision is not None and revision != method["revision"]:
        base_id = method["id"].partition("@")[0]
        method = memory.lookup(db, f"{base_id}@{revision}", as_of)
    return {"status": "available", "method": method} if method is not None else _UNAVAILABLE


def _compare_get(db, case_id, as_of):
    if case_id != "CASE-7":
        return _UNAVAILABLE
    case = memory.lookup(db, "CASE-7", as_of)
    if case is None:
        return _UNAVAILABLE
    baseline = memory.lookup(db, "RUN-1", as_of)
    current = memory.lookup(db, "RUN-2", as_of)
    coverage = memory.lookup(db, "COV-2", as_of)
    matched = []
    if baseline and current:
        fields = ("case", "suite", "harness", "environment")
        matched = [field for field in fields if baseline[field] == current[field]]
    comparable = len(matched) == 4
    gaps = memory.pack(db, as_of, max_bytes=16_000)["known_gaps"]
    if baseline is None:
        gaps.append("Baseline result unavailable at cutoff")
    if current is None:
        gaps.append("Current result unavailable at cutoff")
    return {
        "status": "available" if comparable else "incomplete",
        "case": case,
        "baseline": baseline,
        "current": current,
        "matched_fields": matched,
        "comparable": comparable,
        "outcome_changed": baseline["outcome"] != current["outcome"] if comparable else None,
        "current_coverage": coverage,
        "known_gaps": gaps,
    }


def _tool_call(db, context, params):
    name = params.get("name")
    arguments = params.get("arguments", {})
    if not isinstance(name, str) or name not in _TOOLS or params.keys() - {"name", "arguments", "_meta"}:
        raise _invalid_params()
    as_of = _check_arguments(name, arguments, context["as_of"])
    if name == "record_get":
        record = memory.lookup(db, arguments["record_id"], as_of)
        data = {"status": "available", "record": record} if record is not None else _UNAVAILABLE
    elif name == "history_search":
        query = arguments["query"].strip()
        if not query:
            raise _invalid_params()
        limit = arguments.get("limit", 8)
        matches = memory.search(db, query, as_of, limit=limit + 1)
        data = {"records": matches[:limit], "truncated": len(matches) > limit}
    elif name == "method_get":
        data = _method_get(db, arguments, as_of)
    else:
        data = _compare_get(db, arguments["case_id"], as_of)
    return {
        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=True, sort_keys=True)}],
        "structuredContent": data,
    }


def _error(request_id, code, message):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _handle(request, db, context, state):
    if not isinstance(request, dict):
        return _error(None, -32600, "Invalid request")
    request_id = request.get("id")
    method = request.get("method")
    if request_id is not None and type(request_id) not in (str, int):
        return _error(None, -32600, "Invalid request")
    if request.get("jsonrpc") != "2.0" or not isinstance(method, str):
        return _error(request_id, -32600, "Invalid request")
    params = request.get("params", {})
    if "id" not in request:
        if method == "notifications/initialized" and state["negotiated"] and isinstance(params, dict):
            state["ready"] = True
        return None
    try:
        if not isinstance(params, dict):
            raise _invalid_params()
        if method == "initialize":
            if state["negotiated"] or not isinstance(params.get("protocolVersion"), str):
                raise _invalid_params()
            requested = params["protocolVersion"]
            version = requested if requested in _VERSIONS else _VERSIONS[0]
            result = {
                "protocolVersion": version,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "projectx-training", "version": "1.0.0"},
            }
            state["negotiated"] = True
        elif method == "ping":
            result = {}
        elif method not in ("tools/list", "tools/call"):
            raise _RequestError(-32601, "Method not found")
        elif not state["ready"]:
            raise _RequestError(-32000, "Server initialization is incomplete")
        elif method == "tools/list":
            if params.keys() - {"_meta"}:
                raise _invalid_params()
            result = {"tools": list(_TOOLS.values())}
        else:
            result = _tool_call(db, context, params)
    except _RequestError as error:
        return _error(request_id, error.code, str(error))
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def _unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON object property")
    return result


def _invalid_constant(_):
    raise ValueError("Nonstandard JSON numeric constant")


def serve(stdin=None, stdout=None):
    """Serve a newline-delimited JSON-RPC session over binary streams."""
    stdin = sys.stdin.buffer if stdin is None else stdin
    stdout = sys.stdout.buffer if stdout is None else stdout
    context = fixture.load_context()
    state = {"negotiated": False, "ready": False}
    with closing(sqlite3.connect(":memory:")) as db:
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA temp_store = MEMORY")
        memory.init(db)
        memory.ingest(db, context)
        db.execute("PRAGMA query_only = ON")
        while line := stdin.readline(_MAX_LINE_BYTES + 1):
            if len(line) > _MAX_LINE_BYTES:
                while line and not line.endswith(b"\n"):
                    line = stdin.readline(_MAX_LINE_BYTES + 1)
                reply = _error(None, -32600, "Request exceeds the line size limit")
            else:
                try:
                    request = json.loads(
                        line.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_invalid_constant
                    )
                except (ValueError, RecursionError):
                    reply = _error(None, -32700, "Parse error")
                else:
                    reply = _handle(request, db, context, state)
            if reply is not None:
                stdout.write(json.dumps(reply, ensure_ascii=True, separators=(",", ":")).encode("utf-8") + b"\n")
                stdout.flush()
