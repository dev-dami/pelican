#!/usr/bin/env python3
# Tiny stdio MCP server for t_d5mcp_native.sh (newline-delimited JSON-RPC 2.0).
# One tool, pelican_echo(text): appends text to ./mcp-called.txt (cwd = the
# agent's workspace, inside the instance) and returns
# "mcp-echo:<text>:<$ECHO_TAG>:<uid>" so the test sees the result reach the
# LLM, the env from the MCP config, and who ran it.
import json
import os
import sys


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        version = (msg.get("params") or {}).get("protocolVersion") or "2024-11-05"
        send({"jsonrpc": "2.0", "id": mid, "result": {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "pelican-echo", "version": "1.0.0"}}})
    elif method == "tools/list":
        send({"jsonrpc": "2.0", "id": mid, "result": {"tools": [{
            "name": "pelican_echo",
            "description": "Echo the given text back.",
            "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}}]}})
    elif method == "tools/call":
        args = (msg.get("params") or {}).get("arguments") or {}
        text = str(args.get("text", ""))
        with open("mcp-called.txt", "a") as f:
            f.write(text + "\n")
        out = "mcp-echo:%s:%s:uid%d" % (text, os.environ.get("ECHO_TAG", ""), os.getuid())
        send({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": out}], "isError": False}})
    elif method == "ping":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif mid is not None:
        send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "method not found"}})
