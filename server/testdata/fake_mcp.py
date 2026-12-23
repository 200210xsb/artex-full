#!/usr/bin/env python3
"""最小 stdio MCP server：只处理 initialize 和 tools/list，用来验证真实子进程生命周期。"""
import json, sys, os

def send(obj):
    sys.stdout.write(json.dumps(obj) + "\n")
    sys.stdout.flush()

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except Exception:
        continue
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        send({"jsonrpc":"2.0","id":mid,"result":{
            "protocolVersion":"2024-11-05",
            "capabilities":{"tools":{}},
            "serverInfo":{"name":"fake","version":"0.0.1"}}})
    elif method == "tools/list":
        send({"jsonrpc":"2.0","id":mid,"result":{"tools":[]}})
    elif method == "notifications/initialized":
        pass
    elif method is not None:
        send({"jsonrpc":"2.0","id":mid,"result":{}})
