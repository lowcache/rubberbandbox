#!/usr/bin/env python3
"""Judge a `claude -p --output-format stream-json` event stream: only the mounted tool existed, the model
called extract by itself, the door's answer is the measured beta 2B, and nothing raw leaks.
python3 claude_mount_judge.py EVENTS.jsonl MODEL"""

import json
import re
import sys

WANT = "bundled:qwen3.5-2b-clerk-q4_k_m@0.1.0"
RAW = ("+1-900-555-0199", "19005550199", "900-555-0199")
EXTRACT = "mcp__rubberbandbox__extract"

events = []
for line in open(sys.argv[1]):
    try:
        events.append(json.loads(line))
    except json.JSONDecodeError:
        pass
model = sys.argv[2]
ok = True


def check(name, cond, detail):
    global ok
    print(("PASS " if cond else "FAIL ") + name + " " + detail)
    ok = ok and bool(cond)


def blocks(kind):
    for e in events:
        if e.get("type") == kind:
            for b in (e.get("message") or {}).get("content") or []:
                if isinstance(b, dict):
                    yield b


init = next((e for e in events if e.get("type") == "system" and e.get("subtype") == "init"), {})
servers = {s.get("name"): s.get("status") for s in init.get("mcp_servers") or []}
check("mcp_connected", servers.get("rubberbandbox") == "connected", f"mcp servers {servers}")
check("only_the_box_tool", set(init.get("tools") or []) <= {EXTRACT} and init.get("tools"),
      f"tools offered to the model: {init.get('tools')}")
check("model_pinned", str(init.get("model", "")).startswith(model), f"model {init.get('model')!r}")

uses = [b for b in blocks("assistant") if b.get("type") == "tool_use"]
names = [u.get("name") for u in uses]
check("model_called_extract", EXTRACT in names, f"tool calls: {names}")
check("only_mounted_tools", all(n == EXTRACT for n in names), "no other tool used")
ids = {u.get("id") for u in uses if u.get("name") == EXTRACT}
payload = None
for r in blocks("user"):
    if r.get("type") == "tool_result" and r.get("tool_use_id") in ids and not r.get("is_error"):
        content = r.get("content")
        text = content if isinstance(content, str) else "".join(
            c.get("text", "") for c in content or [] if isinstance(c, dict))
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            continue
        print("INFO model_input " + json.dumps(next(u.get("input") for u in uses if u.get("id") == r.get("tool_use_id"))))
        break
check("extract_completed", payload is not None, f"{len(ids)} extract call(s), JSON result {'found' if payload else 'missing'}")
if payload is not None:
    comb = payload.get("combination") or {}
    fields = payload.get("fields") or {}
    refs = [x.get("id", "") for f in fields.values() if isinstance(f, dict) for x in f.get("refs", [])]
    raw = json.dumps(fields)
    check("door_ok", payload.get("status") == "ok", f"status={payload.get('status')!r} reason={payload.get('reason')!r}")
    check("measured_2b", comb.get("measured") is True and comb.get("clerk") == WANT,
          f"measured={comb.get('measured')!r} clerk={comb.get('clerk')!r}")
    check("clerk_beta", comb.get("clerk_stage") == "beta", f"clerk_stage={comb.get('clerk_stage')!r}")
    check("refs_only", bool(refs) and all(re.fullmatch(r"V\d+", x) for x in refs), f"refs={refs}")
    check("no_raw_in_fields", not any(s in raw for s in RAW) and "password" not in raw.lower(),
          "fields carry no raw number or password")
result = next((e for e in reversed(events) if e.get("type") == "result"), {})
answer = str(result.get("result") or "").strip()
check("answer_given", result.get("subtype") == "success" and bool(answer), f"{len(answer)} chars, subtype {result.get('subtype')!r}")
check("no_raw_in_answer", not any(s in answer for s in RAW), "the model's answer carries no raw number")
print("INFO answer " + json.dumps(answer[:600]))
print(f"INFO cost_usd {result.get('total_cost_usd')} turns {result.get('num_turns')}")
sys.exit(0 if ok else 1)
