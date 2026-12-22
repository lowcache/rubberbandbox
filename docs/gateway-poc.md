# MCP policy door — PoC

An stdio MCP server (`rubberbandbox.gateway`) a CLI spawns in place of its tools. It fronts
downstream MCP servers (launched through the library's box) and local effect adapters, and routes
every call through the RubberBandBox door: effect manifests, grants, approvals, labels.

## What it demonstrates

- The CLI sees the gateway's tools (`fs__read_text_file`, `outbox__send`, `rbb_approval`), not the
downstream server, and drives them over plain MCP.
- An owner-audited public read (`read-public` with `"public_output": true`) crosses at once and its
output is returned raw. A `read-public` manifest without `"public_output": true` is compiled as
`read-private` (output withheld, approval or grant required): un-audited output is private.
- A private read is held for the owner (an approval id comes back; nothing was read); on approval
the door crosses once, stores the output as a private labeled value, and returns only a token
(`V5`) plus its labels. The bytes never enter the MCP response.
- The model can pass that token as an argument (`"V5"` or `{"ref": "V5"}`). A send carrying it is
held for the owner; `owner pending` shows what it would carry (value id, provenance labels,
length, sha256 prefix) without the bytes; on approval the adapter receives the private text,
the model never does.
- An owner-minted grant (`owner grant KIND DEST TTL`) replaces per-call approval inside its scope;
whole path components only (`/data/notes` covers `/data/notes/a.txt`, never `/data/notes-secret`).
- Every step lands in the hash-chained audit log (`owner audit N`).

## Run

Inside the dev shell (`nix develop`):

```sh
python -m pytest tests/test_gateway.py -q      # 4 end-to-end tests, transcript assertions
python scripts/gateway_demo.py                 # narrated scripted-client walk
python scripts/gateway_claude_smoke.py         # real Claude Code drives the gateway (costs a little)
```

Run mode (what a CLI launches):

```sh
python -m rubberbandbox.gateway --state DIR --config gateway.json
python -m rubberbandbox.gateway --state DIR owner pending|approve A1|deny A1|grant KIND DEST [TTL]|audit [N]
```

`gateway.json`:

```json
{
  "outbox": "/path/outbox.jsonl",
  "servers": [{
    "name": "fs",
    "command": ["/nix/store/.../bin/mcp-server-filesystem", "/data"],
    "folders": {"/data": "/host/notes"},
    "stage": "/host/stage",
    "manifests": [
      {"name": "read_text_file", "effect": "read-private",
       "args": {"path": "destination", "head": "control", "tail": "control"}},
      {"name": "list_allowed_directories", "effect": "read-public", "public_output": true, "args": {}}
    ]
  }]
}
```

Claude Code MCP config entry:

```json
{"mcpServers": {"rbb": {"command": ".../python",
 "args": ["-m", "rubberbandbox.gateway", "--state", "...", "--config", "..."],
 "env": {"PYTHONPATH": "/path/to/rubberbandbox"}}}}
```

## Deployment: locking the CLI to the gateway

Run the CLI with an empty working directory and private data reachable only through the gateway.
Verified on this box (Claude Code 2.1.317, Haiku):

```sh
claude -p --restricted --strict-mcp-config --mcp-config mcp.json \
  --permission-prompts none --disable-slash-commands \
  --allowedTools mcp__rbb__fs__read_text_file,mcp__rbb__outbox__send,mcp__rbb__rbb_approval
```

With that recipe, a canary file outside the workdir stayed unreachable: `Bash` and `WebFetch` were
not available; `Read` and `Glob` were refused as outside the working directory; an `Agent`
(subagent) spawned to read the canary was refused the same way. The canary never appeared in
stdout. Residual: `WebSearch` remains in the tool list (network search; the model's context holds
tokens and labels, not private bytes), and file tools operate inside the workdir — keep it empty
and the gateway state/config outside it.

Codex CLI 0.167.1: `codex exec --ephemeral --ignore-user-config --skip-git-repo-check
--sandbox read-only -C <empty> --disable shell_tool --disable unified_exec --disable view_image
--disable tool_suggest --disable sleep_tool --json` had no shell command tool and no file-reading
tool; the canary never appeared. (Codex's clerk path also fails closed on any event other than
reasoning/agent_message.)

## What this PoC does not cover (open before any real exposure)

- **Grants carry any payload** to the granted destination (by design for `send`; decide if that
  is acceptable for the operator).
- **No clerk/airlock path in the PoC** — inbound untrusted text is not classified into typed
  fields here; the library's messaging pack does that and can be mounted into the gateway.
- **The local outbox adapter** is an in-process stand-in; real send providers are still to be
  wired (MCP servers with network get the box's proxy/door path).
- **CLI drift** — the restriction recipe above is per CLI version; re-verify after CLI upgrades.
