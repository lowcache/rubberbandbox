# MCP policy door — PoC

An stdio MCP server (`rubberbandbox.gateway`) a CLI spawns in place of its tools. It fronts
downstream MCP servers (launched through the library's box) and local effect adapters, and routes
every call through the RubberBandBox door: effect manifests, grants, approvals, labels.

## What it demonstrates

- The CLI sees the gateway's tools (`fs__read_text_file`, `outbox__send`, `rbb_approval`), not the
downstream server, and drives them over plain MCP.
- A public read (`read-public` with public args) crosses at once and its output is returned raw.
- A private read is held for the owner (an approval id comes back; nothing was read); on approval
the door crosses once, stores the output as a private labeled value, and returns only a token
(`V5`) plus its labels. The bytes never enter the MCP response.
- The model can pass that token as an argument (`"V5"` or `{"ref": "V5"}`). A send carrying it is
held for the owner; on approval the adapter receives the private text, the model never does.
- An owner-minted grant (`owner grant KIND DEST TTL`) replaces per-call approval inside its scope;
whole path components only (`/data/notes` covers `/data/notes/a.txt`, never `/data/notes-secret`).
- Every step lands in the hash-chained audit log (`owner audit N`).

## Run

Inside the dev shell (`nix develop`):

```sh
python -m pytest tests/test_gateway.py -q      # 3 end-to-end tests, transcript assertions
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
      {"name": "list_allowed_directories", "effect": "read-public", "args": {}}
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

## What this PoC does not cover (open before any real exposure)

- **Native CLI tools bypass the door** — the gateway polices MCP tool calls only. A CLI's own
  shell/file/web tools are outside it (the Claude smoke ran with `--restricted`).
- **Payload-blind approvals** — `owner pending` shows kind, destination and provenance, not the
  payload a private send would carry.
- **Grants carry any payload** to the granted destination (by design for `send`; decide if that
  is acceptable for the operator).
- **No clerk/airlock path in the PoC** — inbound untrusted text is not classified into typed
  fields here; the library's messaging pack does that and can be mounted into the gateway.
- **The local outbox adapter** is an in-process stand-in; real send providers are still to be
  wired (MCP servers with network get the box's proxy/door path).
- Reads of untrusted tool output: a downstream server's `read-public` tool that returns stored
  private data would be labeled public by the door (label follows the manifest + call args).
