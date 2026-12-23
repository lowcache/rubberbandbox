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
the model never does. `rbb_approval` withholds a private destination (returns `destination_ref`).
Repeated identical literals reuse their value id, so repeated held calls collapse to one approval.
- An owner-minted grant (`owner grant KIND DEST TTL`) replaces per-call approval inside its scope;
whole path components only (`/data/notes` covers `/data/notes/a.txt`, never `/data/notes-secret`).
- **Inbound clerk/airlock:** an optional `inbound` mount runs the messaging pack or the triage
pack: records from a source (`jsonl`, `eml`, `thunderbird`, `imap`) are untrusted events, the
clerk turns text into typed case-file fields (`need`/`requested_action`/refs, or mail
`label`/`urls`) which are validated and stored; messaging replies are fixed owner-published
scripts through the public lane; unauthenticated or malformed records produce nothing or are
quarantined (notice). `owner cases N` shows typed fields, the `rbb_cases` MCP tool gives the CLI
the same typed fields and reference tokens (never raw text or span strings), `owner notices N`
and `owner digest N` show owner notices/digests (quarantines, clerk failures, phishing); digest
entries include the `carries:` preview. A crash mid-receive quarantines the in-flight record on
restart. `jsonl` sources force `authenticated: false` unless the source sets
`trust_authenticated: true`; parsed mail (`channel: mail`) is mapped to `email` for the messaging
pack (classified/noticed, never auto-replied without an envelope route).
- **Real send adapter:** `outbox` accepts a jsonl sink or `{"kind": "smtp", ...}` (SMTP submission,
secrets by env-var name only); `email:` destinations are stripped for messaging-pack replies and
`Auto-Submitted: auto-replied` is set for `.reply` kinds; the door authorizes before the adapter.
- **MCP clients are wired to its sandbox:** the box's proxy gate (network MCP servers) and stage
notices are connected. Servers signalling `tools/list_changed` are reconciled live: existing
tools are re-observed (loosening reverts to conservative semantics), new tools are mounted
conservatively and unlisted (audited `tool.new` + notice) until a pre-declared config manifest
auto-approves them or the owner queues `owner manifest KIND EFFECT [ARG=ROLE ...]`; dropped
tools are tombstoned, invalidated and delisted. `tools.listChanged` is advertised and
notifications are emitted under the serve lock.
- **Inbound worker:** one dedicated worker polls inbound sources. Clerk extraction runs off the
MCP request lock; only prepare/finalize touch sandbox state, so a slow clerk never stalls MCP
requests. Start-up quarantines interrupted `processing` records.
- Every step lands in the hash-chained audit log (`owner audit N`).

## Run

Inside the dev shell (`nix develop`):

```sh
python -m pytest tests/test_gateway*.py -q     # 32 gateway tests (e2e, worker, network, sources, smtp, dynamic)
python scripts/gateway_demo.py                 # narrated scripted-client walk
python scripts/gateway_claude_smoke.py         # real Claude Code drives the gateway (costs a little)
```

Run mode (what a CLI launches):

```sh
python -m rubberbandbox.gateway --state DIR --config gateway.json
python -m rubberbandbox.gateway --state DIR owner pending|approve A1|deny A1|grant KIND DEST [TTL]|manifest KIND EFFECT [ARG=ROLE ...]|audit [N]|cases [N]|digest [N]|notices [N]
```

`gateway.json`:

```json
{
  "outbox": {"kind": "smtp", "host": "smtp.example.net", "port": 587, "starttls": true,
             "from": "owner@example.com", "username_env": "SMTP_USER", "password_env": "SMTP_PASS"},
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

`outbox` may be a jsonl path string, `{"kind": "jsonl", "path": ...}`, or `{"kind": "smtp",
"host", "port", "from", optional "starttls", "subject", "username_env", "password_env"}`.

Inbound (optional):

```json
{
  "inbound": {
    "pack": "messaging",
    "sources": [{"kind": "jsonl", "name": "inbox", "path": "/path/inbox.jsonl"},
                {"kind": "eml", "name": "mail", "path": "/path/mail", "authserv_id": "mx.example.test", "include_body": true}],
    "outbox": "/path/inbound-outbox.jsonl",
    "clerk": "stub",
    "budget": {"per_sender": 5, "sender_window": 3600, "per_day": 100}
  },
  "lane": {"jitter": [120, 300], "slot_grace": 600},
  "digest": {"interval": 3600, "per_cluster": 3}
}
```

`pack` is `messaging` (channels `sms`/`email`; replies need an outbox adapter unless the top-level
outbox provides one) or `triage` (mail triage; notices only). `inbound.outbox` may be a path or an
outbox config object (jsonl or smtp). Source kinds: `jsonl` (a JSON
`InboundEvent` per line: `channel`, `authenticated`, `origin`, `delivery_id`, `text`,
`received_at`; optional `trust_authenticated: true` to accept fixture claims), `eml` (directory of `.eml`, needs `authserv_id`), `thunderbird` (mbox path,
`authserv_id`, optional `backfill`), `imap` (`host`, `port`, `user`, `authserv_id`, exactly one of
`password_env`/`password_file`, optional `mailbox`, `backfill`). `clerk` is `stub`, `codex`,
`claude` or `openrouter` (optional `model`). The clerk budget defaults are shown but always
effective.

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
  --allowedTools mcp__rbb__fs__read_text_file,mcp__rbb__outbox__send,mcp__rbb__rbb_approval,mcp__rbb__rbb_cases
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

## Grant semantics (decided)

A grant is destination-scoped: an active grant for `outbox/send` to one address carries **any**
payload to that address, matching the library decision (`docs/decisions.md`: "grant (any
payload)"). The owner who wants per-content approval does not grant `send`; the door then holds
each send with a `carries:` preview. Publish/spend/delete still require trusted payloads.

## What this PoC does not cover (open before any real exposure)

- **Messaging-pack email has no reply route.** The gateway maps parsed mail (`channel: mail`) to
`email` so it is classified and noticed, but `EmailChannel.route` requires `envelope_from`
(absent from `mail.parse`), so parsed mail is never auto-replied by the messaging pack; the triage
pack remains the read-only mail path.
- **A jsonl source that sets `trust_authenticated: true` trusts the fixture's claims** (default
is forced false). Real providers should use `eml`/`thunderbird`/`imap`, where `mail.parse`
applies the topmost `Authentication-Results` rule keyed by `authserv_id`.
- **Network MCP test scope:** the end-to-end gateway test proves the boxed proxy gate
(refusal before a `net:<server>` grant, audited CONNECT after both tool and net grants); it does
not test public-internet DNS/TLS destinations.
- **The outbox jsonl sink** remains the default stand-in; SMTP is real (error paths tested), but
provider-specific APIs and bounce delivery handling are not implemented.
- **CLI drift** — the restriction recipe above is per CLI version; re-verify after CLI upgrades.
