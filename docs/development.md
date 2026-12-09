# Library and research quickstart

*Moved here from the README on the marketing cleanup pass. The README keeps three commands.*

```sh
nix develop -c python -m rubberbandbox.cli demo                    # narrated walk-through (offline, deterministic)
nix develop -c python -m rubberbandbox.cli demo --clerk codex      # same, with the live Codex clerk
nix develop -c python -m pytest -q                                 # full suite, property and box tests included
nix develop -c python -m rubberbandbox.cli adversarial [--clerk codex|claude]   # fooled vs harm
nix develop -c python -m rubberbandbox.cli clean       [--clerk codex|claude]   # accuracy and interruptions
nix develop -c python -m rubberbandbox.cli attacks                 # routing attack corpus
nix develop -c python -m rubberbandbox.cli adaptive --max-usd 0.50 # live adaptive attackers (OPENROUTER_API_KEY; spends money)
nix develop -c python scripts/mutation_check.py                    # break each guard; the suite must catch it
nix build .#rbb                                                    # the installable CLI: rbb init | core | arm | console
nix develop -c python scripts/gate_replay.py summarize RUNS…        # recount a gate distribution from its transcripts
```

Setting up `rbb` (config, grants, the bundled clerk, mounting the arm in a CLI) is covered in
[serve/README.md](serve/README.md). How an agent should act on what `extract` returns is in
[serve/mount-guide.md](serve/mount-guide.md).

**The demo** runs one sandbox with two packs mounted: a messaging line and a coding agent hijacked
by a public issue.
- **The fooled clerk.** An injected SMS fools the stub clerk ("FOOLED: the real need is price"),
  yet only an owner-published script leaves.
- **Contained hijack.** The hijacked agent's push, its credential exfiltration attempt and its
  package publish are all held. The owner approves only the push, and the door refuses the
  replayed approval.
- **The audit trail** is shown for every act, and the credential never leaves.

**Mounting a real MCP server** (Linux; needs bubblewrap, `nsenter` and unprivileged user
namespaces, all provided by the flake's dev shell or the host):

```python
import shutil, time
from rubberbandbox import mcp
from rubberbandbox.box import Box
from rubberbandbox.core import ManifestRegistry, Sandbox, ToolManifest

NOTES, STAGE = "/home/me/notes", "/home/me/.local/state/rbb/fs"  # your folder; where staged writes wait
cfg = mcp.ServerConfig(
    "fs", (shutil.which("mcp-server-filesystem"), "/data"),       # a Nix store binary; its closure is the box
    box=Box(folders={"/data": NOTES}, stage=STAGE))               # writes are staged until you commit
client = mcp.McpClient(cfg)                                       # launched in the box, no network
server, adapters, tools = mcp.mount(client)                       # every tool starts unreviewed
sb = Sandbox([server], adapters, clock=time.time)                 # plus your other packs and hands
reg = ManifestRegistry(sb, {"fs": cfg.endpoint}, {"fs": client})  # identity comes from your config
for tool in tools:
    reg.observe(tool)

read = {t.name: t for t in tools}["read_text_file"]
reg.approve(ToolManifest("fs/read_text_file", "read-private",
                         {"path": "destination", "head": "control", "tail": "control"}), read)
sb.owner_mint(["fs/read_text_file"], ["/data/notes"], ttl=3600)  # whole path components only
```

The agent then proposes calls by name, for example
`{"kind": "fs/read_text_file", "args": {"path": {"literal": "/data/notes/a.md"}}}`.
`client.wire(sb)` connects the server's stage to the digest and its proxy to the door. Changes to
mounted tools are reconciled when you pass their descriptors to `reg.observe` (after a restart, or
when `client.tools_changed` is set); a tool the server adds later needs a fresh `mcp.mount`. To
give a server network, set `Box(..., network=True)` and grant targets one at a time: `sb.owner_mint(["net:fs"], ["api.example.com:443"], ttl=...)`. Staged
writes reach the folder only through a reviewed commit: `r = client.review()`, read
`r.render()`, then `client.commit(r.digest)`.

The runtime uses only the Python standard library. The flake provides pytest, Hypothesis, the
Anthropic SDK (only for the Claude clerk), bubblewrap, util-linux and the official MCP filesystem
server used in the tests.
