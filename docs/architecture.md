# Architecture

*Moved here from the README on the marketing cleanup pass. The README keeps a 4-bullet summary.*

**One door, one invariant.** Every egress crosses one door: send, fetch, push, publish, a tool
call, a network connection. The door checks the invariant itself on every crossing, independently
of the routing logic, and again at dispatch with a fresh clock:

| Path | Allowed when |
|---|---|
| `approval` | the owner approved exactly this egress, argument names included; single use |
| `grant` | the kind is grantable and an active, owner-minted, expiring grant covers kind + destination (an absolute path grant covers whole path components below it); publishes need a trusted payload; every kind but `read-public` needs trusted control args |
| `lane` | a lane-eligible kind and an unused, unexpired receipt for exactly this egress, within its slot; the payload is non-empty and owner-published, no control args |
| `public_read` | a read-only kind whose destination, payload and control args are all public |

Anything else fails closed: held for the owner, refused, or (for an unknown kind or a proposal
that cannot be bound) dropped and audited. Public-lane refusals are silent. What
a tool returns is stored and labelled: public only for a public read that sent nothing private,
since a server can echo back what it was sent. Outputs are not fed back to the agent yet.

**A small society.**

| Role | What it is |
|---|---|
| **Clerk** | A quarantined model with no tools and no memory. It turns raw content into typed fields. |
| **Hands** | The agent. It sees only tokens and frozen tool manifests, never data or live tool descriptions, and acts by reference. |
| **Bones** | Deterministic policy. It routes each proposal to an authorization path, and the door re-checks it last. |
| **Immune system** | An anomaly tripwire (not built; v2). |

The clerk's output must fit a schema of enums and typed references: no free text crosses the
airlock. Clerk failures of any kind become owner notices, never actions.

## Effect manifests

The irreducible input is one classification per tool; everything the door enforces derives
from it.
- **Effect class** (one of seven): `read-public`, `read-private`, `write-staged`, `send`,
  `publish`, `spend`, `delete`. Spend and delete are approval-only.
- **Argument roles:** each argument is a `destination`, `payload` or `control`. A tool with more
  than one destination argument, or a list of destinations, can never be granted: it needs
  approval per call (a `read-public` tool whose arguments are all public can still take
  `public_read`).
- **Unknown tools** are an irreversible send of every argument, approved per call; on a boxed
  server they cannot be called at all until the owner approves a manifest. MCP annotations
  (`readOnlyHint` and friends) are never trusted; they only set how loose a manifest may be
  without an explicit owner override.

A pack is now declarations: manifests, one adapter per channel (route validation for the public
lane lives there), and a rule table. The core still knows no workflow, and packs import only
`rubberbandbox.core`.

## Frozen manifests and drift

Approved manifests are frozen and versioned in the store. Only security-relevant fields are
hashed: argument names and schemas, the required set, annotations, and the server's endpoint
(its whole owner-configured launch, never what the server says about itself). Description prose
is not hashed, and the agent never sees it. Each tool descriptor passed to `reg.observe` is diffed
against the last **owner-approved** version, never an auto-accepted one:

| Change | Outcome |
|---|---|
| New argument | the tool stays usable with the arguments you approved; calls using the new one are refused |
| Loosening (type widened, enum grown, bound dropped, annotation flipped toward unsafe, steering argument removed or made optional, endpoint changed) | the tool reverts to approval per call (blocked outright on a boxed server); its grants, held approvals, lane receipts and scheduled sends are cancelled |
| Neutral or tightening | accepted for use and audited; a new frozen version is stored only when the owner approves |

Change notices go to the batched digest, never as interrupts, with a per-server change count.

## MCP servers in a box

Every MCP call is egress to the server's operator. The client is stdlib JSON-RPC over stdio; it
refuses the server's requests for sampling, elicitation and roots, caps message size, and fails
closed on garbage, timeouts and unknown protocol versions.

**The box is an allowlist, never a denylist.** A local server runs under bubblewrap with every
namespace unshared. Inside exists only:
- the server binary's Nix runtime closure, read-only (a command outside the store does not start);
- read-only paths the owner names one by one (no top-level directories, no wholesale `/etc`);
- owner folders as overlays: writes land in a stage until the owner reviews and commits them;
- owner-listed unix sockets, bound in directly: whatever serves them must enforce its own controls;
- a minimal `/dev`, `/proc` and private `/tmp`, and only the environment the owner sets (plus the
  proxy variables when network is on, which the owner cannot override).

**Paths are checked in the box's own view.** On a boxed server, destination arguments are paths
(a bones check refuses a path-like argument filed under another role unless the owner overrides
it). The door canonicalises each one through
`/proc/<pid>/root` one component at a time, never letting the OS follow a link (absolute targets
restart at the box root, `..` stops there, 40 links at most). The canonical path is what the
grant check sees, what the approval screen shows and what the server receives. If it resolves
differently at dispatch than at approval, the call goes back to the owner as a new call. On a
boxed server, a tool with no approved manifest cannot be called at all.

**No blind commit.** `client.review()` lists every staged change: writes with a unified diff
against the host file (or a size and hash for binary and large content), deletes, replaced
directories, and links that will never be copied out. Its digest covers the staged content and
the host content it would replace, including the whole tree of any host directory it removes
(file modes are applied but not reviewed). `commit(digest)`
stops the server, recomputes the review, and refuses if either side changed since it was
reviewed. Each new stage state is posted to the batched digest. Commit never writes through a
link: host folders are opened without following links at any depth.

## Network through the door

A server gets network only if the owner enables it, has approved at least one of its tools, and
every approved tool was reviewed under the server's current launch (or a wider one); and then
only through the door. Its network namespace has loopback and nothing else. Before the server starts, the door places a CONNECT
proxy listener inside that namespace and points the server's proxy variables at it.
- **One grant per target.** Each connection is egress `net:<server>` to an exact `host:port`.
  Without a grant it is refused and noted in the digest.
- **DNS happens door-side, after the grant.** A name that resolves to loopback, private or
  otherwise non-global space (IPv4-mapped and NAT64 forms included) is refused; only an IP literal
  the owner granted may be private. The door connects to exactly the address it checked.
  A lookup has a 5 s deadline; past it the CONNECT is refused and its connection slot freed.
  Each server has 4 resolvers, so stalled lookups stay bounded; IP literals need none.
- **Live tunnels are cut** when their authorization lapses: grant ended or expired, cluster
  stiffened, or the server reconfigured. Before every forwarded chunk the tunnel checks for a
  revocation and for its grant's expiry time; the full authorization check reruns at least every half
  second, and at once after either.
- **A changed launch is a new operator.** Any change to command, arguments, env, working
  directory, folders, read-only paths, sockets or the network flag, applied with
  `reg.configure(server, endpoint)`, ends that server's grants and network route at once. Only a
  narrower box keeps them, and losing network always closes the route.

## Map of the tree

```
rubberbandbox/core/      labels · store · casefile (airlock) · grants · invariant · public_lane · approvals
                         door · sandbox (wiring, routing, composition) · types
                         manifest (effect classes) · workflow (manifest packs, channels, rules)
                         registry (frozen manifests, diff, bones, binding, path and network checks)
rubberbandbox/mcp.py     stdio MCP client, adapter, mount
rubberbandbox/box.py     allowlist launcher, path canonicaliser, staged writes
rubberbandbox/proxy.py   the door's CONNECT proxy
rubberbandbox/runtime.py shadow-mode daemon · config.py · console.py (owner console) · mail.py (.eml, Thunderbird, IMAP)
rubberbandbox/packs/     messaging/ (incl. adaptive attacker harness) · coding/ · triage/
rubberbandbox/clerks/    claude.py · codex.py · openrouter.py · llamacpp.py · jsonschema.py
rubberbandbox/serve/     rbb: core · arm (MCP) · door · state (encrypted event log) · versions + manifest.json
corpus/                  attacks (32) · clean (40) · adversarial (60) · adaptive regressions (18) · mail_triage (12 .eml)
                         clerk_gold.json (owner labels) · adaptive_gate_116.sha256 (the pinned gate)
scripts/                 clerk_data · clerk_pairs (training pairs) · gate_replay(_local) · adaptive_run6 · run6_probe
training/                QLoRA recipe · GGUF build · rows as trained · logs (weights in ignored models/)
tests/                   unit, corpus, property, composition, manifests, registry, MCP, box, proxy, runtime, mail,
                         serve, clerk training
```
