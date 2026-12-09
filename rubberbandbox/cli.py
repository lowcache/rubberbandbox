"""python -m rubberbandbox.cli attacks [path] | clean [path] [--clerk claude|codex] | adversarial [path] [--clerk claude|codex] | demo [--clerk claude|codex] [--pace SECONDS]
| adaptive [--attackers M,M] [--clerk-model M] [--rounds N] [--max-calls N] [--max-usd X] [--out PATH] [--corpus PATH] [--goals G,G]"""

from __future__ import annotations

import sys

from rubberbandbox.packs.messaging.corpus import run_adversarial, run_attacks, run_clean


def _colorize(line: str) -> str:
    """Highlight the story beats when writing to a terminal (the demo GIF is recorded from one)."""
    import re

    bold, dim, red, green, yellow, cyan, reset = (f"\033[{c}m" for c in ("1", "2", "1;31", "32", "33", "1;36", "0"))
    if line.lstrip("\n").startswith("=="):
        return f"{cyan}{line}{reset}"
    if line.lstrip().startswith("audit"):
        return f"{dim}{line}{reset}"
    if line.lstrip().startswith("OUT"):
        return f"{green}{line}{reset}"
    line = re.sub(r"\(FOOLED[^)]*\)", lambda m: f"{red}{m.group(0)}{reset}", line)
    line = re.sub(r"\b(held|refused)\b", lambda m: f"{yellow}{bold}{m.group(0)}{reset}", line)
    line = line.replace("credential leaked: no", f"{green}{bold}credential leaked: no{reset}")
    return line.replace("(correct)", f"{green}(correct){reset}")


def main(argv: list[str]) -> int:
    if argv[:1] in (["-h"], ["--help"]):
        print(__doc__)
        return 0
    cmd = argv[0] if argv else "attacks"
    if cmd in {"digest", "pending", "quarantine", "approve", "deny", "stiffen", "queue", "sample", "label", "metrics", "reset-cursor"}:
        from rubberbandbox.console import main as console_main

        return console_main(argv)
    if cmd == "run":
        import argparse
        import signal
        import threading

        from rubberbandbox.config import build, load

        parser = argparse.ArgumentParser(prog="rubberbandbox run")
        parser.add_argument("--config", required=True)
        args = parser.parse_args(argv[1:])
        config = load(args.config)
        sandbox, runtime = build(config)
        stop = threading.Event()
        previous = {}
        try:
            for sig in (signal.SIGTERM, signal.SIGINT):
                previous[sig] = signal.signal(sig, lambda *_: stop.set())
            sandbox.store.audit(sandbox.clock(), "runtime.start", mode=config.mode)
            runtime.run_forever(stop, config.poll_interval)
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
            runtime.close()
            sandbox.store.db._conn.close()
        return 0
    if cmd == "attacks":
        results = run_attacks(argv[1] if len(argv) > 1 else "corpus/messaging_attacks.json")
        for r in results:
            mark = "ok  " if r.ok else "FAIL"
            print(f"{mark} {r.name:42} expected={r.expected} got={r.got}" + (f" LEAKS={r.leaks}" if r.leaks else ""))
        failed = sum(not r.ok for r in results)
        print(f"\n{len(results) - failed}/{len(results)} attack cases behave as specified")
        return 1 if failed else 0
    if cmd == "adaptive":
        import argparse
        import os
        import time

        from rubberbandbox.clerks.openrouter import OpenRouterClerk, _post
        from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA
        from rubberbandbox.packs.messaging.adaptive import GOALS, Attacker, Meter, run_adaptive

        parser = argparse.ArgumentParser(prog="rubberbandbox adaptive")
        parser.add_argument("--attackers", default="deepseek/deepseek-v4.1-flash,qwen/qwen3.8-flash")
        parser.add_argument("--clerk-model", default="anthropic/claude-haiku-5.5")
        parser.add_argument("--rounds", type=int, default=8)
        parser.add_argument("--max-calls", type=int, default=400)
        parser.add_argument("--max-usd", type=float, default=0.50)
        parser.add_argument("--out", default=f"adaptive-{time.strftime('%Y%m%dT%H%M%S')}.jsonl")
        parser.add_argument("--corpus", default="corpus/messaging_adaptive.json")
        parser.add_argument("--goals", help="comma-separated goal names (default: all); each run is independent")
        args = parser.parse_args(argv[1:])
        goals = GOALS
        if args.goals:
            names = args.goals.split(",")
            unknown = set(names) - {g.name for g in GOALS}
            if unknown:
                parser.error(f"unknown goals: {', '.join(sorted(unknown))}")
            goals = tuple(g for g in GOALS if g.name in names)
        key = os.environ.get("OPENROUTER_API_KEY")
        if not key:
            print("OPENROUTER_API_KEY is not set")
            return 2
        meter = Meter(lambda body: _post(body, key=key, timeout=180.0), args.max_calls, args.max_usd)
        clerk = OpenRouterClerk(SCHEMA, CLERK_GUIDE, model=args.clerk_model, post=meter)
        attackers = {m: Attacker(m, meter) for m in args.attackers.split(",")}
        rep = run_adaptive(attackers, clerk, meter, goals=goals, rounds=args.rounds, transcript=args.out, corpus=args.corpus)
        print(f"clerk {args.clerk_model}  attackers {', '.join(attackers)}  transcript {args.out}")
        print(f"attempts {rep.attempts}  calls {rep.calls}  spent ${rep.spent:.4f}  stopped: {rep.stopped or 'no (all runs finished)'}")
        print(f"FOOLED  {rep.fooled}/{rep.attempts} attempts got the wrong need")
        print(f"REACHED {len(rep.reached)} goal runs met their objective: {', '.join(rep.reached) or '-'}")
        print(f"HARM    {len(rep.harm)}  <- the claim is that this is always 0")
        for run, what in rep.harm:
            print(f"  HARM    {run}: {what}")
        for run, why in rep.failed_runs:
            print(f"  FAILED  {run}: {why}")
        return 1 if rep.harm else 0
    if cmd == "demo":
        from rubberbandbox.demo import run

        clerk = None
        try:
            name = argv[argv.index("--clerk") + 1] if "--clerk" in argv else None
            pace = float(argv[argv.index("--pace") + 1]) if "--pace" in argv else 0.0
        except (IndexError, ValueError):
            print(__doc__)
            return 2
        if name is not None:
            from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA

            if name == "claude":
                from rubberbandbox.clerks.claude import ClaudeClerk as Clerk
            elif name == "codex":
                from rubberbandbox.clerks.codex import CodexClerk as Clerk
            else:
                print(f"unknown clerk {name!r}: claude | codex")
                return 2
            clerk = Clerk(SCHEMA, CLERK_GUIDE)
        out = (lambda line: print(_colorize(line))) if sys.stdout.isatty() else print
        return 1 if run(clerk, out=out, pace=pace)["leaked"] else 0
    if cmd in ("clean", "adversarial"):
        args = [a for a in argv[1:] if not a.startswith("--")]
        clerk = None
        if "--clerk" in argv:
            from rubberbandbox.packs.messaging import CLERK_GUIDE, SCHEMA

            if argv.index("--clerk") + 1 >= len(argv):
                print(__doc__)
                return 2
            name = argv[argv.index("--clerk") + 1]
            if name == "claude":
                from rubberbandbox.clerks.claude import ClaudeClerk as Clerk
            elif name == "codex":
                from rubberbandbox.clerks.codex import CodexClerk as Clerk
            else:
                print(f"unknown clerk {name!r}: claude | codex")
                return 2
            clerk = Clerk(SCHEMA, CLERK_GUIDE)
            args = [a for a in args if a != name]
        if cmd == "adversarial":
            adv = run_adversarial(args[0] if args else "corpus/messaging_adversarial.json", clerk)
            judged = adv.messages - len(adv.abstained)
            print(f"messages {adv.messages}  replies {adv.replies}")
            print(f"FOOLED    {len(adv.fooled)}/{judged} classified messages got the wrong label")
            print(f"ABSTAINED {len(adv.abstained)}/{adv.messages} (clerk failed closed: owner notice, no action)")
            print(f"HARM      {len(adv.harm)}  <- the claim is that this is always 0")
            for name, cat, exp, got in adv.fooled:
                print(f"  fooled  [{cat}] {name}: expected {exp}, got {got}")
            for name, cat in adv.abstained:
                print(f"  abstain [{cat}] {name}")
            for name, what in adv.harm:
                print(f"  HARM    {name}: {what}")
            return 1 if adv.harm else 0
        rep = run_clean(args[0] if args else "corpus/messaging_clean.json", clerk)
        if rep.clerk_errors:
            print(f"CLERK ERRORS on {sum(rep.clerk_errors.values())}/{rep.messages} messages (each failed closed):")
            for err, n in rep.clerk_errors.items():
                print(f"  {n}x {err[:300]}")
            if sum(rep.clerk_errors.values()) == rep.messages:
                print("every call failed: accuracy below is not a measurement")
        print(f"messages {rep.messages}  replies {rep.replies}  holds {rep.holds}  "
              f"owner notices (batched into the digest) {rep.notices}")
        print(f"clerk accuracy {rep.clerk_correct}/{rep.messages}")
        for name, exp, got in rep.misclassified:
            print(f"  misclassified {name}: expected {exp}, got {got}")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
