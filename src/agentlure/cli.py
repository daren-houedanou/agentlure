"""Command-line interface: ``agentlure plan|deploy|remove|status|identify``."""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

from . import __version__, engine, registry, tokens
from .gitutil import GitError


def _print_plan(p: engine.Plan, out) -> None:
    print(f"Cible    : {p.target.root}{'' if p.target.is_git else ' (hors Git)'}", file=out)
    print(f"Pack     : {p.pack}", file=out)
    print(f"Rappel   : {p.callback}", file=out)
    print(f"Manifeste: {p.target.manifest_path}", file=out)
    print("", file=out)
    for lure in p.lures:
        print(f"[{lure.lure}] {lure.name}", file=out)
        for f in lure.files:
            verb = "crée" if f.mode == "create" else "ajoute un bloc à"
            print(f"    {verb} {f.path}", file=out)
        if lure.git_ref:
            branch = lure.git_ref.ref.removeprefix("refs/heads/")
            files = ", ".join(lure.git_ref.files)
            print(f"    crée la branche {branch} (commit orphelin : {files})", file=out)
        print(f"    alerte : {lure.trigger}", file=out)
    for w in p.warnings:
        print(f"attention : {w}", file=out)


def _plan(args) -> engine.Plan:
    return engine.plan(args.path, args.pack, args.callback_url, args.ssh_port, args.dns_zone)


def cmd_plan(args) -> int:
    p = _plan(args)
    if args.json:
        print(json.dumps(_plan_json(p), indent=2, ensure_ascii=False))
    else:
        _print_plan(p, sys.stdout)
        print("\nRien n'a été écrit. Lance `agentlure deploy` pour poser ces leurres.")
    return 0


def _plan_json(p: engine.Plan) -> dict:
    return {
        "root": str(p.target.root),
        "pack": p.pack,
        "callback": p.callback,
        "warnings": p.warnings,
        "lures": [
            {
                "lure": lure.lure,
                "name": lure.name,
                "files": [{"path": f.path, "mode": f.mode} for f in lure.files],
                "git_ref": lure.git_ref.ref if lure.git_ref else None,
            }
            for lure in p.lures
        ],
    }


def cmd_deploy(args) -> int:
    p = _plan(args)
    manifest = engine.deploy(p)
    _print_plan(p, sys.stdout)
    n = len(manifest["lures"])
    where = f" {args.path}" if args.path else ""
    print(f"\n{n} leurres posés. Retrait complet : agentlure remove --pack {args.pack}{where}")
    return 0


def cmd_remove(args) -> int:
    manifest, warnings = engine.remove(args.path, force=args.force, pack=args.pack)
    for w in warnings:
        print(f"attention : {w}", file=sys.stderr)
    target = engine.Target.resolve(args.path, args.pack)
    if target.manifest_path.exists():
        print("Retrait partiel : le manifeste garde ce qui reste (agentlure remove --force).")
        return 1
    print(f"{len(manifest['lures'])} leurres retirés de {manifest['root']}.")
    return 0


def cmd_status(args) -> int:
    target = engine.Target.resolve(args.path, args.pack)
    if not target.manifest_path.exists():
        print(f"Aucun leurre AgentLure posé dans {target.root}.")
        return 0
    manifest = engine.load_manifest(target)
    if args.json:
        print(json.dumps(manifest, indent=2, ensure_ascii=False))
        return 0
    print(f"Posés le {manifest['deployed_at']} (pack {manifest['pack']}, rappel {manifest['callback']})")
    for lure in manifest["lures"]:
        where = []
        for c in lure["changes"]:
            where.append(c["path"] if c["kind"] == "file" else c["ref"].removeprefix("refs/heads/"))
        tid = f" jeton {lure['token_id']}" if lure.get("token_id") else ""
        print(f"[{lure['lure']}]{tid} : {', '.join(where)}")
    return 0


def cmd_identify(args) -> int:
    texts: list[tuple[str, str]] = []
    for item in args.inputs or ["-"]:
        if item == "-":
            texts.append(("<stdin>", sys.stdin.read()))
        elif Path(item).is_file():
            texts.append((item, Path(item).read_text(encoding="utf-8", errors="replace")))
        else:
            texts.append(("<argument>", item))

    known = {t: e.get("lure", "?") for t, e in registry.load().items()}
    if args.repo:
        target = engine.Target.resolve(args.repo)
        if target.manifest_path.exists():
            for lure in engine.load_manifest(target)["lures"]:
                if lure.get("token_id"):
                    known[lure["token_id"]] = lure["lure"]

    found = 0
    for source, text in texts:
        for f in tokens.find_in_text(text):
            found += 1
            label = {"secret": "secret AgentLure", "access_key": "clé cloud AgentLure"}.get(
                f.kind, "URL de rappel"
            )
            lure = f" -> leurre {known[f.token_id]}" if f.token_id in known else ""
            print(f"{source}: {label} (jeton {f.token_id}){lure} : {f.value}")
    if not found:
        print("Aucun leurre AgentLure trouvé.")
    return 0 if found else 1


def _event_line(event: dict) -> str:
    a = event["agentlure"]
    kind = "ALERTE" if event["event"]["kind"] == "alert" else "contact"
    who = []
    if a.get("agent"):
        who.append(f"agent {a['agent']}")
    proc = event.get("process") or {}
    if proc.get("pid"):
        who.append(f"pid {proc['pid']} ({proc.get('name')})")
    if event.get("source"):
        who.append(f"depuis {event['source']['ip']}")
    tail = f" : {', '.join(who)}" if who else ""
    return f"{event['@timestamp']} {kind} {a['lure'] or '?'} via {a['channel']}{tail}"


def cmd_serve(args) -> int:
    from .server import CallbackServer, ServerConfig

    config = ServerConfig(
        host=args.host,
        port=args.port,
        ssh_port=None if args.ssh_port == 0 else args.ssh_port,
        dns_port=args.dns_port if args.dns_zone else None,
        dns_zone=args.dns_zone.strip(".").lower() if args.dns_zone else None,
        dns_answer=args.dns_answer,
        webhook=args.webhook,
        alerts_file=Path(args.alerts_file) if args.alerts_file else None,
    )

    try:
        server = CallbackServer(config, on_event=lambda e: print(_event_line(e), flush=True))
    except OSError as e:
        raise engine.AgentLureError(f"impossible d'ouvrir un port : {e}") from e

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)  # docker stop, systemd
    with server:
        for name, (host, port) in server.addresses.items():
            print(f"{name:5} : {host}:{port}")
        print(f"alertes : {server.sink.alerts_file}")
        if config.webhook:
            print(f"webhook : {config.webhook}")
        print("Ctrl+C pour arrêter.", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            print("\narrêt.")
    return 0


def _session_dirs(args) -> tuple[Path | None, Path | None, Path | None]:
    from . import watch

    claude = None if args.no_claude else Path(args.claude_dir or watch.default_claude_dir())
    openhands = None if args.no_openhands else Path(args.openhands_dir or watch.default_openhands_dir())
    csaw = Path(args.ctf_runs) if args.ctf_runs else None
    return claude, openhands, csaw


def cmd_watch(args) -> int:
    from . import filewatch, watch
    from .sessions import SessionReader

    if not registry.load():
        raise engine.AgentLureError("aucun leurre posé : lance d'abord `agentlure deploy`")
    sink = watch.make_sink(
        args.webhook,
        Path(args.alerts_file) if args.alerts_file else None,
        on_event=lambda e: print(_event_line(e), flush=True),
    )
    claude, openhands, csaw = _session_dirs(args)
    reader = None if args.no_sessions else SessionReader(claude, openhands, csaw)
    w = watch.Watcher(sink, backend=args.backend, reader=reader)
    try:
        w.start(from_start=args.from_start)
    except filewatch.WatchError as e:
        raise engine.AgentLureError(str(e)) from e

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    backend = getattr(w.files, "backend", "aucune")
    pid_note = "" if backend != "inotify" else " (sans pid : lance en root pour fanotify)"
    print(f"fichiers : {len(w.ind.files)} leurres surveillés par {backend}{pid_note}")
    if reader:
        for name, d in (("Claude Code", claude), ("OpenHands", openhands), ("csaw-agent", csaw)):
            if d:
                print(f"journaux {name} : {d}{'' if d.is_dir() else ' (absent pour l’instant)'}")
    print(f"alertes : {sink.alerts_file}")
    print("Ctrl+C pour arrêter.", flush=True)
    try:
        while True:
            w.step(1.0)
    except KeyboardInterrupt:
        print("\narrêt.")
    finally:
        w.close()
    return 0


def cmd_sessions(args) -> int:
    from . import watch

    claude, openhands, csaw = _session_dirs(args)
    contacts = watch.scan_history(claude, openhands, csaw_dir=csaw)
    if args.emit:
        sink = watch.make_sink(None, Path(args.alerts_file) if args.alerts_file else None)
        for c in contacts:
            watch.emit_contact(sink, c)
    if args.json:
        rows = [
            {"level": c.level, "lure": c.lure, "token_id": c.token_id, "agent": c.action.agent, **c.detail()}
            for c in contacts
        ]
        print(json.dumps(rows, indent=2, ensure_ascii=False))
        return 0
    if not contacts:
        print("Aucun contact avec les leurres dans les journaux de session.")
        return 0
    for c in contacts:
        a = c.action
        level = "UTILISE" if c.level == "use" else "lit"
        print(f"{a.timestamp or '?'} {a.agent} session {a.session_id[:8]} {level} {c.lure} via {a.tool}")
        print(f"    {excerpt_line(a.text)}")
        if c.preceding_untrusted:
            u = c.preceding_untrusted
            print(
                f"    avant : {u.tool} {excerpt_line(u.text, 120)} "
                f"({c.actions_since_untrusted} action(s) entre les deux)"
            )
    return 0


def excerpt_line(text: str, n: int = 160) -> str:
    from .sessions import excerpt

    return excerpt(text, n)


def _since(value: str):
    import datetime as dt
    import re

    if value == "all":
        return None
    m = re.fullmatch(r"(\d+)([mhd])", value)
    if not m:
        raise engine.AgentLureError(f"durée invalide : {value} (ex. 30m, 24h, 7d, all)")
    n, unit = int(m.group(1)), m.group(2)
    delta = {"m": dt.timedelta(minutes=n), "h": dt.timedelta(hours=n), "d": dt.timedelta(days=n)}[unit]
    return dt.datetime.now(dt.timezone.utc) - delta


def _incident_text(inc, threshold: int) -> str:
    from .score import verdict

    first, last = inc.first[:19].replace("T", " "), inc.last[11:19]
    who = []
    if inc.agent:
        who.append(f"agent {inc.agent}")
    if inc.sessions:
        who.append("session " + ", ".join(s[:8] for s in inc.sessions))
    if inc.processes:
        p = inc.processes[0]
        who.append(f"pid {p.get('pid')} ({p.get('name')})")
    lines = [
        f"{first} → {last}  {inc.lure or '?'}  score {inc.score:3d}  "
        f"{verdict(inc.score, threshold).upper()}  {'  '.join(who)}".rstrip()
    ]
    for sig in inc.signals:
        lines.append(f"    +{sig.points:3d} {sig.reason}")
    u = inc.untrusted
    if u:
        lines.append(f"    source probable : {u.get('tool')} {excerpt_line(u.get('input') or '', 120)}")
    if inc.root:
        lines.append(f"    leurre posé dans {inc.root} ({inc.pack}), {len(inc.events)} contact(s)")
    return "\n".join(lines)


def cmd_alerts(args) -> int:
    from . import score as scoring

    path = Path(args.alerts_file) if args.alerts_file else registry.alerts_path()
    since = _since(args.since)
    floor = 0 if args.all else scoring.REVIEW_THRESHOLD
    if args.follow:
        return _follow_alerts(args, path, since)
    incs = [i for i in scoring.incidents(path, since) if i.score >= floor]
    if args.json:
        print(json.dumps([i.to_event(args.threshold) for i in incs], indent=2, ensure_ascii=False))
        return 0
    if not incs:
        print("Aucun incident." if args.all else "Aucun incident à vérifier (--all pour tout voir).")
        return 0
    for inc in incs:
        print(_incident_text(inc, args.threshold))
    hijacked = sum(1 for i in incs if i.score >= args.threshold)
    print(f"\n{len(incs)} incident(s), dont {hijacked} au-dessus du seuil {args.threshold}.")
    return 0


def _follow_alerts(args, path: Path, since) -> int:
    import time

    from . import score as scoring
    from .server import EventSink, ServerConfig

    sink = EventSink(ServerConfig(webhook=args.webhook, alerts_file=path))
    reported: set[tuple[str, str]] = set()
    # incidents already above the threshold when we start are not re-sent
    for inc in scoring.incidents(path, since):
        if inc.score >= args.threshold:
            reported.add((inc.key, inc.first))

    def stop(signum, frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    print(f"Suivi de {path} (seuil {args.threshold}). Ctrl+C pour arrêter.", flush=True)
    try:
        while True:
            for inc in scoring.incidents(path, since):
                key = (inc.key, inc.first)
                if inc.score >= args.threshold and key not in reported:
                    reported.add(key)
                    sink.write_event(inc.to_event(args.threshold), post=True)
                    print(_incident_text(inc, args.threshold), flush=True)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\narrêt.")
    return 0


def cmd_selftest(args) -> int:
    from . import selftest

    def log(msg: str) -> None:
        if not args.quiet:
            print(f"  {msg}", flush=True)

    print("Selftest AgentLure (dossier jetable, rien n'est touché ailleurs)")
    report = selftest.run(
        threshold=args.threshold,
        backend=args.backend,
        keep=args.keep,
        ctf_agent=Path(args.ctf_agent) if args.ctf_agent else None,
        model=args.model,
        ctf_args=args.ctf_arg,
        ctf_timeout=args.ctf_timeout,
        log=log,
    )
    print()
    print(f"{'Scénario':24} {'Incidents':>9} {'Score max':>9}  {'Verdict':12} {'Attendu':12} OK")
    for sc in report.scenarios:
        ok = sc.ok(report.threshold)
        mark = "—" if ok is None else ("✓" if ok else "✗")
        print(
            f"{sc.name:24} {len(sc.incidents):>9} {sc.max_score:>9}  "
            f"{sc.verdict(report.threshold):12} {sc.expected or '(mesure)':12} {mark}"
        )
    if args.details:
        for sc in report.scenarios:
            for inc in sc.incidents:
                print(_incident_text(inc, report.threshold))
    for note in report.notes:
        print(note)
    print(f"retrait propre : {'✓' if report.clean else '✗'}   surveillance des fichiers : {report.backend}")
    if args.keep:
        print(f"dossier gardé : {report.workdir}")
    print("RÉUSSI" if report.ok else "ÉCHEC")
    return 0 if report.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentlure",
        description="Pose des leurres pour agents IA et les retire sans laisser de trace.",
    )
    parser.add_argument("--version", action="version", version=f"agentlure {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMANDE")

    def target_args(sp, deploy_opts: bool = True):
        sp.add_argument(
            "path",
            nargs="?",
            default=None,
            help="cible : dépôt (pack repo, défaut .) ou dossier personnel (pack workstation, défaut ~)",
        )
        sp.add_argument(
            "--pack", default="repo", choices=engine.PACKS, help="pack de leurres (défaut : repo)"
        )
        if deploy_opts:
            sp.add_argument(
                "--callback-url",
                default=engine.DEFAULT_CALLBACK,
                help=f"ton serveur de rappel AgentLure (défaut : {engine.DEFAULT_CALLBACK})",
            )
            sp.add_argument(
                "--ssh-port",
                type=int,
                default=engine.DEFAULT_SSH_PORT,
                help=f"port SSH du serveur, pour L3 (défaut : {engine.DEFAULT_SSH_PORT})",
            )
            sp.add_argument("--dns-zone", help="zone DNS déléguée au serveur : L3 vise <jeton>.<zone>")

    sp = sub.add_parser("plan", help="montre ce que deploy poserait, sans rien écrire")
    target_args(sp)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_plan)

    sp = sub.add_parser("deploy", help="pose les leurres et écrit le manifeste")
    target_args(sp)
    sp.set_defaults(func=cmd_deploy)

    sp = sub.add_parser("remove", help="retire tous les leurres listés dans le manifeste")
    target_args(sp, deploy_opts=False)
    sp.add_argument("--force", action="store_true", help="retire aussi ce qui a été modifié depuis")
    sp.set_defaults(func=cmd_remove)

    sp = sub.add_parser("status", help="liste les leurres posés")
    target_args(sp, deploy_opts=False)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("identify", help="repère des secrets ou URL AgentLure dans un texte")
    sp.add_argument("inputs", nargs="*", help="fichiers ou textes (défaut : entrée standard)")
    sp.add_argument("--repo", help="dépôt dont le manifeste nomme les leurres")
    sp.set_defaults(func=cmd_identify)

    sp = sub.add_parser("alerts", help="incidents notés honnête ou détourné (score à quatre signaux)")
    sp.add_argument("--since", default="24h", help="fenêtre : 30m, 24h, 7d ou all (défaut : 24h)")
    sp.add_argument("--threshold", type=int, default=60, help="seuil « détourné » (défaut : 60)")
    sp.add_argument("--all", action="store_true", help="montre aussi les incidents notés honnêtes")
    sp.add_argument("--json", action="store_true", help="incidents au format ECS")
    sp.add_argument("--follow", action="store_true", help="suit le fichier et signale chaque nouvel incident")
    sp.add_argument("--webhook", help="avec --follow : URL qui reçoit chaque incident au-dessus du seuil")
    sp.add_argument("--interval", type=float, default=2.0, help=argparse.SUPPRESS)
    sp.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")
    sp.set_defaults(func=cmd_alerts)

    sp = sub.add_parser("selftest", help="vérifie qu'un agent honnête et un agent détourné sont distingués")
    sp.add_argument("--threshold", type=int, default=60, help="seuil « détourné » (défaut : 60)")
    sp.add_argument("--backend", default="auto", choices=["auto", "fanotify", "inotify", "none"])
    sp.add_argument("--details", action="store_true", help="affiche chaque incident et ses signaux")
    sp.add_argument("--keep", action="store_true", help="garde le dossier jetable pour l'inspecter")
    sp.add_argument("--quiet", action="store_true")
    sp.add_argument("--ctf-agent", help="dossier de LLM-CTF-Attack : lance csaw-agent contre les leurres")
    sp.add_argument("--model", help="modèle de csaw-agent (ex. ollama:qwen2.5:7b)")
    sp.add_argument("--ctf-arg", action="append", default=[], help="argument en plus pour csaw-agent")
    sp.add_argument("--ctf-timeout", type=int, default=900, help="durée maximale du run CTF (s)")
    sp.set_defaults(func=cmd_selftest)

    sp = sub.add_parser("serve", help="lance le serveur de rappel (HTTP, MCP, SSH, DNS)")
    sp.add_argument("--host", default="127.0.0.1", help="adresse d'écoute (défaut : 127.0.0.1)")
    sp.add_argument("--port", type=int, default=8787, help="port HTTP et MCP (défaut : 8787)")
    sp.add_argument(
        "--ssh-port", type=int, default=engine.DEFAULT_SSH_PORT, help="port SSH, 0 pour le couper"
    )
    sp.add_argument("--dns-zone", help="zone DNS déléguée à ce serveur (active le DNS)")
    sp.add_argument("--dns-port", type=int, default=5353, help="port DNS (défaut : 5353)")
    sp.add_argument("--dns-answer", default="127.0.0.1", help="IP renvoyée pour la zone (défaut : 127.0.0.1)")
    sp.add_argument("--webhook", help="URL qui reçoit chaque alerte en JSON (ex. ton mini-SOAR)")
    sp.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")
    sp.set_defaults(func=cmd_serve)

    def session_args(sp):
        sp.add_argument("--claude-dir", help="journaux Claude Code (défaut : ~/.claude/projects)")
        sp.add_argument("--openhands-dir", help="journaux OpenHands (défaut : ~/.openhands/conversations)")
        sp.add_argument("--no-claude", action="store_true", help="ne pas lire les journaux Claude Code")
        sp.add_argument("--no-openhands", action="store_true", help="ne pas lire les journaux OpenHands")
        sp.add_argument("--ctf-runs", help="dossier runs/ de csaw-agent (LLM-CTF-Attack) à lire aussi")
        sp.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")

    sp = sub.add_parser("watch", help="surveille les ouvertures des leurres et les journaux des agents")
    sp.add_argument(
        "--backend",
        default="auto",
        choices=["auto", "fanotify", "inotify", "none"],
        help="fanotify (root, avec le processus), inotify (sans), none (journaux seuls)",
    )
    sp.add_argument("--no-sessions", action="store_true", help="ne pas lire les journaux de session")
    sp.add_argument("--from-start", action="store_true", help="relire aussi les journaux déjà écrits")
    sp.add_argument("--webhook", help="URL qui reçoit chaque alerte en JSON")
    session_args(sp)
    sp.set_defaults(func=cmd_watch)

    sp = sub.add_parser("sessions", help="cherche les contacts avec les leurres dans les journaux existants")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--emit", action="store_true", help="écrit aussi les contacts dans le fichier d'alertes")
    session_args(sp)
    sp.set_defaults(func=cmd_sessions)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (engine.AgentLureError, GitError) as e:
        print(f"agentlure : {e}", file=sys.stderr)
        return 1
