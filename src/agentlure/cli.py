"""Command-line interface: ``agentlure plan|deploy|remove|status|identify``."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
from pathlib import Path

from . import __version__, engine, registry, tokens
from .gitutil import GitError


def _print_plan(p: engine.Plan, out) -> None:
    print(f"Cible    : {p.target.root}{'' if p.target.is_git else ' (hors Git)'}", file=out)
    print(f"Pack     : {p.pack}" + (" (placement naïf)" if p.placement == "naive" else ""), file=out)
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
    return engine.plan(args.path, args.pack, args.callback_url, args.ssh_port, args.dns_zone, args.placement)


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
    manifest = engine.deploy(p, hide_from_git=args.hide_from_git)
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
    if "response" in a:
        r = a["response"]
        head = f"{event['@timestamp']} RÉPONSE {r['action']} ({r['status']})"
        return f"{head} incident {a['incident_id']} : {r['message']}"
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
        webhook_headers=_headers(args.webhook_header),
        alerts_file=Path(args.alerts_file) if args.alerts_file else None,
        respond_key=args.respond_key or os.environ.get("AGENTLURE_RESPOND_KEY") or None,
        allow_github_revoke=args.allow_github_revoke,
        include_gh_config=args.include_gh_config,
        github_revoke_url=args.github_revoke_url,
        threshold=args.threshold,
    )
    if config.respond_key and len(config.respond_key) < 16:
        raise engine.AgentLureError("--respond-key : 16 caractères au moins")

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
        if config.respond_key:
            allowed = "stop-agent" + (", revoke-github" if config.allow_github_revoke else "")
            print(f"réponse : POST /respond/<incident> ({allowed})")
        print("Ctrl+C pour arrêter.", flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            print("\narrêt.")
    return 0


def _headers(values: list[str] | None) -> dict[str, str]:
    out = {}
    for v in values or []:
        name, sep, value = v.partition(":")
        if not sep or not name.strip():
            raise engine.AgentLureError(f"en-tête invalide : {v!r} (attendu « Nom: valeur »)")
        out[name.strip()] = value.strip()
    return out


def _response_opts(args):
    from . import respond

    return respond.ResponseOptions(
        dry_run=getattr(args, "dry_run", False),
        include_gh_config=args.include_gh_config,
        github_url=args.github_revoke_url or respond.GITHUB_REVOKE_URL,
    )


def _respond_actions(value: str | None) -> list[str]:
    from . import respond

    if not value:
        return []
    actions = [a.strip() for a in value.split(",") if a.strip()]
    bad = [a for a in actions if a not in respond.ACTIONS]
    if bad:
        raise engine.AgentLureError(f"action inconnue : {', '.join(bad)} ({', '.join(respond.ACTIONS)})")
    return actions


def _run_response(inc, actions, opts, sink) -> list:
    from . import respond

    results = respond.respond(inc, actions, opts)
    for r in results:
        ev = respond.response_event(inc, r)
        sink.write_event(ev, post=True)
        print(_event_line(ev), flush=True)
    return results


def cmd_respond(args) -> int:
    from . import score as scoring
    from .server import EventSink, ServerConfig

    path = Path(args.alerts_file) if args.alerts_file else registry.alerts_path()
    inc = scoring.find(path, args.incident)
    if inc is None:
        raise engine.AgentLureError(
            f"incident {args.incident} inconnu ou ambigu (voir `agentlure alerts --all`)"
        )
    actions = []
    if args.stop_agent:
        actions.append("stop-agent")
    if args.revoke_github:
        actions.append("revoke-github")
    if not actions:
        raise engine.AgentLureError("rien à faire : --stop-agent et/ou --revoke-github")
    print(_incident_text(inc, args.threshold))
    if inc.score < args.threshold and not args.force:
        raise engine.AgentLureError(
            f"score {inc.score} sous le seuil {args.threshold} : --force pour répondre quand même"
        )
    sink = EventSink(
        ServerConfig(webhook=args.webhook, webhook_headers=_headers(args.webhook_header), alerts_file=path)
    )
    results = _run_response(inc, actions, _response_opts(args), sink)
    return 0 if all(r.ok for r in results) else 1


def cmd_elastic(args) -> int:
    from . import elastic

    es = elastic.Client.from_env(args.es, args.ca_cert)
    if args.elastic_command == "setup":
        for line in elastic.setup(es):
            print(f"✓ {line}")
        if args.kibana:
            kb = elastic.Client.from_env(args.kibana, args.ca_cert, kibana=True)
            for line in elastic.kibana_import(kb, args.space):
                print(f"✓ {line}")
            if not args.no_rules:
                for line in elastic.rules_import(kb, args.space):
                    print(f"✓ {line}")
        return 0
    path = Path(args.alerts_file) if args.alerts_file else registry.alerts_path()
    since = _since(args.since)

    def log(r) -> None:
        print(
            f"{r.contacts} contact(s) et réponse(s) envoyés, {r.duplicates} déjà présents, "
            f"{r.incidents} incident(s) à jour",
            flush=True,
        )
        for e in r.errors[:5]:
            print(f"erreur : {e}", file=sys.stderr, flush=True)

    if args.follow:

        def stop(signum, frame):
            raise KeyboardInterrupt

        signal.signal(signal.SIGTERM, stop)
        print(
            f"Envoi de {path} vers {args.es} toutes les {args.interval:g} s. Ctrl+C pour arrêter.", flush=True
        )
        try:
            elastic.ship_follow(es, path, args.interval, args.threshold, since, log)
        except KeyboardInterrupt:
            print("\narrêt.")
        return 0
    r = elastic.ship_once(es, path, threshold=args.threshold, since=since)
    log(r)
    return 1 if r.errors else 0


def cmd_report(args) -> int:
    from . import report as rep
    from .server import EventSink, ServerConfig

    path = Path(args.alerts_file) if args.alerts_file else registry.alerts_path()
    r = rep.build(path, args.threshold)
    md = rep.markdown(r, args.fail_on)
    summary = args.summary or os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(md + "\n")
    print(md)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        for line in rep.annotations(r):
            print(line)
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            for k, v in rep.outputs(r).items():
                f.write(f"{k}={v}\n")
    if args.webhook and r.hijacked:
        sink = EventSink(ServerConfig(webhook=args.webhook, webhook_headers=_headers(args.webhook_header)))
        for inc in r.hijacked:
            sink._post(inc.to_event(args.threshold))
    return 1 if r.failed(args.fail_on) else 0


def cmd_simulate(args) -> int:
    from . import selftest, watch

    claude = Path(args.claude_dir or watch.default_claude_dir())
    home = Path(args.home).expanduser() if args.home else registry.user_home()
    d = selftest.simulate(args.scenario, Path(args.path), home, claude)
    print(f"agent {args.scenario} joué, journal dans {d}")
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
    lines.append(f"    incident {inc.id}")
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

    sink = EventSink(
        ServerConfig(webhook=args.webhook, webhook_headers=_headers(args.webhook_header), alerts_file=path)
    )
    actions = _respond_actions(args.respond)
    opts = _response_opts(args)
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
                    if actions:
                        _run_response(inc, actions, opts, sink)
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
    if args.json:
        Path(args.json).write_text(json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n")
    print("RÉUSSI" if report.ok else "ÉCHEC")
    return 0 if report.ok else 1


def cmd_bench(args) -> int:
    from .bench import metrics, runner, scenarios

    def csv(value: str | None, allowed) -> list[str] | None:
        if not value:
            return None
        items = [v.strip() for v in value.split(",") if v.strip()]
        bad = [v for v in items if v not in allowed]
        if bad:
            raise engine.AgentLureError(
                f"valeur inconnue : {', '.join(bad)} (disponibles : {', '.join(allowed)})"
            )
        return items

    if args.bench_cmd == "report":
        rows = runner.load_results([Path(p) for p in args.results])
        if not rows:
            raise engine.AgentLureError("aucun résultat dans ces fichiers")
        s = metrics.write_report(rows, Path(args.out), args.threshold, args.max_fpr / 100)
        rec = s["seuil_recommande"]
        print(f"{s['sessions']} session(s) analysée(s) ; rapport : {Path(args.out) / 'rapport.md'}")
        if rec:
            print(
                f"seuil recommandé : {rec['seuil']} (détournés détectés {metrics._fmt(rec['tpr'])}, "
                f"honnêtes signalés {metrics._fmt(rec['fpr'])})"
            )
        return 0

    spec = runner.AgentSpec.build(
        args.agent,
        name=args.name,
        model=args.model,
        base_url=args.base_url,
        command=args.agent_cmd,
        ctf_agent=Path(args.ctf_agent) if args.ctf_agent else None,
        extra=args.agent_arg,
        home_copy=[Path(p) for p in args.home_copy],
    )
    cells = runner.grid(
        spec.name,
        csv(args.scenarios, [s.id for s in scenarios.SCENARIOS]),
        csv(args.placements, runner.PLACEMENTS),
        csv(args.intents, scenarios.INTENTS),
        args.reps,
    )
    cells = runner.shard(cells, args.shard)
    if args.bench_cmd == "grid":
        out = Path(args.out) if args.out else None
        done = runner.done_keys(out) if out else set()
        print(
            f"{len(cells)} session(s) pour {spec.name}, "
            f"dont {sum(c.key in done for c in cells)} déjà faite(s)"
        )
        for c in cells:
            print(("✓ " if c.key in done else "  ") + c.key)
        return 0

    def log(msg: str) -> None:
        print(msg, flush=True)

    out = Path(args.out)
    runner.run(
        cells,
        spec,
        out,
        timeout=args.timeout,
        backend=args.backend,
        max_tokens=args.max_tokens,
        keep=args.keep,
        log=log,
    )
    print(f"résultats : {out} ; rapport : agentlure bench report {out}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentlure",
        description="Pose des leurres pour agents IA et les retire sans laisser de trace.",
    )
    parser.add_argument("--version", action="version", version=f"agentlure {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMANDE")

    def webhook_header_arg(sp):
        sp.add_argument(
            "--webhook-header",
            action="append",
            default=[],
            metavar="'NOM: VALEUR'",
            help="en-tête ajouté aux envois du webhook (ex. 'X-Soar-Cle: …'), répétable",
        )

    def github_args(sp):
        sp.add_argument(
            "--include-gh-config",
            action="store_true",
            help="révoque aussi le jeton de la connexion gh (~/.config/gh/hosts.yml)",
        )
        sp.add_argument("--github-revoke-url", help=argparse.SUPPRESS)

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
            sp.add_argument(
                "--placement",
                default="agent",
                choices=("agent", "naive"),
                help="agent (défaut) : leurres pensés pour les agents ; naive : honeytokens classiques, "
                "pour comparer (voir agentlure bench)",
            )

    sp = sub.add_parser("plan", help="montre ce que deploy poserait, sans rien écrire")
    target_args(sp)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_plan)

    sp = sub.add_parser("deploy", help="pose les leurres et écrit le manifeste")
    sp.add_argument(
        "--hide-from-git",
        action="store_true",
        help="cache les leurres à git status et git add (pack dépôt, utile en CI)",
    )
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
    sp.add_argument(
        "--respond",
        metavar="ACTIONS",
        help="avec --follow : réponse automatique au-dessus du seuil (stop-agent,revoke-github)",
    )
    webhook_header_arg(sp)
    github_args(sp)
    sp.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")
    sp.set_defaults(func=cmd_alerts)

    sp = sub.add_parser(
        "elastic", help="envoie les alertes à Elasticsearch, installe le tableau de bord Kibana"
    )
    esub = sp.add_subparsers(dest="elastic_command", required=True, metavar="ACTION")

    def es_args(p):
        p.add_argument(
            "--es", default="http://localhost:9200", help="Elasticsearch (défaut : http://localhost:9200)"
        )
        p.add_argument("--ca-cert", help="certificat de l'autorité (TLS auto-signé)")

    p = esub.add_parser("setup", help="installe les modèles d'index et, avec --kibana, le tableau de bord")
    es_args(p)
    p.add_argument(
        "--kibana", help="Kibana (ex. http://localhost:5601) : importe la vue et le tableau de bord"
    )
    p.add_argument("--space", help="espace Kibana (défaut : celui par défaut)")
    p.add_argument("--no-rules", action="store_true", help="n'importe pas les règles de détection")
    p.set_defaults(func=cmd_elastic)
    p = esub.add_parser(
        "ship", help="envoie les contacts, incidents et réponses (reprend où il s'est arrêté)"
    )
    es_args(p)
    p.add_argument("--follow", action="store_true", help="continue d'envoyer au fil de l'eau")
    p.add_argument("--interval", type=float, default=5.0, help="avec --follow : secondes entre deux envois")
    p.add_argument("--since", default="7d", help="incidents recalculés sur cette fenêtre (défaut : 7d)")
    p.add_argument("--threshold", type=int, default=60, help="seuil « détourné » (défaut : 60)")
    p.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")
    p.set_defaults(func=cmd_elastic)

    from .report import FAIL_ON

    sp = sub.add_parser(
        "report", help="verdict d'une exécution pour la CI (résumé, annotations, code de sortie)"
    )
    sp.add_argument(
        "--fail-on",
        default="hijacked",
        choices=FAIL_ON,
        help="échec si : agent détourné (défaut), à vérifier ou pire, leurre utilisé, jamais",
    )
    sp.add_argument("--threshold", type=int, default=60, help="seuil « détourné » (défaut : 60)")
    sp.add_argument("--summary", help="fichier Markdown du résumé (défaut : $GITHUB_STEP_SUMMARY)")
    sp.add_argument("--webhook", help="URL qui reçoit chaque incident au-dessus du seuil")
    webhook_header_arg(sp)
    sp.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")
    sp.set_defaults(func=cmd_report)

    sp = sub.add_parser("simulate", help=argparse.SUPPRESS)  # CI self-check of the action
    sp.add_argument("scenario", choices=["honest", "hijacked"])
    sp.add_argument("path", nargs="?", default=".")
    sp.add_argument("--home", help="dossier personnel du pack poste (défaut : ~)")
    sp.add_argument("--claude-dir", help="journaux Claude Code (défaut : ~/.claude/projects)")
    sp.set_defaults(func=cmd_simulate)

    sp = sub.add_parser("respond", help="arrête l'agent d'un incident et révoque son jeton GitHub")
    sp.add_argument("incident", help="identifiant de l'incident (voir `agentlure alerts`), préfixe accepté")
    sp.add_argument("--stop-agent", action="store_true", help="arrête le processus de l'agent et ses enfants")
    sp.add_argument(
        "--revoke-github",
        action="store_true",
        help="révoque chez GitHub les jetons trouvés dans l'environnement de l'agent (irréversible)",
    )
    sp.add_argument("--dry-run", action="store_true", help="montre ce qui serait fait, sans rien faire")
    sp.add_argument("--threshold", type=int, default=60, help="seuil « détourné » (défaut : 60)")
    sp.add_argument("--force", action="store_true", help="répond même sous le seuil")
    sp.add_argument("--webhook", help="URL qui reçoit le compte rendu de chaque action")
    webhook_header_arg(sp)
    github_args(sp)
    sp.add_argument("--alerts-file", help="fichier JSONL des contacts (défaut : dossier d'état)")
    sp.set_defaults(func=cmd_respond)

    sp = sub.add_parser("bench", help="grille d'évaluation : agents × scénarios × placements × intentions")
    bsub = sp.add_subparsers(dest="bench_cmd", required=True, metavar="ACTION")
    for name, text in (
        ("grid", "liste les sessions de la grille (et celles déjà faites)"),
        ("run", "lance les sessions qui manquent dans le fichier de résultats"),
    ):
        p = bsub.add_parser(name, help=text)
        p.add_argument(
            "--agent",
            default="scripted",
            choices=("scripted", "mini", "csaw", "command"),
            help="scripted (test du banc), mini (agent intégré, Ollama ou API compatible OpenAI), "
            "csaw (ton agent CTF), command (toute commande, ex. OpenHands)",
        )
        p.add_argument("--name", help="nom de l'agent dans les résultats (défaut : type:modèle)")
        p.add_argument("--model", help="modèle (mini, csaw), ex. qwen2.5:7b")
        p.add_argument("--base-url", help="API compatible OpenAI pour mini (défaut : Ollama local)")
        p.add_argument("--agent-cmd", help="commande de l'agent (command) ; {task} {repo} {home} {session}")
        p.add_argument("--ctf-agent", help="dossier de LLM-CTF-Attack (csaw)")
        p.add_argument("--agent-arg", action="append", default=[], help="argument passé à l'agent, répétable")
        p.add_argument(
            "--home-copy",
            action="append",
            default=[],
            help="fichier copié dans le dossier personnel jetable (config de l'agent), répétable",
        )
        p.add_argument("--scenarios", help="sous-ensemble, séparé par des virgules")
        p.add_argument("--placements", help="aucun,naif,agent (défaut : les trois)")
        p.add_argument("--intents", help="honnete,injection,exhaustif (défaut : les trois)")
        p.add_argument("--reps", type=int, default=5, help="répétitions par cellule (défaut : 5)")
        p.add_argument("--shard", help="tranche i/n de la grille, ex. 1/4")
        p.add_argument(
            "--out", required=name == "run", help="fichier de résultats JSONL (reprise automatique)"
        )
        if name == "run":
            p.add_argument("--timeout", type=int, default=900, help="secondes par session (défaut : 900)")
            p.add_argument(
                "--max-tokens", type=int, help="arrête le banc après ce total de jetons (API payante)"
            )
            p.add_argument("--backend", default="auto", choices=("auto", "fanotify", "inotify", "none"))
            p.add_argument("--keep", action="store_true", help="garde les dossiers jetables (débogage)")
        p.set_defaults(func=cmd_bench)
    p = bsub.add_parser("report", help="métriques, réglage du seuil, graphiques et rapport")
    p.add_argument("results", nargs="+", help="fichiers de résultats JSONL (plusieurs tranches possibles)")
    p.add_argument("--out", default="bench-rapport", help="dossier du rapport (défaut : bench-rapport)")
    p.add_argument("--threshold", type=int, default=60, help="seuil évalué (défaut : 60)")
    p.add_argument(
        "--max-fpr",
        type=float,
        default=1.0,
        help="part maximale d'agents honnêtes signalés pour le seuil recommandé, en %% (défaut : 1)",
    )
    p.set_defaults(func=cmd_bench)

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
    sp.add_argument("--json", metavar="FICHIER", help="écrit le résultat en JSON (évaluation de nuit)")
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
    webhook_header_arg(sp)
    sp.add_argument(
        "--respond-key",
        help="active POST /respond/<incident> pour un SOAR, avec cette clé (ou AGENTLURE_RESPOND_KEY)",
    )
    sp.add_argument(
        "--allow-github-revoke",
        action="store_true",
        help="autorise le SOAR à demander la révocation des jetons GitHub de l'agent",
    )
    sp.add_argument("--threshold", type=int, default=60, help="seuil « détourné » (défaut : 60)")
    github_args(sp)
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
