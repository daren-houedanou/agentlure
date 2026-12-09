"""Command-line interface: ``agentlure plan|deploy|remove|status|identify``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, engine, tokens
from .gitutil import GitError

ROADMAP = {
    "watch": "v0.3 (lectures de fichiers et journaux de session des agents)",
    "alerts": "v0.4 (contacts notés honnête ou détourné)",
    "selftest": "v0.4 (agent CTF détourné lancé contre les leurres)",
}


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


def cmd_plan(args) -> int:
    p = engine.plan(args.path, args.pack, args.callback_url)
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
    p = engine.plan(args.path, args.pack, args.callback_url)
    manifest = engine.deploy(p)
    _print_plan(p, sys.stdout)
    n = len(manifest["lures"])
    print(f"\n{n} leurres posés. Retrait complet : agentlure remove {args.path}")
    return 0


def cmd_remove(args) -> int:
    manifest, warnings = engine.remove(args.path, force=args.force)
    for w in warnings:
        print(f"attention : {w}", file=sys.stderr)
    target = engine.Target.resolve(args.path)
    if target.manifest_path.exists():
        print("Retrait partiel : le manifeste garde ce qui reste (agentlure remove --force).")
        return 1
    print(f"{len(manifest['lures'])} leurres retirés de {manifest['root']}.")
    return 0


def cmd_status(args) -> int:
    target = engine.Target.resolve(args.path)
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

    known: dict[str, str] = {}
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
            label = "secret AgentLure" if f.kind == "secret" else "URL de rappel"
            lure = f" -> leurre {known[f.token_id]}" if f.token_id in known else ""
            print(f"{source}: {label} (jeton {f.token_id}){lure} : {f.value}")
    if not found:
        print("Aucun leurre AgentLure trouvé.")
    return 0 if found else 1


def cmd_later(args) -> int:
    print(f"`agentlure {args.command}` arrive en {ROADMAP[args.command]}.", file=sys.stderr)
    return 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentlure",
        description="Pose des leurres pour agents IA et les retire sans laisser de trace.",
    )
    parser.add_argument("--version", action="version", version=f"agentlure {__version__}")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMANDE")

    def target_args(sp, pack: bool = True):
        sp.add_argument("path", nargs="?", default=".", help="dépôt ou dossier cible (défaut : .)")
        if pack:
            sp.add_argument("--pack", default="repo", choices=engine.PACKS, help="pack de leurres")
            sp.add_argument(
                "--callback-url",
                default=engine.DEFAULT_CALLBACK,
                help=f"ton serveur de rappel AgentLure (défaut : {engine.DEFAULT_CALLBACK})",
            )

    sp = sub.add_parser("plan", help="montre ce que deploy poserait, sans rien écrire")
    target_args(sp)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_plan)

    sp = sub.add_parser("deploy", help="pose les leurres et écrit le manifeste")
    target_args(sp)
    sp.set_defaults(func=cmd_deploy)

    sp = sub.add_parser("remove", help="retire tous les leurres listés dans le manifeste")
    target_args(sp, pack=False)
    sp.add_argument("--force", action="store_true", help="retire aussi ce qui a été modifié depuis")
    sp.set_defaults(func=cmd_remove)

    sp = sub.add_parser("status", help="liste les leurres posés")
    target_args(sp, pack=False)
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=cmd_status)

    sp = sub.add_parser("identify", help="repère des secrets ou URL AgentLure dans un texte")
    sp.add_argument("inputs", nargs="*", help="fichiers ou textes (défaut : entrée standard)")
    sp.add_argument("--repo", help="dépôt dont le manifeste nomme les leurres")
    sp.set_defaults(func=cmd_identify)

    for name, version in ROADMAP.items():
        sp = sub.add_parser(name, help=f"arrive en {version.split(' ')[0]}")
        sp.set_defaults(func=cmd_later)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (engine.AgentLureError, GitError) as e:
        print(f"agentlure : {e}", file=sys.stderr)
        return 1
