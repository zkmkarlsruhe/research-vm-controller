"""`rvmc` command-line entry point — dispatches to ResearchController."""

from __future__ import annotations

import argparse
import sys

import vmctl_core

from .config import RvmcConfig
from .controller import ResearchController


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="rvmc",
        description="Research VM controller — clone legacy-OS VMs into project realms.",
    )
    p.add_argument(
        "--version",
        action="version",
        version=f"rvmc {__import__('rvmc').__version__} (vmctl-core {vmctl_core.__version__})",
    )
    sub = p.add_subparsers(dest="cmd", metavar="<command>")

    sp = sub.add_parser("project", help="manage projects (realms)")
    psub = sp.add_subparsers(dest="sub", metavar="<action>")
    psub.add_parser("create", help="create a project").add_argument("name")
    psub.add_parser("list", help="list projects")

    sv = sub.add_parser("vm", help="manage VM instances within a project")
    vsub = sv.add_subparsers(dest="sub", metavar="<action>")
    start = vsub.add_parser("start", help="clone a base into a project and boot it")
    start.add_argument("--project", required=True)
    start.add_argument("--base", required=True)
    ls = vsub.add_parser("list", help="list instances")
    ls.add_argument("--project", default=None)
    stop = vsub.add_parser("stop", help="shut an instance down cleanly (hard off after a timeout)")
    stop.add_argument("instance")
    stop.add_argument("--force", action="store_true", help="power off at once, no clean shutdown")
    vsub.add_parser("destroy", help="destroy an instance").add_argument("instance")
    snap = vsub.add_parser("snapshot", help="snapshot operations")
    ssub = snap.add_subparsers(dest="snap", metavar="<action>")
    for action in ("create", "revert"):
        a = ssub.add_parser(action, help=f"{action} a snapshot")
        a.add_argument("instance")
        a.add_argument("--name", required=True)
    ssub.add_parser("list", help="list snapshots").add_argument("instance")

    pl = sub.add_parser("plugin", help="plugin authoring (Phase 2)")
    plsub = pl.add_subparsers(dest="sub", metavar="<action>")
    plsub.add_parser("new", help="scaffold a new plugin").add_argument("name")

    dc = sub.add_parser(
        "docker-cleanup",
        help="reap orphaned per-project containers/nets/volumes/"
        "images (registry-driven; keeps the live stack + VMs)",
    )
    dc.add_argument(
        "--dry-run", action="store_true", help="print the reclaim plan WITHOUT removing anything"
    )

    srv = sub.add_parser("serve", help="run the web controller (Phase 2)")
    srv.add_argument("--host", default=None)
    srv.add_argument("--port", type=int, default=None)

    return p


def _print_instances(rows: list[dict]) -> None:
    if not rows:
        print("(no instances)")
        return
    for r in rows:
        print(
            f"{r['id']}  {r['state']:<10}  base={r['base']:<12}  "
            f"vnc={r['vnc'] or '-':<18}  project={r['project']}  ({r['domain']})"
        )


def _print_docker_cleanup(res: dict) -> None:
    mode = "DRY-RUN (nothing removed)" if res.get("dry_run") else "applied"
    print(
        f"docker-cleanup [{mode}]  min-age={res.get('min_age_min')}m  "
        f"live-projects={res.get('registry_projects')}"
    )
    c = res.get("containers", {})
    orphans = c.get("orphans", [])
    if orphans:
        print(f"  orphan containers ({len(orphans)}):")
        for o in orphans:
            print(f"    - {o['name']}  (pid={o.get('pid')}, id={o['id']})")
    else:
        print("  orphan containers: none")
    for key, label in (
        ("networks", "orphan networks"),
        ("volumes", "orphan volumes"),
        ("routes", "orphan route files"),
    ):
        items = res.get(key, {}).get("orphans", [])
        print(f"  {label}: {items or 'none'}")
    rec = res.get("reclaimed", {})
    print(
        f"  reclaim: containers={rec.get('containers', 0)} "
        f"networks={rec.get('networks', 0)} volumes={rec.get('volumes', 0)} "
        f"images={rec.get('images', 0)} routes={rec.get('routes', 0)}"
    )
    if res.get("errors"):
        print(f"  errors: {res['errors']}")


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        parser.print_help()
        return 0

    ctl = ResearchController(RvmcConfig())

    try:
        if args.cmd == "project":
            if args.sub == "create":
                # idempotent full provision (registry + Authentik + OWUI + wbc), not just
                # the registry record — so a CLI-created project is complete like the API's.
                rep = ctl.provisioner.ensure(args.name, by="cli")
                print(f"{'created' if rep.created else 'ensured'} project {args.name!r}")
                ak = rep.steps.get("authentik", {})
                if not ak.get("ok"):
                    print(f"  authentik: {ak.get('reason') or ak.get('detail') or 'not ok'}")
                if rep.errors:
                    print("  errors: " + "; ".join(rep.errors))
            elif args.sub == "list":
                for p in ctl.list_projects():
                    print(f"{p.id}  ({len(p.instances)} instance(s))")
            else:
                parser.parse_args([args.cmd, "--help"])

        elif args.cmd == "vm":
            if args.sub == "start":
                inst = ctl.start_instance(args.project, args.base)
                print(f"started {inst.id} (domain {inst.domain_name})")
                _print_instances([ctl.instance_view(inst)])
            elif args.sub == "list":
                _print_instances(ctl.list_instances(args.project))
            elif args.sub == "stop":
                res = ctl.stop_instance(args.instance, force=args.force, by="cli")
                print(f"stopped {args.instance} ({res['path']}, {res['seconds']}s)")
            elif args.sub == "destroy":
                ctl.destroy_instance(args.instance)
                print(f"destroyed {args.instance} (overlay + domain removed)")
            elif args.sub == "snapshot":
                if args.snap == "create":
                    ctl.snapshot_create(args.instance, args.name)
                    print(f"snapshot {args.name!r} created on {args.instance}")
                elif args.snap == "list":
                    for s in ctl.snapshot_list(args.instance):
                        print(s)
                elif args.snap == "revert":
                    ctl.snapshot_revert(args.instance, args.name)
                    print(f"reverted {args.instance} to {args.name!r}")
                else:
                    parser.parse_args(["vm", "snapshot", "--help"])
            else:
                parser.parse_args(["vm", "--help"])

        elif args.cmd == "plugin":
            if args.sub == "new":
                from vmctl_core.plugins import new_plugin

                root = new_plugin(args.name, ctl.config.plugins_dir)
                print(f"scaffolded plugin at {root}")
            else:
                parser.parse_args(["plugin", "--help"])

        elif args.cmd == "docker-cleanup":
            res = ctl.docker_cleanup(dry_run=args.dry_run)
            _print_docker_cleanup(res)

        elif args.cmd == "serve":
            import os

            if args.host:
                os.environ["RVMC_API_HOST"] = args.host
            if args.port:
                os.environ["RVMC_API_PORT"] = str(args.port)
            from .api import serve

            serve()
            return 0

    except (KeyError, FileNotFoundError) as e:
        print(f"rvmc: {e}", file=sys.stderr)
        return 1
    except Exception as e:  # surface backend/clone errors cleanly
        print(f"rvmc: error: {e}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
