import argparse
import json
from koral import __version__
from koral.core.config import ensure_home, APP_DIR, DB_PATH, load_config
from koral.core.db import add_event, recent_events
from koral.core.analyzer import analyze_events
from koral.core.db import schema_version
from koral.core.backup import create_backup, restore_backup
from koral.core.modules import module_health
from koral.modules import forensic, netscope, sentinel, intel, report
from koral.core import enterprise

def emit(data):
    print(json.dumps(data, indent=2, ensure_ascii=False, default=str))

def main():
    p = argparse.ArgumentParser(prog="koral", description="KORAL defensive security platform")
    p.add_argument("--version", action="version", version=f"KORAL {__version__}")
    p.add_argument("--lang", choices=["tr", "en"], default=None, help="CLI language")
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    sub.add_parser("status")
    sub.add_parser("modules")
    bk = sub.add_parser("backup"); bk.add_argument("path")
    rs = sub.add_parser("restore"); rs.add_argument("path")
    ev = sub.add_parser("event").add_subparsers(dest="action", required=True)
    ea = ev.add_parser("add")
    ea.add_argument("--type", required=True); ea.add_argument("--severity", choices=["info","low","medium","high","critical"], default="low")
    ea.add_argument("--source", default="local"); ea.add_argument("--message", required=True)
    sub.add_parser("analyze")
    rp = sub.add_parser("report"); rp.add_argument("--format", choices=["json","html"], default="json"); rp.add_argument("--output", default="koral-report.json")
    fo = sub.add_parser("forensic").add_subparsers(dest="action", required=True)
    fh = fo.add_parser("hash"); fh.add_argument("path")
    fb = fo.add_parser("baseline"); fb.add_argument("folder"); fb.add_argument("--output", default="koral-baseline.json")
    fv = fo.add_parser("verify"); fv.add_argument("folder"); fv.add_argument("manifest")
    ns = sub.add_parser("netscope").add_subparsers(dest="action", required=True)
    ns.add_parser("interfaces")
    nr = ns.add_parser("resolve"); nr.add_argument("host")
    se = sub.add_parser("sentinel").add_subparsers(dest="action", required=True)
    se.add_parser("processes")
    sw = se.add_parser("watch"); sw.add_argument("--interval", type=float, default=5.0); sw.add_argument("--duration", type=float, default=0)
    ep = sub.add_parser("enterprise").add_subparsers(dest="action", required=True)
    eu = ep.add_parser("user-add"); eu.add_argument("--username", required=True); eu.add_argument("--role", choices=["viewer","analyst","admin"], default="viewer")
    ep.add_parser("devices")
    ep.add_parser("users")
    ed = ep.add_parser("device-enroll"); ed.add_argument("--name", required=True); ed.add_argument("--platform", required=True)
    er = ep.add_parser("device-revoke"); er.add_argument("device_id")
    aq = ep.add_parser("approval-request"); aq.add_argument("--action", dest="approval_action", required=True); aq.add_argument("--target", required=True); aq.add_argument("--reason", required=True)
    ar = ep.add_parser("approval-review"); ar.add_argument("request_id", type=int); ar.add_argument("decision", choices=["approved","rejected"])
    ea = ep.add_parser("audit"); ea.add_argument("--limit", type=int, default=100)
    it = sub.add_parser("intel").add_subparsers(dest="action", required=True)
    ia = it.add_parser("add"); ia.add_argument("--kind", required=True); ia.add_argument("--value", required=True); ia.add_argument("--label", default="")
    ic = it.add_parser("check"); ic.add_argument("--kind", required=True); ic.add_argument("--value", required=True)
    da = sub.add_parser("dashboard"); da.add_argument("--host", default="127.0.0.1"); da.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    lang = args.lang or load_config().get("language", "en")
    messages = {
        "tr": {"initialized": "KORAL başlatıldı", "status": "Sistem durumu hazır",
              "modules": "Modül sağlık kontrolü tamamlandı", "backup": "Yedek oluşturuldu",
              "restore": "Yedek geri yüklendi", "report": "Rapor yazıldı"},
        "en": {"initialized": "KORAL initialized", "status": "System status ready",
              "modules": "Module health check completed", "backup": "Backup created",
              "restore": "Backup restored", "report": "Report written"},
    }
    try:
        if args.command == "init":
            ensure_home(); emit({"initialized": True, "home": str(APP_DIR), "database": str(DB_PATH), "schema_version": schema_version(), "developer": "Muhammed Koç", "message": messages[lang]["initialized"]})
        elif args.command == "status":
            emit({"version": __version__, "home": str(APP_DIR), "database": str(DB_PATH),
                  "recent_events": len(recent_events(50)), "platform": __import__("platform").platform(),
                  "schema_version": schema_version(), "developer": "Muhammed Koç", "message": messages[lang]["status"]})
        elif args.command == "modules":
            result = module_health(); result["message"] = messages[lang]["modules"]; emit(result)
        elif args.command == "backup":
            result = create_backup(args.path); result["message"] = messages[lang]["backup"]; emit(result)
        elif args.command == "restore":
            result = restore_backup(args.path); result["message"] = messages[lang]["restore"]; emit(result)
        elif args.command == "event":
            emit({"event_id": add_event(args.type, args.severity, args.source, args.message)})
        elif args.command == "analyze":
            emit(analyze_events())
        elif args.command == "report":
            emit(report.export_json(args.output) if args.format == "json" else report.export_html(args.output))
            print("{}: {}".format(messages[lang]["report"], args.output))
        elif args.command == "forensic":
            if args.action == "hash": emit(forensic.hash_path(args.path))
            elif args.action == "baseline": emit({"files": len(forensic.create_baseline(args.folder, args.output)["files"]), "output": args.output})
            else: emit(forensic.verify_baseline(args.folder, args.manifest))
        elif args.command == "netscope":
            emit(netscope.interfaces() if args.action == "interfaces" else {"host": args.host, "addresses": netscope.resolve(args.host)})
        elif args.command == "sentinel":
            if args.action == "processes":
                inv = sentinel.process_inventory(); inv["flags"] = sentinel.basic_flags(inv); emit(inv)
            else:
                import time
                def show_observation(item):
                    emit(item)
                try:
                    emit(sentinel.watch(args.interval, args.duration, callback=show_observation))
                except KeyboardInterrupt:
                    emit({"stopped": True, "reason": "keyboard_interrupt"})
        elif args.command == "enterprise":
            from getpass import getpass
            if args.action == "user-add":
                actor = "bootstrap"
                if enterprise.has_users():
                    admin_name = input("Admin username: ").strip()
                    admin_password = getpass("Admin password: ")
                    actor = enterprise.authenticate(admin_name, admin_password)
                    if not actor: raise PermissionError("Authentication failed")
                password = getpass("New user password: ")
                confirmation = getpass("Confirm password: ")
                if password != confirmation: raise ValueError("Passwords do not match")
                emit(enterprise.create_user(args.username, password, args.role, actor=actor))
            else:
                username = input("Username: ").strip()
                password = getpass("Password: ")
                actor = enterprise.authenticate(username, password)
                if not actor: raise PermissionError("Authentication failed")
                if args.action == "devices": emit({"devices": enterprise.list_devices(actor)})
                elif args.action == "users": emit({"users": enterprise.list_users(actor)})
                elif args.action == "device-enroll": emit(enterprise.enroll_device(args.name, args.platform, actor))
                elif args.action == "device-revoke": emit({"revoked": enterprise.revoke_device(args.device_id, actor)})
                elif args.action == "approval-request": emit({"request_id": enterprise.request_approval(actor, args.approval_action, args.target, args.reason)})
                elif args.action == "approval-review": emit({"reviewed": enterprise.review_approval(args.request_id, args.decision, actor)})
                elif args.action == "audit": emit({"events": enterprise.audit_events(actor, args.limit)})
        elif args.command == "intel":
            if args.action == "add": intel.add(args.kind, args.value, args.label); emit({"added": True})
            else: emit({"match": intel.check(args.kind, args.value)})
        elif args.command == "dashboard":
            from koral.dashboard import serve
            serve(args.host, args.port)
    except Exception as exc:
        label = "hata" if lang == "tr" else "error"
        p.exit(2, f"koral: {label}: {exc}\\n")

if __name__ == "__main__":
    main()
