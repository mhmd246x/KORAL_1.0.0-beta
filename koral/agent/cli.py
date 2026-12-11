"""Command-line entry point for KORAL Agent."""
import argparse
import json
import platform
import os
from koral.agent import client


def main():
    parser = argparse.ArgumentParser(prog="koral-agent")
    sub = parser.add_subparsers(dest="command", required=True)
    enroll = sub.add_parser("enroll")
    enroll.add_argument("--server", required=True)
    enroll.add_argument("--name", default=platform.node() or "koral-agent")
    enroll.add_argument("--platform", default=platform.platform())
    enroll.add_argument("--ca", required=True)
    enroll.add_argument("--client-cert", required=True)
    enroll.add_argument("--client-key", required=True)
    sub.add_parser("heartbeat")
    flush = sub.add_parser("flush")
    flush.add_argument("--max-events", type=int, default=100)
    event = sub.add_parser("event")
    event.add_argument("--type", required=True)
    event.add_argument("--severity", choices=["info", "low", "medium", "high", "critical"], default="low")
    args = parser.parse_args()
    if args.command == "enroll":
        admin_token = os.environ.get("KORAL_SERVER_ADMIN_TOKEN", "")
        if len(admin_token) < 32:
            parser.error("Set KORAL_SERVER_ADMIN_TOKEN to a secret of at least 32 characters")
        result = client.enroll(args.server, admin_token, args.name, args.platform,
                               args.ca, args.client_cert, args.client_key)
    elif args.command == "heartbeat":
        result = client.heartbeat()
    elif args.command == "flush":
        result = client.flush_queue(args.max_events)
    else:
        result = client.send_event(args.type, args.severity)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
