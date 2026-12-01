"""Admin CLI.  python -m app.cli create-user <username> <viewer|operator|admin>"""
from __future__ import annotations

import argparse
import getpass
import sys

from .config import Settings
from .db import Database
from .security import ROLES, hash_password


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="app.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    cu = sub.add_parser("create-user")
    cu.add_argument("username")
    cu.add_argument("role", choices=ROLES)
    sub.add_parser("list-users")
    args = ap.parse_args(argv)

    db = Database(Settings().db_path)
    if args.cmd == "list-users":
        for u in db.list_users():
            print(f"{u['id']:>4}  {u['username']:<24} {u['role']}")
        return 0
    if db.get_user(args.username):
        print("user exists", file=sys.stderr)
        return 1
    pw = getpass.getpass("password: ")
    if pw != getpass.getpass("repeat:   "):
        print("passwords differ", file=sys.stderr)
        return 1
    try:
        db.create_user(args.username, hash_password(pw), args.role)
    except ValueError as e:
        print(e, file=sys.stderr)
        return 1
    print(f"created {args.username} ({args.role})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
