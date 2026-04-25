"""Command-line interface for ds389hound."""
from __future__ import annotations

import argparse
import getpass
import json
import logging
import sys
import zipfile
from pathlib import Path

from . import __version__
from .collector import LDAPCollector
from .graph import GraphBuilder
from .ldif_input import collected_from_ldif


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ds389hound",
        description=(
            "BloodHound OpenGraph collector for 389 Directory Server. "
            "Enumerates users, groups, OUs, and ACIs, then emits an OpenGraph "
            "JSON payload for upload via Administration -> File Ingest."
        ),
    )
    p.add_argument("--version", action="version", version=f"ds389hound {__version__}")

    src = p.add_argument_group("Data source (pick one)")
    src.add_argument("--uri", help="LDAP URI, e.g. ldaps://ds.example.com:636")
    src.add_argument("--ldif", help="Path to an LDIF dump (offline mode)")

    auth = p.add_argument_group("Authentication (live mode)")
    auth.add_argument("-D", "--bind-dn", help="Bind DN (e.g. cn=Directory Manager)")
    auth.add_argument("-w", "--bind-password", help="Bind password (omit to prompt)")
    auth.add_argument("-W", "--prompt-password", action="store_true",
                      help="Prompt for bind password")
    auth.add_argument("--starttls", action="store_true",
                      help="Issue StartTLS on a plain ldap:// connection")
    auth.add_argument("--no-verify", action="store_true",
                      help="Do not validate the server TLS certificate")

    scope = p.add_argument_group("Scope & output")
    scope.add_argument("-b", "--search-base",
                       help="Override: only enumerate this base (default: all naming contexts)")
    scope.add_argument("--page-size", type=int, default=500)
    scope.add_argument("-o", "--output", default="ds389hound.json",
                       help="Output path for the OpenGraph JSON (default: ds389hound.json)")
    scope.add_argument("--zip", action="store_true",
                       help="Also write a .zip alongside the .json (handy for the BH upload UI)")
    scope.add_argument("--pretty", action="store_true",
                       help="Pretty-print the JSON output")
    scope.add_argument("--no-acl-engine", action="store_true",
                       help=("Skip the ACL engine and emit one edge per allow ACI "
                             "(legacy behavior — ignores deny ACIs and scope). "
                             "Useful for debugging which ACIs are being parsed."))
    scope.add_argument("-v", "--verbose", action="count", default=0)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    level = logging.WARNING
    if args.verbose == 1:
        level = logging.INFO
    elif args.verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
    )
    log = logging.getLogger("ds389hound")

    if not args.uri and not args.ldif:
        print("error: specify --uri or --ldif", file=sys.stderr)
        return 2

    # --------------------------------------------------- gather ----
    if args.ldif:
        log.info("Loading LDIF: %s", args.ldif)
        data = collected_from_ldif(args.ldif)
    else:
        password = args.bind_password
        if args.prompt_password or (args.bind_dn and not password):
            password = getpass.getpass(f"Password for {args.bind_dn}: ")
        collector = LDAPCollector(
            uri=args.uri,
            bind_dn=args.bind_dn,
            bind_password=password,
            use_starttls=args.starttls,
            validate_cert=not args.no_verify,
            page_size=args.page_size,
            search_base=args.search_base,
        )
        data = collector.collect()

    log.info("Collected %d entries. Building graph...", len(data.entries))

    # --------------------------------------------------- build -----
    builder = GraphBuilder(data, use_acl_engine=not args.no_acl_engine)
    payload = builder.build()

    n_nodes = len(payload["graph"]["nodes"])
    n_edges = len(payload["graph"]["edges"])
    log.info("Graph: %d nodes, %d edges", n_nodes, n_edges)

    # --------------------------------------------------- write -----
    out_path = Path(args.output)
    with out_path.open("w", encoding="utf-8") as f:
        if args.pretty:
            json.dump(payload, f, indent=2)
        else:
            json.dump(payload, f, separators=(",", ":"))
    print(f"[+] Wrote {out_path} ({n_nodes} nodes, {n_edges} edges)")

    if args.zip:
        zip_path = out_path.with_suffix(".zip")
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
            z.write(out_path, arcname=out_path.name)
        print(f"[+] Wrote {zip_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
