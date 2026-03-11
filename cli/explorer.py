import argparse
import json
import sys

from database.storage import (
    count_contracts,
    get_contract,
    get_top_contracts,
    init_db,
)


def cmd_top(args: argparse.Namespace) -> None:
    rows = get_top_contracts(limit=args.limit)
    if not rows:
        print("No contracts in the database yet. Run a scan first.")
        return
    print(f"{'Address':<44} {'ETH':>14} {'Score':>6}")
    print("-" * 66)
    for r in rows:
        eth = r["balance_eth"] if r["balance_eth"] is not None else 0
        score = r["risk_score"] if r["risk_score"] is not None else 0
        print(f"{r['address']:<44} {eth:>14.6f} {score:>6}")


def cmd_inspect(args: argparse.Namespace) -> None:
    row = get_contract(args.address)
    if row is None:
        print(f"Contract {args.address} not found in database.")
        return
    print(f"Address:     {row['address']}")
    print(f"Block:       {row['block_number']}")
    print(f"TX Hash:     {row['tx_hash']}")
    print(f"Balance:     {row['balance_wei']} wei  ({row['balance_eth']} ETH)")
    print(f"Risk Score:  {row['risk_score']}")
    if row["patterns"]:
        patterns = json.loads(row["patterns"])
        print("Patterns:")
        for name, offsets in patterns.items():
            print(f"  {name}: {len(offsets)} occurrence(s) at offsets {offsets}")


def cmd_stats(args: argparse.Namespace) -> None:
    total = count_contracts()
    print(f"Total contracts stored: {total}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="archeo",
        description="Ethereum Contract Archaeology Engine – explore findings",
    )
    sub = parser.add_subparsers(dest="command")

    top_p = sub.add_parser("top", help="Show top-ranked contracts")
    top_p.add_argument(
        "-n", "--limit", type=int, default=20, help="Number of results"
    )

    inspect_p = sub.add_parser("inspect", help="Inspect a specific contract")
    inspect_p.add_argument("address", help="Contract address to inspect")

    sub.add_parser("stats", help="Database statistics")

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)

    init_db()

    handlers = {
        "top": cmd_top,
        "inspect": cmd_inspect,
        "stats": cmd_stats,
    }

    handler = handlers.get(args.command)
    if handler is None:
        parser.print_help()
        sys.exit(1)

    handler(args)


if __name__ == "__main__":
    main()
