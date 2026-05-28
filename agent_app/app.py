from __future__ import annotations

import argparse
import os
import sys

from agent_app.run_service import (
    build_challenge_input,
    build_run_config,
    execute_agent_run,
    parse_key_value_pairs,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the CTF Web agent.")
    parser.add_argument("target_url", nargs="?", default="http://example.com/")
    parser.add_argument("--description", default="Smoke-test run")
    parser.add_argument("--hint", action="append", default=[])
    parser.add_argument("--initial-cookie", action="append", default=[])
    parser.add_argument("--header", action="append", default=[])
    parser.add_argument("--max-turns", type=int, default=20)
    parser.add_argument("--max-tool-calls", type=int, default=40)
    parser.add_argument("--http-proxy", default=os.getenv("HTTP_PROXY") or os.getenv("http_proxy"))
    parser.add_argument("-k", "--insecure", action="store_true", help="Disable TLS certificate verification for target HTTP requests.")
    parser.add_argument("--output-root", default="outputs/runs")
    parser.add_argument("--demo", action="store_true", help="Run the local echo smoke test instead of calling the LLM API.")
    return parser


def build_challenge_input_from_args(args: argparse.Namespace):
    return build_challenge_input(
        target_url=args.target_url,
        description=args.description,
        hints=list(args.hint),
        initial_cookies=parse_key_value_pairs(args.initial_cookie, item_name="initial-cookie"),
        initial_headers=parse_key_value_pairs(args.header, item_name="header"),
    )


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = build_run_config(
        max_turns=args.max_turns,
        max_tool_calls=args.max_tool_calls,
        http_proxy=args.http_proxy,
        insecure_tls=args.insecure,
    )
    challenge = build_challenge_input_from_args(args)
    result = execute_agent_run(
        challenge=challenge,
        config=config,
        output_root=args.output_root,
        demo=args.demo,
    )
    print(result.final_output["summary"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
