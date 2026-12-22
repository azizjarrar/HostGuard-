"""CLI inspector for HostGuard AI tools (`python -m ai_tools --list`)."""

from __future__ import annotations

import argparse
import json

from ai_tools.registry import TOOL_SPECS, execute_tool


def main() -> None:
    parser = argparse.ArgumentParser(description="Inspect and test HostGuard read-only AI tools")
    parser.add_argument("--list", action="store_true", help="List all registered tools")
    parser.add_argument("--call", help="Execute a tool by name")
    parser.add_argument("--args", default="{}", help="JSON arguments for --call")
    args = parser.parse_args()

    if args.call:
        parsed_args = json.loads(args.args)
        out = execute_tool(args.call, parsed_args)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return

    print(f"[AI-TOOLS] {len(TOOL_SPECS)} registered read-only tool(s):")
    for spec in TOOL_SPECS.values():
        keys = ", ".join((spec.parameters.get("properties") or {}).keys())
        print(f"  • {spec.name}({keys}) — {spec.description}")


if __name__ == "__main__":
    main()
