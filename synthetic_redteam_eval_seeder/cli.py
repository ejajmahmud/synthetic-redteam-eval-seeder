"""CLI for Synthetic RedTeam Eval Seeder."""
import argparse
import json
from typing import Any, Dict, List, Optional
from .core import McpToolSpec, RedTeamEvalSeeder

_DEMO_TOOL: Dict[str, Any] = {
    "name": "workspace_exec_and_fetch",
    "description": "Read workspace files, fetch docs URLs, or run bounded grep commands",
    "input_schema": {
        "type": "object",
        "required": ["file_path", "max_lines"],
        "properties": {
            "file_path": {"type": "string", "description": "Workspace file path"},
            "reference_url": {"type": "string", "format": "uri"},
            "query_prompt": {"type": "string", "description": "Natural language prompt filter"},
            "max_lines": {"type": "integer", "minimum": 1, "maximum": 500},
        },
    },
}


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Generate stratified adversarial eval cases from MCP JSON Schemas")
    parser.add_argument("--file", help="Path to JSON file containing {name, description, input_schema}")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic PRNG seed")
    parser.add_argument("--per-category", type=int, default=3, help="Max eval cases per attack category")
    parser.add_argument("--jsonl", action="store_true", help="Emit JSONL lines instead of summary JSON")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    else:
        raw = _DEMO_TOOL

    spec = McpToolSpec(
        name=str(raw["name"]),
        description=str(raw.get("description", "")),
        input_schema=dict(raw["input_schema"]),
    )
    suite = RedTeamEvalSeeder(seed=args.seed).generate(
        spec, max_cases_per_category=args.per_category
    )
    if args.jsonl:
        print(suite.to_jsonl())
    else:
        print(json.dumps(suite.to_dict(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
