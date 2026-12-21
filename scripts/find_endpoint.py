"""Search swagger.json for endpoints and show their parameters and response fields.

Usage:
  uv run python scripts/find_endpoint.py site                # match path, summary, tag or operationId
  uv run python scripts/find_endpoint.py /api/v3/device -v   # also show params + response fields
  uv run python scripts/find_endpoint.py --tag GroupsRouter --method get
"""

import argparse
import json
from pathlib import Path

SPEC = json.loads((Path(__file__).resolve().parent.parent / "swagger.json").read_text())
DEFS = SPEC["definitions"]
METHODS = ("get", "post", "put", "patch", "delete")


def resolve(schema: dict) -> dict:
    while "$ref" in schema:
        schema = DEFS[schema["$ref"].rsplit("/", 1)[-1]]
    return schema


def fields(schema: dict, depth: int = 0, max_depth: int = 3) -> list[str]:
    schema = resolve(schema)
    if schema.get("type") == "array":
        return fields(schema.get("items", {}), depth, max_depth)
    out = []
    for name, prop in schema.get("properties", {}).items():
        inner = resolve(prop.get("items", prop) if prop.get("type") == "array" else prop)
        kind = prop.get("type") or ("object" if inner.get("properties") else "?")
        out.append("  " * depth + f"{name}: {kind}")
        if inner.get("properties") and depth < max_depth and name in ("result", "rows", "data"):
            out.extend(fields(inner, depth + 1, max_depth))
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("query", nargs="?", default="")
    ap.add_argument("--tag")
    ap.add_argument("--method", choices=METHODS)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    q = args.query.lower()

    for path, item in SPEC["paths"].items():
        for method, op in item.items():
            if method not in METHODS or (args.method and method != args.method):
                continue
            if args.tag and args.tag not in op.get("tags", []):
                continue
            haystack = " ".join([path, op.get("summary", ""), op.get("operationId", ""), *op.get("tags", [])])
            if q and q not in haystack.lower():
                continue
            dep = " [DEPRECATED]" if op.get("deprecated") else ""
            print(f"{method.upper():6} {path}  -- {op.get('summary', '')}{dep}  ({op.get('operationId')})")
            if args.verbose:
                for p in op.get("parameters", []):
                    req = " required" if p.get("required") else ""
                    print(f"         param {p['in']}:{p['name']} {p.get('type', 'body')}{req}")
                schema = op.get("responses", {}).get("200", {}).get("schema")
                if schema:
                    print("         response:")
                    for line in fields(schema):
                        print("           " + line)
                print()


if __name__ == "__main__":
    main()
