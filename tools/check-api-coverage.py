"""Compare the Airlock route inventory with Go call sites and local Postman exports."""

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]


def inventory():
    rows = {}
    for line in (ROOT / "docs/api-coverage.md").read_text().splitlines():
        if not line.startswith("| `/"):
            continue
        _, path, version, status, _ = (s.strip() for s in line.split("|", 4))
        route = ("POST", path.strip("`"))
        if route in rows or status not in {"Implemented", "Thin", "Excluded"}:
            raise ValueError(f"duplicate or invalid inventory row for {path}")
        rows[route] = version, status
    if not rows:
        raise ValueError("no inventory rows found")
    return rows


def client_routes():
    # v0.3.0 passes paths after ctx or ctx, c, or selects a path in a branch.
    # Exclude tests and comparisons such as the proxy error guard in client.go.
    calls = re.compile(r'(?:\(ctx, (?:c, )?|\bpath :?= )"(/v\d+/[^"]+)"')
    return {
        ("POST", path)
        for file in (ROOT / "internal/client").glob("*.go")
        if not file.name.endswith("_test.go")
        for path in calls.findall(file.read_text())
    }


def requests(items):
    # Walk folders only. Saved responses may contain their own originalRequest.
    for item in items:
        if "item" in item:
            yield from requests(item["item"])
            continue
        req = item["request"]
        url = req["url"]
        if isinstance(url, dict) and isinstance(url.get("path"), list):
            path = "/" + "/".join(url["path"])
        else:
            raw = url["raw"] if isinstance(url, dict) else url
            path = urlsplit(re.sub(r"^\{\{[^{}]+\}\}", "", raw)).path
        if not re.fullmatch(r"/[\w./-]+", path) or not re.fullmatch(r"[A-Za-z]+", req["method"]):
            raise ValueError("unrecognised request method or path")
        yield req["method"].upper(), path


def compare(label, expected, actual):
    print(f"{label}: {len(actual)} distinct routes, {len(expected)} expected")
    for method, path in sorted(expected - actual):
        print(f"  missing {method} {path}")
    for method, path in sorted(actual - expected):
        print(f"  extra   {method} {path}")
    return expected == actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source-only", action="store_true", help="skip vendor comparison")
    mode.add_argument("--v71", type=Path, help="public 7.1.0 Postman collection JSON")
    parser.add_argument("--v702", type=Path, help="optional 7.0.2+ collection for comparison")
    args = parser.parse_args()
    if args.v702 and not args.v71:
        parser.error("--v702 requires --v71")
    rows = inventory()
    print(f"Inventory: {len(rows)}", dict(Counter(s for _, s in rows.values())))
    called = {r for r, (_, s) in rows.items() if s != "Excluded"}
    ok = compare("Go client", called, client_routes())
    if args.source_only:
        print("Vendor exports not checked")
    for file, version in [(args.v71, "7.1.0"), (args.v702, "7.0.2+")]:
        if file is None:
            continue
        doc = json.loads(file.read_text(encoding="utf-8-sig"))
        routes = set(requests(doc.get("collection", doc)["item"]))
        expected = {
            r for r, (first, _) in rows.items()
            if version == "7.1.0" or first != "7.1.0"
        }
        ok &= compare(version, expected, routes)
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        raise SystemExit(f"Cannot check coverage: {error}") from None
