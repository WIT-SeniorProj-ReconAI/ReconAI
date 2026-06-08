"""Dev CLI: run the scan pipeline against a host and print the findings.

No database or queue involved — handy for testing modules directly:

    python -m app.scanning.cli scanme.nmap.org

Only scan hosts you are authorized to scan.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging

from app.scanning.context import ScanContext
from app.scanning.pipeline import run_pipeline
from app.scanning.registry import all_modules


async def _run(host: str) -> None:
    ctx = ScanContext.for_host(scan_id="cli", host=host)
    results = await run_pipeline(ctx, all_modules())
    for name, result in results:
        print(f"\n=== {name} ===")
        if "status" in result.raw_output:
            note = result.raw_output.get("reason") or result.raw_output.get("error", "")
            print(f"  [{result.raw_output['status']}] {note}")
        findings = [f.model_dump(mode="json") for f in result.findings]
        print(json.dumps(findings, indent=2, default=str))


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the ReconAI scan pipeline against a host.")
    parser.add_argument("host", help="IP address or domain to scan (authorized targets only)")
    parser.add_argument("-v", "--verbose", action="store_true", help="enable debug logging")
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO)
    asyncio.run(_run(args.host))


if __name__ == "__main__":
    main()
