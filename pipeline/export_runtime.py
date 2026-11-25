"""Write the deployed (runtime) bytecode of every contract in a Foundry out/ directory as <Name>.hex."""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(out_dir: str, hex_dir: str) -> None:
    dst = Path(hex_dir)
    dst.mkdir(parents=True, exist_ok=True)
    n = 0
    for art in Path(out_dir).rglob("*.json"):
        data = json.loads(art.read_text())
        code = (data.get("deployedBytecode") or {}).get("object", "")
        if not code or code in ("0x", ""):
            continue
        (dst / f"{art.stem}.hex").write_text(code.removeprefix("0x") + "\n")
        n += 1
    print(f"exported {n} contracts to {dst}")


if __name__ == "__main__":
    main(*sys.argv[1:3])
