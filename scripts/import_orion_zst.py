#!/usr/bin/env python3
"""Create bounded, class-aware samples from the five ORION 2026 Zstandard CSVs.

Reads each .csv.zst sequentially; never decompresses the complete dataset to disk/RAM.
The sample is deterministic (seeded reservoir sampling) and preserves original columns.
"""
from __future__ import annotations
import argparse
import csv
import json
import random
from pathlib import Path
import sys

try:
    import zstandard as zstd
except ImportError:
    print("Missing dependency: install with `python -m pip install zstandard`.", file=sys.stderr)
    raise

EXPECTED = ["day1.csv.zst", "day2.csv.zst", "day3.csv.zst", "day4.csv.zst", "day5.csv.zst"]


def find_file(root: Path, name: str) -> Path:
    matches = list(root.rglob(name))
    if not matches:
        raise FileNotFoundError(f"Could not find {name} under {root}")
    if len(matches) > 1:
        # Prefer the canonical extracted dataset folder, then shortest path.
        matches.sort(key=lambda p: ("dataset_orion_2026_csv" not in str(p), len(str(p))))
    return matches[0]


def sample_one(source: Path, output: Path, cap_per_class: int, seed: int) -> dict:
    rng = random.Random(seed)
    reservoirs: dict[str, list[dict[str, str]]] = {"0": [], "1": []}
    seen = {"0": 0, "1": 0}
    total = 0
    with source.open("rb") as compressed:
        reader = zstd.ZstdDecompressor().stream_reader(compressed, read_size=1024 * 1024)
        import io
        text = io.TextIOWrapper(reader, encoding="utf-8-sig", newline="")
        csv_reader = csv.DictReader(text)
        if not csv_reader.fieldnames:
            raise ValueError(f"{source.name} has no CSV header")
        fields = list(csv_reader.fieldnames)
        if "bin_label" not in fields or "str_label" not in fields:
            raise ValueError(f"{source.name} must contain bin_label and str_label columns")
        for row in csv_reader:
            total += 1
            raw_value = str(row.get("bin_label", "")).strip()
            try:
                raw = str(int(float(raw_value)))
            except (TypeError, ValueError):
                continue
            if raw not in ("0", "1"):
                continue
            seen[raw] += 1
            bucket = reservoirs[raw]
            if len(bucket) < cap_per_class:
                bucket.append(row)
            else:
                j = rng.randrange(seen[raw])
                if j < cap_per_class:
                    bucket[j] = row
        text.detach()
        reader.close()

    rows = reservoirs["0"] + reservoirs["1"]
    rng.shuffle(rows)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return {
        "source": str(source), "output": str(output), "compressedBytes": source.stat().st_size,
        "rowsScanned": total, "classRowsSeen": seen,
        "sampleRows": len(rows), "sampleClassCounts": {k: len(v) for k, v in reservoirs.items()},
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input-dir", required=True)
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--per-class-cap", type=int, default=2000)
    args = parser.parse_args()
    root = Path(args.input_dir).expanduser().resolve()
    out_dir = Path(args.output_dir).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise NotADirectoryError(f"Dataset folder does not exist: {root}")
    if args.per_class_cap < 100:
        raise ValueError("per-class-cap must be at least 100")
    results = []
    for index, name in enumerate(EXPECTED):
        source = find_file(root, name)
        results.append(sample_one(source, out_dir / name.replace(".csv.zst", ".sample.csv"), args.per_class_cap, 2026 + index))
    print(json.dumps({"dataset": "Dataset Orion 2026", "files": results,
                      "totalRowsScanned": sum(x["rowsScanned"] for x in results),
                      "totalSampleRows": sum(x["sampleRows"] for x in results)}, ensure_ascii=False))

if __name__ == "__main__":
    main()
