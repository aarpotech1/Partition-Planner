#!/usr/bin/env python3
"""In-memory partition planner with 1 MiB alignment and JSON plan output."""

from __future__ import annotations

import argparse
import json
from dataclasses import dataclass, field
from typing import List

MIB = 1024 * 1024
GPT_RESERVED_BYTES = 1 * MIB  # Leave 1 MiB at start and end for GPT headers


@dataclass(frozen=True)
class Partition:
    number: int
    start_lba: int
    end_lba: int  # Inclusive LBA
    label: str = ""
    fs_type: str = "ext4"


@dataclass
class DiskPlan:
    device: str
    size_bytes: int
    sector_size: int = 512
    partitions: List[Partition] = field(default_factory=list)
    ops: List[dict] = field(default_factory=list)

    @property
    def total_lbas(self) -> int:
        return self.size_bytes // self.sector_size

    @property
    def align_lbas(self) -> int:
        return max(1, MIB // self.sector_size)

    def align_up(self, lba: int) -> int:
        a = self.align_lbas
        return ((lba + a - 1) // a) * a

    def align_down(self, lba: int) -> int:
        a = self.align_lbas
        return (lba // a) * a

    def first_usable_lba(self) -> int:
        return self.align_up(GPT_RESERVED_BYTES // self.sector_size)

    def last_usable_lba(self) -> int:
        raw_last = self.total_lbas - (GPT_RESERVED_BYTES // self.sector_size) - 1
        return self.align_down(raw_last + 1) - 1

    def validate(self) -> None:
        first_ok = self.first_usable_lba()
        last_ok = self.last_usable_lba()
        ordered = sorted(self.partitions, key=lambda p: p.start_lba)
        prev_end = first_ok - 1
        seen_nums = set()

        for p in ordered:
            if p.number in seen_nums or p.number < 1:
                raise ValueError(f"Invalid or duplicate partition number: {p.number}")
            seen_nums.add(p.number)
            if p.start_lba < first_ok or p.end_lba > last_ok or p.start_lba > p.end_lba:
                raise ValueError(
                    f"Partition {p.number} ({p.start_lba}..{p.end_lba}) "
                    f"outside usable range {first_ok}..{last_ok}"
                )
            if p.start_lba <= prev_end:
                raise ValueError(f"Partition {p.number} overlaps previous partition")
            prev_end = p.end_lba

    def add_partition(self, number: int, size_mib: int, label: str = "", fs_type: str = "ext4") -> Partition:
        ordered = sorted(self.partitions, key=lambda p: p.start_lba)
        cursor = ordered[-1].end_lba + 1 if ordered else self.first_usable_lba()
        start = self.align_up(cursor)
        count = (size_mib * MIB) // self.sector_size
        end = self.align_down(start + count) - 1
        part = Partition(number=number, start_lba=start, end_lba=end, label=label, fs_type=fs_type)
        self.partitions.append(part)
        self.validate()
        self.ops.append(
            {
                "op": "create",
                "number": part.number,
                "start_lba": part.start_lba,
                "end_lba": part.end_lba,
                "label": part.label,
                "fs_type": part.fs_type,
            }
        )
        return part

    def to_sfdisk_script(self) -> str:
        self.validate()
        lines = [
            "label: gpt",
            f"unit: sectors",
            f"sector-size: {self.sector_size}",
            "",
        ]
        for p in sorted(self.partitions, key=lambda item: item.number):
            size_sectors = p.end_lba - p.start_lba + 1
            name_part = f', name="{p.label}"' if p.label else ""
            lines.append(f"start={p.start_lba}, size={size_sectors}, type=L{name_part}")
        return "\n".join(lines) + "\n"

    def to_plan_dict(self) -> dict:
        self.validate()
        return {
            "device": self.device,
            "sector_size": self.sector_size,
            "size_bytes": self.size_bytes,
            "ops": self.ops,
            "sfdisk_script": self.to_sfdisk_script(),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a validated GPT partition plan.")
    parser.add_argument("--device", required=True, help="Target block device, e.g. /dev/loop0")
    parser.add_argument("--size-mib", type=int, required=True, help="Total device size in MiB")
    parser.add_argument(
        "--add",
        action="append",
        default=[],
        metavar="NUM:MIB:LABEL:FS",
        help="Add partition spec, e.g. 1:64:boot:ext4",
    )
    parser.add_argument("--out", help="Write JSON plan to file instead of stdout")
    args = parser.parse_args()

    plan = DiskPlan(device=args.device, size_bytes=args.size_mib * MIB)
    for spec in args.add:
        num_s, mib_s, label, fs_type = spec.split(":", 3)
        plan.add_partition(int(num_s), int(mib_s), label=label, fs_type=fs_type)

    payload = json.dumps(plan.to_plan_dict(), indent=2) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
