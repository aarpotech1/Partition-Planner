#!/usr/bin/env python3
"""Stage validated GPT partition operations and emit a JSON transaction plan."""

from __future__ import annotations

import argparse
import json
import os
from dataclasses import dataclass, field
from typing import List

MIB = 1024 * 1024
GPT_RESERVED_BYTES = MIB
MAX_PARTITIONS = 128
SUPPORTED_SECTOR_SIZES = (512, 1024, 2048, 4096)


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

    @staticmethod
    def validate_label(label: str) -> None:
        if len(label.encode("utf-16-le")) // 2 > 36:
            raise ValueError("GPT partition labels cannot exceed 36 UTF-16 code units")
        if any(ord(char) < 32 or ord(char) == 127 for char in label):
            raise ValueError("Partition labels cannot contain control characters")

    def validate(self, partitions: List[Partition] | None = None) -> None:
        candidates = self.partitions if partitions is None else partitions
        if self.sector_size not in SUPPORTED_SECTOR_SIZES:
            raise ValueError(f"Unsupported sector size: {self.sector_size}")
        if self.size_bytes < 2 * GPT_RESERVED_BYTES or self.size_bytes % self.sector_size:
            raise ValueError("Disk size must be at least 2 MiB and divisible by the sector size")

        first_ok = self.first_usable_lba()
        last_ok = self.last_usable_lba()
        if first_ok > last_ok:
            raise ValueError("Disk has no usable partition space")

        ordered = sorted(candidates, key=lambda p: p.start_lba)
        prev_end = first_ok - 1
        seen_nums = set()

        for p in ordered:
            if p.number < 1 or p.number > MAX_PARTITIONS or p.number in seen_nums:
                raise ValueError(f"Invalid or duplicate partition number: {p.number}")
            seen_nums.add(p.number)
            self.validate_label(p.label)
            if p.start_lba < first_ok or p.end_lba > last_ok or p.start_lba > p.end_lba:
                raise ValueError(
                    f"Partition {p.number} ({p.start_lba}..{p.end_lba}) "
                    f"outside usable range {first_ok}..{last_ok}"
                )
            if p.start_lba % self.align_lbas or (p.end_lba + 1) % self.align_lbas:
                raise ValueError(f"Partition {p.number} is not aligned to 1 MiB")
            if p.start_lba <= prev_end:
                raise ValueError(f"Partition {p.number} overlaps previous partition")
            prev_end = p.end_lba

    def add_partition(self, number: int, size_mib: int, label: str = "", fs_type: str = "ext4") -> Partition:
        if size_mib <= 0:
            raise ValueError("Partition size must be greater than zero")
        ordered = sorted(self.partitions, key=lambda p: p.start_lba)
        cursor = ordered[-1].end_lba + 1 if ordered else self.first_usable_lba()
        start = self.align_up(cursor)
        count = (size_mib * MIB) // self.sector_size
        end = start + count - 1
        part = Partition(number=number, start_lba=start, end_lba=end, label=label, fs_type=fs_type)
        candidate = [*self.partitions, part]
        self.validate(candidate)
        self.partitions = candidate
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

    def delete_partition(self, number: int) -> Partition:
        part = next((item for item in self.partitions if item.number == number), None)
        if part is None:
            raise ValueError(f"Partition {number} is not in the staged plan")
        candidate = [item for item in self.partitions if item.number != number]
        self.validate(candidate)
        self.partitions = candidate
        self.ops.append(
            {
                "op": "delete",
                "number": part.number,
                "start_lba": part.start_lba,
                "end_lba": part.end_lba,
                "label": part.label,
                "fs_type": part.fs_type,
            }
        )
        return part

    def resize_partition(self, number: int, size_mib: int) -> Partition:
        if size_mib <= 0:
            raise ValueError("Partition size must be greater than zero")
        old = next((item for item in self.partitions if item.number == number), None)
        if old is None:
            raise ValueError(f"Partition {number} is not in the staged plan")
        count = (size_mib * MIB) // self.sector_size
        updated = Partition(
            number=old.number,
            start_lba=old.start_lba,
            end_lba=old.start_lba + count - 1,
            label=old.label,
            fs_type=old.fs_type,
        )
        candidate = [updated if item.number == number else item for item in self.partitions]
        self.validate(candidate)
        self.partitions = candidate
        self.ops.append(
            {
                "op": "resize",
                "number": updated.number,
                "old_start_lba": old.start_lba,
                "old_end_lba": old.end_lba,
                "start_lba": updated.start_lba,
                "end_lba": updated.end_lba,
                "label": updated.label,
                "fs_type": updated.fs_type,
            }
        )
        return updated

    @staticmethod
    def partition_device_path(device: str, number: int) -> str:
        basename = device.rsplit("/", 1)[-1]
        separator = "p" if basename and basename[-1].isdigit() else ""
        return f"{device}{separator}{number}"

    def to_sfdisk_script(self) -> str:
        self.validate()
        lines = [
            "label: gpt",
            "unit: sectors",
            f"sector-size: {self.sector_size}",
            "",
        ]
        for p in sorted(self.partitions, key=lambda item: item.number):
            size_sectors = p.end_lba - p.start_lba + 1
            name_part = f", name={json.dumps(p.label, ensure_ascii=False)}" if p.label else ""
            part_device = self.partition_device_path(self.device, p.number)
            lines.append(
                f"{part_device} : start={p.start_lba}, size={size_sectors}, type=L{name_part}"
            )
        return "\n".join(lines) + "\n"

    def to_plan_dict(self) -> dict:
        self.validate()
        return {
            "plan_version": 1,
            "device": self.device,
            "sector_size": self.sector_size,
            "size_bytes": self.size_bytes,
            "ops": self.ops,
            "partitions": [
                {
                    "number": p.number,
                    "start_lba": p.start_lba,
                    "end_lba": p.end_lba,
                    "label": p.label,
                    "fs_type": p.fs_type,
                }
                for p in sorted(self.partitions, key=lambda item: item.number)
            ],
            "sfdisk_script": self.to_sfdisk_script(),
        }


class OperationAction(argparse.Action):
    def __init__(self, option_strings, dest, operation, **kwargs):
        self.operation = operation
        super().__init__(option_strings, dest, **kwargs)

    def __call__(self, parser, namespace, values, option_string=None):
        operations = getattr(namespace, self.dest, None) or []
        operations.append((self.operation, values))
        setattr(namespace, self.dest, operations)


def validate_plan_name(name: str) -> str:
    """Checks a saved-plan name and returns it, raising ValueError otherwise."""
    import re

    if not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", name) or name in (".", ".."):
        raise ValueError(
            "Plan names may only contain letters, digits, dots, dashes, and underscores"
        )
    return name


def plans_directory() -> str:
    home = os.environ.get("HOME")
    if not home:
        home = os.path.expanduser("~")
    return os.path.join(home, ".drift", "plans")


def save_named_plan(name: str, payload: str) -> str:
    """Stores a staged plan as JSON under the plans directory; returns its path."""
    validate_plan_name(name)
    directory = plans_directory()
    os.makedirs(directory, mode=0o700, exist_ok=True)
    path = os.path.join(directory, f"{name}.json")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(payload)
    return path


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="Drift by AArpotech 1",
        description="Generate a validated GPT partition transaction plan.",
    )
    parser.add_argument("--device", required=True, help="Target block device, e.g. /dev/loop0")
    parser.add_argument("--size-mib", type=int, required=True, help="Total device size in MiB")
    parser.add_argument(
        "--add",
        dest="operations",
        action=OperationAction,
        operation="create",
        metavar="NUM:MIB:LABEL:FS",
        help="Stage a partition creation, e.g. 1:64:boot:ext4",
    )
    parser.add_argument(
        "--delete",
        dest="operations",
        action=OperationAction,
        operation="delete",
        type=int,
        metavar="NUM",
        help="Stage deletion of a partition already in the plan",
    )
    parser.add_argument(
        "--resize",
        dest="operations",
        action=OperationAction,
        operation="resize",
        metavar="NUM:MIB",
        help="Stage a size change while retaining the partition start, label, and filesystem type",
    )
    parser.add_argument("--out", help="Write JSON plan to file instead of stdout")
    parser.add_argument(
        "--save-plan",
        metavar="NAME",
        help="Store the staged plan under this name in the plans directory (~/.drift/plans)",
    )
    args = parser.parse_args()

    plan = DiskPlan(device=args.device, size_bytes=args.size_mib * MIB)
    if not args.operations:
        parser.error("At least one --add, --delete, or --resize operation is required")

    try:
        for operation, value in args.operations:
            if operation == "create":
                num_s, mib_s, label, fs_type = value.split(":", 3)
                plan.add_partition(int(num_s), int(mib_s), label=label, fs_type=fs_type)
            elif operation == "delete":
                plan.delete_partition(value)
            elif operation == "resize":
                num_s, mib_s = value.split(":", 1)
                plan.resize_partition(int(num_s), int(mib_s))
        payload = json.dumps(plan.to_plan_dict(), indent=2, ensure_ascii=False) + "\n"
    except (ValueError, UnicodeEncodeError) as exc:
        parser.error(str(exc))

    if args.save_plan:
        try:
            saved_path = save_named_plan(args.save_plan, payload)
        except (ValueError, UnicodeEncodeError) as exc:
            parser.error(str(exc))
        print(f"Saved plan '{args.save_plan}' to {saved_path}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
