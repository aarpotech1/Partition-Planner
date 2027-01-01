import json
import os
import tempfile
import unittest

from core.planner import DiskPlan, MIB, save_named_plan, validate_plan_name


class DiskPlanTests(unittest.TestCase):
    def setUp(self):
        self.plan = DiskPlan(device="/dev/loop0", size_bytes=256 * MIB)

    def test_create_delete_and_resize_are_staged_in_order(self):
        self.plan.add_partition(1, 64, label="boot")
        self.plan.add_partition(2, 128, label="root")
        self.plan.resize_partition(2, 96)
        self.plan.delete_partition(1)

        self.assertEqual([op["op"] for op in self.plan.ops], ["create", "create", "resize", "delete"])
        self.assertEqual([part.number for part in self.plan.partitions], [2])
        self.assertEqual(self.plan.partitions[0].label, "root")
        self.assertEqual(self.plan.partitions[0].end_lba - self.plan.partitions[0].start_lba + 1,
                         96 * MIB // self.plan.sector_size)

    def test_invalid_resize_does_not_change_plan_or_queue(self):
        self.plan.add_partition(1, 64)
        self.plan.add_partition(2, 64)
        old_parts = list(self.plan.partitions)
        old_ops = list(self.plan.ops)

        with self.assertRaisesRegex(ValueError, "overlaps"):
            self.plan.resize_partition(1, 128)

        self.assertEqual(self.plan.partitions, old_parts)
        self.assertEqual(self.plan.ops, old_ops)

    def test_duplicate_number_is_rejected_without_mutation(self):
        self.plan.add_partition(1, 32)
        old_ops = list(self.plan.ops)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.plan.add_partition(1, 16)
        self.assertEqual(len(self.plan.partitions), 1)
        self.assertEqual(self.plan.ops, old_ops)

    def test_delete_missing_partition_fails_without_mutation(self):
        with self.assertRaisesRegex(ValueError, "not in the staged plan"):
            self.plan.delete_partition(1)
        self.assertEqual(self.plan.ops, [])

    def test_out_of_bounds_create_is_rejected_without_mutation(self):
        with self.assertRaisesRegex(ValueError, "outside usable range"):
            self.plan.add_partition(1, 512)
        self.assertEqual(self.plan.partitions, [])
        self.assertEqual(self.plan.ops, [])

    def test_sfdisk_script_preserves_partition_numbers_and_labels(self):
        self.plan.add_partition(1, 32, label="boot")
        self.plan.add_partition(2, 32, label='root "data"')
        self.plan.delete_partition(1)

        script = self.plan.to_sfdisk_script()
        self.assertIn("/dev/loop0p2 : start=", script)
        self.assertIn(chr(92) + '"data"' + chr(92) + '"', script)
        self.assertNotIn("/dev/loop0p1 :", script)


class NamedPlanTests(unittest.TestCase):
    def test_save_named_plan_writes_json_to_plans_directory(self):
        with tempfile.TemporaryDirectory() as home:
            old_home = os.environ.get("HOME")
            os.environ["HOME"] = home
            try:
                plan = DiskPlan(device="/dev/loop0", size_bytes=256 * MIB)
                plan.add_partition(1, 64, label="boot")
                path = save_named_plan("example",
                                       json.dumps(plan.to_plan_dict(), indent=2) + "\n")
                self.assertIn(os.path.join(".drift", "plans", "example.json"), path)
                with open(path, encoding="utf-8") as fh:
                    self.assertEqual(json.load(fh)["device"], "/dev/loop0")
                mode = os.stat(path).st_mode & 0o777
                self.assertEqual(mode, 0o600)
            finally:
                if old_home is None:
                    del os.environ["HOME"]
                else:
                    os.environ["HOME"] = old_home

    def test_invalid_plan_names_are_rejected(self):
        for name in ("", "../evil", "a/b", "with space", ".", ".."):
            with self.assertRaises(ValueError):
                validate_plan_name(name)
        self.assertEqual(validate_plan_name("boot-1.0"), "boot-1.0")


if __name__ == "__main__":
    unittest.main()
