import hashlib
import os
import shutil
import stat
import threading
import time
import unittest

from opencanary.decoycheck import (
    DIMENSION_CONTENT,
    DIMENSION_EXTRA,
    DIMENSION_MISSING,
    DIMENSION_PERMISSIONS,
    DIMENSION_SIZE,
    DIMENSION_TIME,
    DecoyConsistencyChecker,
    verify_decoy,
)


def _naive_verify(decoy_path, reference_path):
    """Baseline 'existing implementation': stat + full hash, no caching."""

    def fingerprint(path):
        st = os.stat(path)
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(65536), b""):
                hasher.update(chunk)
        return st.st_mtime_ns, stat.S_IMODE(st.st_mode), st.st_size, hasher.hexdigest()

    return fingerprint(decoy_path) == fingerprint(reference_path)


class DecoyConsistencyTestBase(unittest.TestCase):
    def setUp(self):
        import tempfile

        self.tmp = tempfile.mkdtemp(prefix="decoycheck-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.reference = os.path.join(self.tmp, "reference")
        self.decoy = os.path.join(self.tmp, "decoy")
        self.checker = DecoyConsistencyChecker()

    def _write_pair(self, name="sample.txt", data=b"x" * 4096, mode=0o640):
        ref = os.path.join(self.reference, name)
        os.makedirs(os.path.dirname(ref), exist_ok=True)
        with open(ref, "wb") as handle:
            handle.write(data)
        os.chmod(ref, mode)
        decoy = os.path.join(self.decoy, name)
        os.makedirs(os.path.dirname(decoy), exist_ok=True)
        shutil.copy2(ref, decoy)
        return decoy, ref

    def _write_tree_pair(self, names):
        for name in names:
            ref = os.path.join(self.reference, name)
            os.makedirs(os.path.dirname(ref), exist_ok=True)
            with open(ref, "wb") as handle:
                handle.write(name.encode() * 100)
            os.chmod(ref, 0o640)
        shutil.copytree(self.reference, self.decoy, copy_function=shutil.copy2)


class FourDimensionTests(DecoyConsistencyTestBase):
    def test_identical_file_passes(self):
        decoy, ref = self._write_pair()
        report = self.checker.verify(decoy, ref)
        self.assertTrue(report.ok, report.mismatches)
        self.assertEqual(report.checked, 1)

    def test_module_entry_point(self):
        decoy, ref = self._write_pair()
        self.assertTrue(verify_decoy(decoy, ref).ok)

    def test_tampered_mtime_rejected(self):
        decoy, ref = self._write_pair()
        st = os.stat(ref)
        os.utime(decoy, ns=(st.st_atime_ns, st.st_mtime_ns - 1_000_000_000))
        report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_TIME, report.dimensions)

    def test_tampered_permissions_rejected(self):
        decoy, ref = self._write_pair()
        os.chmod(decoy, 0o600)
        report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_PERMISSIONS, report.dimensions)

    def test_tampered_size_rejected(self):
        decoy, ref = self._write_pair()
        with open(decoy, "ab") as handle:
            handle.write(b"extra")
        report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_SIZE, report.dimensions)

    def test_tampered_content_rejected(self):
        decoy, ref = self._write_pair()
        with open(decoy, "r+b") as handle:
            handle.write(b"y")
        st = os.stat(ref)
        os.utime(decoy, ns=(st.st_atime_ns, st.st_mtime_ns))
        report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_CONTENT, report.dimensions)
        self.assertNotIn(DIMENSION_SIZE, report.dimensions)

    def test_identical_tree_passes(self):
        self._write_tree_pair(("a/one.txt", "a/two.txt", "b/c/three.txt"))
        report = self.checker.verify(self.decoy, self.reference)
        self.assertTrue(report.ok, report.mismatches)
        self.assertEqual(report.checked, 7)  # 3 files + 4 directories

    def test_tree_with_tampered_leaf_rejected(self):
        self._write_tree_pair(("a/one.txt", "a/two.txt"))
        decoy = os.path.join(self.decoy, "a", "two.txt")
        os.chmod(decoy, 0o777)
        report = self.checker.verify(self.decoy, self.reference)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_PERMISSIONS, report.dimensions)

    def test_tree_missing_and_extra_entries_rejected(self):
        self._write_tree_pair(("kept.txt", "gone.txt"))
        os.unlink(os.path.join(self.decoy, "gone.txt"))
        with open(os.path.join(self.decoy, "planted.txt"), "wb") as handle:
            handle.write(b"planted")
        report = self.checker.verify(self.decoy, self.reference)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_MISSING, report.dimensions)
        self.assertIn(DIMENSION_EXTRA, report.dimensions)


class RobustnessTests(DecoyConsistencyTestBase):
    def test_missing_decoy_does_not_raise(self):
        _, ref = self._write_pair()
        report = self.checker.verify(os.path.join(self.decoy, "nope.txt"), ref)
        self.assertFalse(report.ok)
        self.assertIn(DIMENSION_MISSING, report.dimensions)

    def test_missing_reference_does_not_raise(self):
        report = self.checker.verify(self.decoy, os.path.join(self.tmp, "absent"))
        self.assertFalse(report.ok)

    def test_unreadable_decoy_does_not_raise(self):
        decoy, ref = self._write_pair()
        os.chmod(decoy, 0)
        self.addCleanup(os.chmod, decoy, 0o640)
        report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)

    def test_type_confusion_rejected(self):
        _, ref = self._write_pair()
        os.makedirs(self.decoy, exist_ok=True)
        decoy = os.path.join(self.decoy, "sample.txt")
        if os.path.exists(decoy):
            os.unlink(decoy)
        os.mkdir(decoy)
        report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)

    def test_file_mutating_during_hash_refused(self):
        decoy, ref = self._write_pair(data=b"z" * (8 * 1024 * 1024))
        stop = threading.Event()

        def mutate():
            while not stop.is_set():
                with open(decoy, "r+b") as handle:
                    handle.seek(0)
                    handle.write(os.urandom(4096))

        worker = threading.Thread(target=mutate)
        worker.start()
        try:
            for _ in range(20):
                report = self.checker.verify(decoy, ref)
                # Never a crash and never a false "ok" while the decoy
                # content clearly differs from the reference.
                self.assertFalse(report.ok)
        finally:
            stop.set()
            worker.join()

    def test_rejection_is_logged(self):
        decoy, ref = self._write_pair()
        os.chmod(decoy, 0o600)
        with self.assertLogs("opencanary.decoycheck", level="WARNING") as captured:
            report = self.checker.verify(decoy, ref)
        self.assertFalse(report.ok)
        self.assertTrue(any("consistency check failed" in line for line in captured.output))


class BoundedStateTests(DecoyConsistencyTestBase):
    def test_cache_has_hard_upper_bound(self):
        checker = DecoyConsistencyChecker(max_entries=8)
        for index in range(100):
            decoy, ref = self._write_pair(name="f%03d.txt" % index)
            self.assertTrue(checker.verify(decoy, ref).ok)
            self.assertLessEqual(checker.cache_size, 8)
        self.assertEqual(checker.cache_size, 8)

    def test_mismatch_list_has_hard_upper_bound(self):
        checker = DecoyConsistencyChecker(max_mismatches=16)
        for index in range(50):
            decoy, _ = self._write_pair(name="f%03d.txt" % index)
            os.chmod(decoy, 0o777)
        report = checker.verify(self.decoy, self.reference)
        self.assertFalse(report.ok)
        self.assertLessEqual(len(report.mismatches), 16)
        self.assertGreater(report.truncated, 0)

    def test_invalid_bounds_rejected(self):
        with self.assertRaises(ValueError):
            DecoyConsistencyChecker(max_entries=0)
        with self.assertRaises(ValueError):
            DecoyConsistencyChecker(max_mismatches=0)


class ConcurrencyTests(DecoyConsistencyTestBase):
    def test_concurrent_verification_no_race_no_false_report(self):
        self._write_tree_pair(tuple("sub/f%02d.txt" % index for index in range(20)))
        checker = DecoyConsistencyChecker()
        errors = []
        results = []
        barrier = threading.Barrier(16)

        def work():
            try:
                barrier.wait(timeout=10)
                for _ in range(25):
                    results.append(checker.verify(self.decoy, self.reference).ok)
            except Exception as exc:  # noqa: BLE001 - recorded, asserted below
                errors.append(exc)

        threads = [threading.Thread(target=work) for _ in range(16)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(results), 16 * 25)
        self.assertTrue(all(results), "consistent tree must never be reported inconsistent")

    def test_concurrent_verification_of_tampered_tree_always_rejects(self):
        decoy, ref = self._write_pair()
        os.chmod(decoy, 0o600)
        checker = DecoyConsistencyChecker()
        outcomes = []

        def work():
            for _ in range(50):
                outcomes.append(checker.verify(decoy, ref).ok)

        threads = [threading.Thread(target=work) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        self.assertEqual(len(outcomes), 8 * 50)
        self.assertFalse(any(outcomes), "tampered decoy must never be reported consistent")


class PerformanceTests(DecoyConsistencyTestBase):
    def test_overhead_within_1_1x_of_naive_baseline(self):
        decoy, ref = self._write_pair(data=os.urandom(1024 * 1024))
        checker = DecoyConsistencyChecker()
        iterations = 60

        start = time.perf_counter()
        for _ in range(iterations):
            _naive_verify(decoy, ref)
        baseline = time.perf_counter() - start

        start = time.perf_counter()
        for _ in range(iterations):
            self.assertTrue(checker.verify(decoy, ref).ok)
        measured = time.perf_counter() - start

        self.assertLessEqual(
            measured,
            baseline * 1.1,
            "checker overhead %.3fs exceeds 1.1x naive baseline %.3fs" % (measured, baseline),
        )

    def test_single_pass_overhead_within_1_1x(self):
        # Even a cold (uncached) verification must stay within budget.
        decoy, ref = self._write_pair(data=os.urandom(8 * 1024 * 1024))
        iterations = 30

        def run_baseline():
            start = time.perf_counter()
            for _ in range(iterations):
                _naive_verify(decoy, ref)
            return time.perf_counter() - start

        def run_checker():
            start = time.perf_counter()
            for _ in range(iterations):
                checker = DecoyConsistencyChecker()
                self.assertTrue(checker.verify(decoy, ref).ok)
            return time.perf_counter() - start

        # Best-of-3 on both sides to absorb scheduler noise.
        baseline = min(run_baseline() for _ in range(3))
        measured = min(run_checker() for _ in range(3))

        self.assertLessEqual(
            measured,
            baseline * 1.1,
            "cold-cache overhead %.3fs exceeds 1.1x naive baseline %.3fs" % (measured, baseline),
        )


if __name__ == "__main__":
    unittest.main()
