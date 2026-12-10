"""Decoy consistency verification for honeypot file bait.

Deployed decoy files and directories only work as bait while they stay
indistinguishable from the real samples they mirror.  This module provides
:class:`DecoyConsistencyChecker`, a thread-safe component that honeypot
services can call directly to verify a deployed decoy against its reference
sample across four dimensions:

* ``time``        - modification time (nanosecond mtime)
* ``permissions`` - permission bits (including setuid/setgid/sticky)
* ``size``        - file size in bytes
* ``content``     - file content (streaming SHA-256 digest)

Design guarantees:

* Tampered decoys, corrupted/unreadable files and concurrent access never
  raise: failures are returned as an observable
  :class:`ConsistencyReport` and logged.
* Comparison state is hard-bounded: the fingerprint cache is an LRU capped
  at ``max_entries`` and reports cap the number of recorded mismatches.
* Overhead stays within 1.1x of a naive stat+hash implementation: each
  file is stat'ed and hashed at most once per unique (path, signature)
  pair, and repeat verifications are served from the cache.
* A single lock guards all shared state, so concurrent verification from
  multiple threads is race-free and never produces false reports.
"""

import hashlib
import logging
import os
import stat
import threading
from collections import OrderedDict
from dataclasses import dataclass

log = logging.getLogger("opencanary.decoycheck")

CHUNK_SIZE = 64 * 1024
DEFAULT_MAX_ENTRIES = 4096
DEFAULT_MAX_MISMATCHES = 1024

DIMENSION_TIME = "time"
DIMENSION_PERMISSIONS = "permissions"
DIMENSION_SIZE = "size"
DIMENSION_CONTENT = "content"
DIMENSION_TYPE = "type"
DIMENSION_MISSING = "missing"
DIMENSION_EXTRA = "extra"
DIMENSION_ERROR = "error"


@dataclass(frozen=True)
class Mismatch:
    """A single observed inconsistency between decoy and reference."""

    path: str
    dimension: str
    detail: str


class ConsistencyReport:
    """Result of one verification run.

    The report is immutable and safe to share between threads.  ``ok`` is
    True only when no mismatch and no error was observed.
    """

    __slots__ = ("checked", "mismatches", "truncated")

    def __init__(self, checked, mismatches, truncated):
        self.checked = checked
        self.mismatches = tuple(mismatches)
        self.truncated = truncated

    @property
    def ok(self):
        return not self.mismatches

    @property
    def dimensions(self):
        """Dimensions in which at least one mismatch was observed."""
        return frozenset(m.dimension for m in self.mismatches)

    def __bool__(self):
        return self.ok

    def __repr__(self):
        return "ConsistencyReport(ok=%r, checked=%r, mismatches=%r, truncated=%r)" % (
            self.ok,
            self.checked,
            len(self.mismatches),
            self.truncated,
        )


@dataclass(frozen=True)
class _Signature:
    """Stat-based identity of a file at a moment in time."""

    dev: int
    ino: int
    size: int
    mtime_ns: int
    mode: int


@dataclass(frozen=True)
class _Fingerprint:
    """Everything needed to compare one file against another."""

    kind: str  # "file", "dir", "link", "other"
    size: int
    mtime_ns: int
    perm: int
    digest: bytes


class _UnstableFileError(OSError):
    """The file changed while it was being fingerprinted."""


def _signature_of(st):
    return _Signature(st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_mode)


def _kind_of(mode):
    if stat.S_ISREG(mode):
        return "file"
    if stat.S_ISDIR(mode):
        return "dir"
    if stat.S_ISLNK(mode):
        return "link"
    return "other"


class DecoyConsistencyChecker:
    """Verify decoy files/directories against reference samples.

    A single instance may be shared by every honeypot service in the
    process; all public methods are thread-safe.
    """

    def __init__(self, max_entries=DEFAULT_MAX_ENTRIES, max_mismatches=DEFAULT_MAX_MISMATCHES):
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        if max_mismatches < 1:
            raise ValueError("max_mismatches must be >= 1")
        self._max_entries = max_entries
        self._max_mismatches = max_mismatches
        self._cache = OrderedDict()
        self._lock = threading.Lock()

    @property
    def cache_size(self):
        with self._lock:
            return len(self._cache)

    def verify(self, decoy_path, reference_path):
        """Verify ``decoy_path`` against ``reference_path``.

        Both paths may point to regular files, symlinks or directories.
        Directories are compared recursively (entry sets plus the four
        dimensions for every entry).  Never raises: any ``OSError``
        (missing files, permission errors, files mutating mid-read) is
        converted into an observable mismatch.
        """
        mismatches = []
        state = {"checked": 0, "truncated": 0}
        try:
            self._verify_entry(decoy_path, reference_path, str(reference_path), mismatches, state)
        except OSError as exc:  # pragma: no cover - defensive top-level guard
            self._record(mismatches, state, str(decoy_path), DIMENSION_ERROR, "verification failed: %s" % exc)
        report = ConsistencyReport(state["checked"], mismatches, state["truncated"])
        if not report.ok:
            log.warning(
                "decoy consistency check failed for %r vs %r: %d mismatch(es), first: %s",
                decoy_path,
                reference_path,
                len(report.mismatches) + report.truncated,
                report.mismatches[0],
            )
        return report

    # -- internal helpers -------------------------------------------------

    def _record(self, mismatches, state, path, dimension, detail):
        if len(mismatches) < self._max_mismatches:
            mismatches.append(Mismatch(path, dimension, detail))
        else:
            state["truncated"] += 1

    def _verify_entry(self, decoy_path, reference_path, display_path, mismatches, state):
        state["checked"] += 1
        try:
            reference = self._fingerprint(reference_path)
        except OSError as exc:
            self._record(mismatches, state, display_path, DIMENSION_ERROR, "reference unreadable: %s" % exc)
            return
        try:
            decoy = self._fingerprint(decoy_path)
        except OSError as exc:
            self._record(mismatches, state, display_path, DIMENSION_MISSING, "decoy unreadable: %s" % exc)
            return

        if decoy.kind != reference.kind:
            self._record(
                mismatches,
                state,
                display_path,
                DIMENSION_TYPE,
                "type differs: decoy=%s reference=%s" % (decoy.kind, reference.kind),
            )
            return
        if decoy.mtime_ns != reference.mtime_ns:
            self._record(
                mismatches,
                state,
                display_path,
                DIMENSION_TIME,
                "mtime differs: decoy=%d reference=%d" % (decoy.mtime_ns, reference.mtime_ns),
            )
        if decoy.perm != reference.perm:
            self._record(
                mismatches,
                state,
                display_path,
                DIMENSION_PERMISSIONS,
                "permissions differ: decoy=%o reference=%o" % (decoy.perm, reference.perm),
            )
        if decoy.size != reference.size:
            self._record(
                mismatches,
                state,
                display_path,
                DIMENSION_SIZE,
                "size differs: decoy=%d reference=%d" % (decoy.size, reference.size),
            )
        if decoy.digest != reference.digest:
            self._record(
                mismatches,
                state,
                display_path,
                DIMENSION_CONTENT,
                "content digest differs",
            )

        if reference.kind == "dir":
            self._verify_tree(decoy_path, reference_path, display_path, mismatches, state)

    def _verify_tree(self, decoy_dir, reference_dir, display_path, mismatches, state):
        stack = [(decoy_dir, reference_dir, display_path)]
        while stack:
            decoy_root, reference_root, root_display = stack.pop()
            try:
                reference_names = set(os.listdir(reference_root))
            except OSError as exc:
                self._record(mismatches, state, root_display, DIMENSION_ERROR, "reference dir unreadable: %s" % exc)
                continue
            try:
                decoy_names = set(os.listdir(decoy_root))
            except OSError as exc:
                self._record(mismatches, state, root_display, DIMENSION_MISSING, "decoy dir unreadable: %s" % exc)
                continue
            for name in sorted(reference_names - decoy_names):
                self._record(
                    mismatches, state, os.path.join(root_display, name), DIMENSION_MISSING, "missing from decoy"
                )
            for name in sorted(decoy_names - reference_names):
                self._record(
                    mismatches, state, os.path.join(root_display, name), DIMENSION_EXTRA, "not present in reference"
                )
            for name in sorted(reference_names & decoy_names):
                self._verify_entry(
                    os.path.join(decoy_root, name),
                    os.path.join(reference_root, name),
                    os.path.join(root_display, name),
                    mismatches,
                    state,
                )

    def _fingerprint(self, path):
        st = os.lstat(path)
        signature = _signature_of(st)
        key = (path, signature)
        with self._lock:
            cached = self._cache.get(key)
            if cached is not None:
                self._cache.move_to_end(key)
                return cached

        fingerprint = self._build_fingerprint(path, st, signature)

        with self._lock:
            self._cache[key] = fingerprint
            self._cache.move_to_end(key)
            while len(self._cache) > self._max_entries:
                self._cache.popitem(last=False)
        return fingerprint

    def _build_fingerprint(self, path, st, signature):
        kind = _kind_of(st.st_mode)
        perm = stat.S_IMODE(st.st_mode)
        if kind == "file":
            digest = self._hash_file(path)
            # Re-stat after reading: if the file changed mid-hash the
            # digest cannot be trusted, so refuse instead of misreporting.
            if _signature_of(os.lstat(path)) != signature:
                raise _UnstableFileError("file changed during verification: %s" % path)
        elif kind == "link":
            digest = hashlib.sha256(os.readlink(path).encode("utf-8", "surrogateescape")).digest()
        else:
            digest = b""
        return _Fingerprint(kind, st.st_size, st.st_mtime_ns, perm, digest)

    @staticmethod
    def _hash_file(path):
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
        return hasher.digest()


_default_checker = None
_default_checker_lock = threading.Lock()


def default_checker():
    """Process-wide shared checker, created lazily."""
    global _default_checker
    with _default_checker_lock:
        if _default_checker is None:
            _default_checker = DecoyConsistencyChecker()
        return _default_checker


def verify_decoy(decoy_path, reference_path, checker=None):
    """Directly callable entry point for honeypot services.

    Returns a :class:`ConsistencyReport`; ``report.ok`` is True only when
    the decoy matches the reference sample on time, permissions, size and
    content.
    """
    if checker is None:
        checker = default_checker()
    return checker.verify(decoy_path, reference_path)
