#!/usr/bin/env python3

"""Private local filesystem store for validated provider observations.

The store persists exactly one immutable semantic object for each
``(object_kind, semantic_sha256)`` and one small receipt for each
``(source, run_id)``.  Provider Result/Snapshot semantics remain owned by the
exactly pinned bb-toolkit ProviderObservationArtifact v1 implementation.

This module deliberately has no network, acceptance, delta, recon, retention,
or production workflow integration.
"""

from contextlib import contextmanager
import copy
import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import weakref


STORE_SCHEMA_VERSION = 1
RECEIPT_SCHEMA_VERSION = 1
STORE_NAMESPACE = f"v{STORE_SCHEMA_VERSION}"

TOOLKIT_BRANCH = "main"
TOOLKIT_HEAD = "17596611a298397eb26e01b14a6fe0264cc29492"

# The monitor root is never configurable: it is wherever this file actually
# lives, so the "store must be outside the repository" check follows the
# repository automatically and no operator can point it somewhere false.
REPOSITORY_ROOT = Path(__file__).resolve().parent

TOOLKIT_ROOT_ENV = "BB_TOOLKIT_ROOT"
# The only fallback, kept so the existing developer checkout keeps working.
# A production service must set BB_TOOLKIT_ROOT explicitly.
LEGACY_TOOLKIT_ROOT = Path("/home/mich45/bb-toolkit")

RESULT_OBJECT_KIND = "provider_normalization_result_v1"
SNAPSHOT_OBJECT_KIND = "normalized_source_snapshot_v1"
# The observation contract, pinned to the toolkit's artifact module. Only these
# two kinds may ever appear in a receipt's artifact reference.
OBJECT_KINDS = frozenset({RESULT_OBJECT_KIND, SNAPSHOT_OBJECT_KIND})
# Locally derived object kinds. They share the content-addressed object
# namespace and its immutability, but they are not observations and can never
# be referenced by a receipt.
ACCEPTED_VIEW_OBJECT_KIND = "accepted_source_view_v1"
LOCAL_OBJECT_KINDS = frozenset({ACCEPTED_VIEW_OBJECT_KIND})
STORE_OBJECT_KINDS = OBJECT_KINDS | LOCAL_OBJECT_KINDS

MAX_OBJECT_BYTES = 256 * 1024 * 1024
MAX_RECEIPT_BYTES = 32 * 1024
MAX_RAW_BYTES = 64 * 1024 * 1024
MAX_SOURCE_TEXT = 1024

DIRECTORY_MODE = 0o700
FILE_MODE = 0o600

GC_LOCK_NAME = "gc.lock"
CAPACITY_LOCK_NAME = "capacity.lock"

# The minimum filesystem headroom a writer must leave behind.  This is NOT a
# store quota, not a predicted store size and not a soft/hard data limit: no
# global store byte limit is set or implemented.  It only keeps a writer from
# consuming the last of the host's free space.
CAPACITY_RESERVE_BYTES = 2 * MAX_OBJECT_BYTES

RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
_READ_FLAGS = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
_WRITE_FLAGS = (
    os.O_WRONLY
    | os.O_CREAT
    | os.O_EXCL
    | os.O_CLOEXEC
    | os.O_NOFOLLOW
)

_RECEIPT_FIELDS = frozenset(
    {
        "artifact_ref",
        "observation_binding",
        "receipt_id",
        "receipt_schema_version",
        "run_id",
        "sizes",
        "source",
        "source_key",
        "status",
        "validated_by",
    }
)
_SOURCE_FIELDS = frozenset({"partition", "provider", "source_id"})
_ARTIFACT_REF_FIELDS = frozenset(
    {
        "artifact_schema_version",
        "binding_payload_sha256",
        "object_kind",
        "object_payload_sha256",
        "semantic_sha256",
    }
)
_VALIDATED_BY_FIELDS = frozenset({"toolkit_head"})
_STATUS_FIELDS = frozenset(
    {
        "completeness",
        "decision_status",
        "normalization_status",
        "transport_status",
    }
)
_SIZE_FIELDS = frozenset({"object_byte_count", "raw_byte_count"})


class ObservationStoreError(ValueError):
    """The store, receipt, filesystem, or toolkit boundary is invalid."""


class ObservationStoreCollisionError(ObservationStoreError):
    """An immutable key already exists with different content."""


class ObservationStoreCapacityError(ObservationStoreError):
    """The filesystem lacks the headroom this write would require."""


def resolve_toolkit_root(environ=None):
    """Return the immutable toolkit release root, fail-closed.

    ``BB_TOOLKIT_ROOT`` selects *where* the release lives; it never changes
    *what* is accepted there -- branch, exact HEAD, clean worktree and the
    absence of remotes are still verified by ``verify_pin``.  Resolution is
    deliberately lazy: a bad value must surface through the caller's normal
    error path rather than as a traceback while importing this module.

    A symlinked component is refused so that a release directory cannot be
    swapped underneath a running process; point the variable at the exact
    release, not at a "current" symlink.
    """

    environ = os.environ if environ is None else environ
    configured = environ.get(TOOLKIT_ROOT_ENV)
    if configured is None:
        return LEGACY_TOOLKIT_ROOT
    if not isinstance(configured, str) or not configured:
        raise ObservationStoreError("toolkit root override is empty")
    if not os.path.isabs(configured):
        raise ObservationStoreError("toolkit root override must be absolute")
    if os.path.normpath(configured) != configured:
        raise ObservationStoreError("toolkit root override is not canonical")
    path = Path(configured)
    components = path.parts[1:]
    if not components:
        raise ObservationStoreError("toolkit root override is a filesystem root")
    current = Path(path.parts[0])
    for component in components:
        current = current / component
        try:
            status = os.lstat(current)
        except OSError as exc:
            raise ObservationStoreError(
                "toolkit root override is unavailable"
            ) from exc
        if stat.S_ISLNK(status.st_mode):
            raise ObservationStoreError(
                "toolkit root override traverses a symlink"
            )
        if not stat.S_ISDIR(status.st_mode):
            raise ObservationStoreError("toolkit root override is not a directory")
    return path


def _canonical_bytes(document):
    try:
        return json.dumps(
            document,
            allow_nan=False,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ObservationStoreError("store document is not strict JSON") from exc


def _sha256_bytes(payload):
    digest = hashlib.sha256()
    digest.update(memoryview(payload))
    return digest.hexdigest()


def _expect_exact_fields(document, fields, *, label):
    if not isinstance(document, dict):
        raise ObservationStoreError(f"{label} must be an object")
    if set(document) != set(fields):
        raise ObservationStoreError(f"{label} fields do not match schema")


def _expect_sha(value, *, label):
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise ObservationStoreError(f"{label} must be SHA256")


def _expect_nonnegative_int(value, *, maximum, label):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ObservationStoreError(f"{label} must be an integer")
    if value < 0 or value > maximum:
        raise ObservationStoreError(f"{label} is outside the store bound")


def _validate_source_identity(source):
    _expect_exact_fields(source, _SOURCE_FIELDS, label="source identity")
    result = {}
    for field in sorted(_SOURCE_FIELDS):
        value = source[field]
        if (
            not isinstance(value, str)
            or not value
            or len(value) > MAX_SOURCE_TEXT
            or any(ord(character) < 32 or ord(character) == 127 for character in value)
        ):
            raise ObservationStoreError("source identity is invalid")
        result[field] = value
    return result


def _source_key(source):
    return hashlib.sha256(_canonical_bytes(_validate_source_identity(source))).hexdigest()


def _receipt_id(source_key, run_id):
    return hashlib.sha256(
        _canonical_bytes(
            {
                "receipt_schema_version": RECEIPT_SCHEMA_VERSION,
                "run_id": run_id,
                "source_key": source_key,
            }
        )
    ).hexdigest()


def _validate_run_id(run_id):
    if not isinstance(run_id, str) or not RUN_ID_RE.fullmatch(run_id):
        raise ObservationStoreError("run_id is invalid")
    return run_id


def _mode(st):
    return stat.S_IMODE(st.st_mode)


def _validate_directory_stat(st, *, label, exact_owner=True, exact_mode=True):
    if not stat.S_ISDIR(st.st_mode):
        raise ObservationStoreError(f"{label} is not a directory")
    if exact_owner and st.st_uid != os.geteuid():
        raise ObservationStoreError(f"{label} owner is invalid")
    if exact_mode and _mode(st) != DIRECTORY_MODE:
        raise ObservationStoreError(f"{label} mode is invalid")


def _validate_regular_stat(st, *, label, maximum=None):
    if not stat.S_ISREG(st.st_mode):
        raise ObservationStoreError(f"{label} is not a regular file")
    if st.st_uid != os.geteuid():
        raise ObservationStoreError(f"{label} owner is invalid")
    if _mode(st) != FILE_MODE:
        raise ObservationStoreError(f"{label} mode is invalid")
    if maximum is not None and st.st_size > maximum:
        raise ObservationStoreError(f"{label} exceeds its size bound")


def _entry_exists(parent_fd, name, *, label):
    try:
        os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise ObservationStoreError(f"{label} cannot be inspected") from exc
    return True


def _read_bounded_regular(fd, expected_size, maximum, *, label):
    if expected_size > maximum:
        raise ObservationStoreError(f"{label} exceeds its size bound")
    buffer = bytearray(expected_size)
    view = memoryview(buffer)
    offset = 0
    try:
        while offset < expected_size:
            count = os.readv(fd, [view[offset:]])
            if count <= 0:
                raise ObservationStoreError(f"{label} is truncated")
            offset += count
        if os.read(fd, 1):
            raise ObservationStoreError(f"{label} exceeds its recorded size")
    finally:
        del view
    return bytes(buffer)


class _ToolkitArtifactCodec:
    """Narrow adapter to the exact pinned toolkit Artifact v1 API."""

    def __init__(self, root=None, head=TOOLKIT_HEAD):
        self.root = Path(root) if root is not None else resolve_toolkit_root()
        self.head = head
        self.pi_root = self.root / "program-intelligence"
        self._artifact_module = None
        self._jsonio_module = None
        self.verify_pin()
        self._load_modules()

    def _git(self, *args):
        environment = {
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_OPTIONAL_LOCKS": "0",
            "LANG": "C",
            "LC_ALL": "C",
            "PATH": "/usr/bin:/bin",
        }
        try:
            completed = subprocess.run(
                [
                    "/usr/bin/git",
                    # A production release is deliberately owned by root while
                    # the service runs as someone else, which git refuses by
                    # default.  Trusting exactly this one already-validated
                    # root keeps the release root-owned and needs no global or
                    # system git configuration -- neither of which this
                    # environment can even reach.
                    "-c",
                    f"safe.directory={self.root}",
                    "-C",
                    str(self.root),
                    *args,
                ],
                check=False,
                capture_output=True,
                env=environment,
                text=True,
                timeout=10,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ObservationStoreError("toolkit pin verification failed") from exc
        if completed.returncode != 0:
            raise ObservationStoreError("toolkit pin verification failed")
        return completed.stdout.strip()

    def verify_pin(self):
        if not self.root.is_absolute() or not self.root.is_dir():
            raise ObservationStoreError("toolkit root is invalid")
        if self._git("branch", "--show-current") != TOOLKIT_BRANCH:
            raise ObservationStoreError("toolkit branch mismatch")
        if self._git("rev-parse", "HEAD") != self.head:
            raise ObservationStoreError("toolkit HEAD mismatch")
        if self._git("status", "--porcelain=v1", "--untracked-files=all"):
            raise ObservationStoreError("toolkit worktree is not clean")
        if self._git("remote"):
            raise ObservationStoreError("toolkit remotes are not allowed")

    def _load_modules(self):
        expected_artifact = (
            self.pi_root / "bbprogram" / "observation_artifact.py"
        ).resolve()
        expected_jsonio = (self.pi_root / "bbprogram" / "jsonio.py").resolve()
        if not expected_artifact.is_file() or not expected_jsonio.is_file():
            raise ObservationStoreError("toolkit artifact API is missing")

        inserted = False
        pi_text = str(self.pi_root)
        if pi_text not in sys.path:
            sys.path.insert(0, pi_text)
            inserted = True
        try:
            artifact_module = importlib.import_module("bbprogram.observation_artifact")
            jsonio_module = importlib.import_module("bbprogram.jsonio")
        except Exception as exc:
            raise ObservationStoreError("toolkit artifact API import failed") from exc
        finally:
            if inserted:
                try:
                    sys.path.remove(pi_text)
                except ValueError:
                    pass

        if Path(artifact_module.__file__).resolve() != expected_artifact:
            raise ObservationStoreError("toolkit artifact API resolved outside pin")
        if Path(jsonio_module.__file__).resolve() != expected_jsonio:
            raise ObservationStoreError("toolkit JSON API resolved outside pin")
        if frozenset(artifact_module.OBJECT_KINDS) != OBJECT_KINDS:
            raise ObservationStoreError("toolkit object-kind contract mismatch")
        self._artifact_module = artifact_module
        self._jsonio_module = jsonio_module

    def validate(self, artifact):
        self.verify_pin()
        try:
            return self._artifact_module.validate_observation_artifact(artifact)
        except Exception as exc:
            raise ObservationStoreError("observation artifact validation failed") from exc

    def canonical_payload(self, artifact):
        try:
            return self._artifact_module.canonical_semantic_object_bytes(artifact)
        except Exception as exc:
            raise ObservationStoreError("semantic object serialization failed") from exc

    def reconstruct(self, artifact):
        try:
            return self._artifact_module.reconstruct_observation(artifact)
        except Exception as exc:
            raise ObservationStoreError("observation reconstruction failed") from exc

    def loads(self, text):
        try:
            return self._jsonio_module.loads(text)
        except Exception as exc:
            raise ObservationStoreError("stored JSON is invalid") from exc


class FilesystemObservationStore:
    """FilesystemObservationStore v1 with immutable CAS and strict receipts."""

    def __init__(
        self,
        root,
        *,
        _fault_hook=None,
        _max_object_bytes=MAX_OBJECT_BYTES,
        _max_receipt_bytes=MAX_RECEIPT_BYTES,
        _codec=None,
    ):
        self.root = self._validate_root_path(root)
        self._fault_hook = _fault_hook
        self._max_object_bytes = self._bounded_test_limit(
            _max_object_bytes, MAX_OBJECT_BYTES, "object"
        )
        self._max_receipt_bytes = self._bounded_test_limit(
            _max_receipt_bytes, MAX_RECEIPT_BYTES, "receipt"
        )
        self._codec = _codec if _codec is not None else _ToolkitArtifactCodec()
        root_fd = self._open_or_create_root(self.root)
        self._root_fd = root_fd
        self._root_finalizer = weakref.finalize(self, os.close, root_fd)
        self._initialize_layout()

    @staticmethod
    def _bounded_test_limit(value, hard_maximum, label):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ObservationStoreError(f"{label} bound must be an integer")
        if value <= 0 or value > hard_maximum:
            raise ObservationStoreError(f"{label} bound exceeds hard maximum")
        return value

    @staticmethod
    def _validate_root_path(root):
        if not isinstance(root, (str, os.PathLike)):
            raise ObservationStoreError("store root must be a path")
        raw = os.fspath(root)
        if not os.path.isabs(raw):
            raise ObservationStoreError("store root must be absolute")
        path = Path(raw)
        if any(part in (".", "..") for part in path.parts[1:]):
            raise ObservationStoreError("store root contains path traversal")
        normalized = Path(os.path.normpath(raw))

        for protected in (REPOSITORY_ROOT, resolve_toolkit_root()):
            protected = protected.resolve()
            try:
                normalized.relative_to(protected)
            except ValueError:
                pass
            else:
                raise ObservationStoreError("store root must be outside repositories")
            try:
                protected.relative_to(normalized)
            except ValueError:
                pass
            else:
                raise ObservationStoreError("store root must not contain repositories")
        return normalized

    @staticmethod
    def _open_or_create_root(path):
        parts = path.parts[1:]
        if not parts:
            raise ObservationStoreError("filesystem root cannot be the store root")
        current_fd = os.open("/", _DIR_FLAGS)
        try:
            for index, component in enumerate(parts):
                final = index == len(parts) - 1
                try:
                    next_fd = os.open(component, _DIR_FLAGS, dir_fd=current_fd)
                except FileNotFoundError:
                    if not final:
                        raise ObservationStoreError(
                            "store root parent does not exist"
                        ) from None
                    _validate_directory_stat(
                        os.fstat(current_fd), label="store root parent"
                    )
                    try:
                        os.mkdir(component, DIRECTORY_MODE, dir_fd=current_fd)
                    except FileExistsError:
                        pass
                    else:
                        os.chmod(
                            component,
                            DIRECTORY_MODE,
                            dir_fd=current_fd,
                            follow_symlinks=False,
                        )
                        os.fsync(current_fd)
                    try:
                        next_fd = os.open(component, _DIR_FLAGS, dir_fd=current_fd)
                    except OSError as exc:
                        raise ObservationStoreError("store root creation failed") from exc
                except OSError as exc:
                    raise ObservationStoreError("store root path is unsafe") from exc
                os.close(current_fd)
                current_fd = next_fd
            _validate_directory_stat(os.fstat(current_fd), label="store root")
            return current_fd
        except Exception:
            os.close(current_fd)
            raise

    def _initialize_layout(self):
        root = os.dup(self._root_fd)
        try:
            with self._directory(root, STORE_NAMESPACE, create=True) as v1:
                for name in ("locks", "objects", "sources"):
                    with self._directory(v1, name, create=True) as child:
                        if name == "locks":
                            # Both locks must exist before any writer or
                            # collector needs them, so a read-only collector
                            # never has to create one.
                            for lock_name, label in (
                                (GC_LOCK_NAME, "GC lock"),
                                (CAPACITY_LOCK_NAME, "capacity lock"),
                            ):
                                os.close(
                                    self._open_lock_file(child, lock_name, label)
                                )
        finally:
            os.close(root)

    def _call_hook(self, name):
        if self._fault_hook is not None:
            self._fault_hook(name)

    @contextmanager
    def _directory(self, parent_fd, name, *, create):
        if not isinstance(name, str) or not name or "/" in name or name in (".", ".."):
            raise ObservationStoreError("store path component is invalid")
        try:
            child_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
        except FileNotFoundError:
            if not create:
                raise ObservationStoreError("store directory is missing") from None
            try:
                os.mkdir(name, DIRECTORY_MODE, dir_fd=parent_fd)
            except FileExistsError:
                pass
            else:
                os.chmod(
                    name,
                    DIRECTORY_MODE,
                    dir_fd=parent_fd,
                    follow_symlinks=False,
                )
                os.fsync(parent_fd)
            try:
                child_fd = os.open(name, _DIR_FLAGS, dir_fd=parent_fd)
            except OSError as exc:
                raise ObservationStoreError("store directory creation failed") from exc
        except OSError as exc:
            raise ObservationStoreError("store directory is unsafe") from exc
        try:
            _validate_directory_stat(os.fstat(child_fd), label="store directory")
            yield child_fd
        finally:
            os.close(child_fd)

    @contextmanager
    def _path_directory(self, parts, *, create):
        current = os.dup(self._root_fd)
        try:
            for component in parts:
                with self._directory(current, component, create=create) as child:
                    next_fd = os.dup(child)
                os.close(current)
                current = next_fd
            yield current
        finally:
            os.close(current)

    @staticmethod
    def _open_regular(parent_fd, name, *, maximum, label):
        try:
            before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            raise ObservationStoreError(f"{label} is missing") from None
        except OSError as exc:
            raise ObservationStoreError(f"{label} cannot be inspected") from exc
        _validate_regular_stat(before, label=label, maximum=maximum)
        try:
            fd = os.open(name, _READ_FLAGS, dir_fd=parent_fd)
        except OSError as exc:
            raise ObservationStoreError(f"{label} cannot be opened safely") from exc
        try:
            after = os.fstat(fd)
            _validate_regular_stat(after, label=label, maximum=maximum)
            if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                raise ObservationStoreError(f"{label} changed during open")
            return fd, after
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _write_all(fd, payload, *, halfway_hook=None):
        view = memoryview(payload)
        offset = 0
        fired = False
        halfway = max(1, len(view) // 2)
        while offset < len(view):
            written = os.write(fd, view[offset:])
            if written <= 0:
                raise ObservationStoreError("store write made no progress")
            offset += written
            if halfway_hook is not None and not fired and offset >= halfway:
                fired = True
                halfway_hook()

    @staticmethod
    def _temporary_name(prefix):
        return f".{prefix}.tmp-{os.getpid()}-{secrets.token_hex(16)}"

    def _object_directory(self, object_kind, semantic_sha, *, create):
        if object_kind not in STORE_OBJECT_KINDS:
            raise ObservationStoreError("object kind is unsupported")
        _expect_sha(semantic_sha, label="semantic SHA")
        return self._path_directory(
            (STORE_NAMESPACE, "objects", object_kind, "sha256", semantic_sha[:2]),
            create=create,
        )

    def _receipt_directory(self, source_key, *, create):
        _expect_sha(source_key, label="source key")
        return self._path_directory(
            (STORE_NAMESPACE, "sources", source_key, "receipts"), create=create
        )

    def _verify_existing_object(self, parent_fd, name, expected_payload, expected_sha):
        fd, st = self._open_regular(
            parent_fd,
            name,
            maximum=self._max_object_bytes,
            label="semantic object",
        )
        view = memoryview(expected_payload)
        try:
            if st.st_size != len(view):
                raise ObservationStoreCollisionError("semantic object collision")
            digest = hashlib.sha256()
            offset = 0
            while offset < len(view):
                chunk = os.read(fd, min(1024 * 1024, len(view) - offset))
                if not chunk:
                    raise ObservationStoreError("semantic object is truncated")
                digest.update(chunk)
                if chunk != view[offset : offset + len(chunk)]:
                    raise ObservationStoreCollisionError("semantic object collision")
                offset += len(chunk)
            if os.read(fd, 1):
                raise ObservationStoreCollisionError("semantic object collision")
            if digest.hexdigest() != expected_sha:
                raise ObservationStoreCollisionError("semantic object collision")
        finally:
            os.close(fd)

    def _ensure_object(self, artifact_ref, payload):
        object_kind = artifact_ref["object_kind"]
        semantic_sha = artifact_ref["semantic_sha256"]
        payload_sha = artifact_ref["object_payload_sha256"]
        filename = f"{semantic_sha}.json"
        if len(payload) > self._max_object_bytes:
            raise ObservationStoreError("semantic object exceeds 256 MiB bound")
        if _sha256_bytes(payload) != payload_sha:
            raise ObservationStoreError("semantic object payload SHA mismatch")

        with self._object_directory(object_kind, semantic_sha, create=True) as parent_fd:
            if _entry_exists(parent_fd, filename, label="semantic object"):
                self._verify_existing_object(parent_fd, filename, payload, payload_sha)
                return False

            temporary = self._temporary_name("object")
            fd = None
            linked = False
            try:
                fd = os.open(temporary, _WRITE_FLAGS, FILE_MODE, dir_fd=parent_fd)
                os.fchmod(fd, FILE_MODE)
                self._write_all(fd, payload)
                self._call_hook("before_object_fsync")
                os.fsync(fd)
                self._call_hook("after_object_fsync_before_link")
                try:
                    os.link(
                        temporary,
                        filename,
                        src_dir_fd=parent_fd,
                        dst_dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
                    linked = True
                except FileExistsError:
                    pass
            finally:
                if fd is not None:
                    os.close(fd)
                try:
                    os.unlink(temporary, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass

            if linked:
                os.fsync(parent_fd)
            self._verify_existing_object(parent_fd, filename, payload, payload_sha)
            return linked

    def _read_object_payload(self, artifact_ref, expected_size):
        object_kind = artifact_ref["object_kind"]
        semantic_sha = artifact_ref["semantic_sha256"]
        payload_sha = artifact_ref["object_payload_sha256"]
        filename = f"{semantic_sha}.json"
        with self._object_directory(object_kind, semantic_sha, create=False) as parent_fd:
            fd, st = self._open_regular(
                parent_fd,
                filename,
                maximum=self._max_object_bytes,
                label="semantic object",
            )
            try:
                if st.st_size != expected_size:
                    raise ObservationStoreError("semantic object size mismatch")
                buffer = bytearray(st.st_size)
                view = memoryview(buffer)
                offset = 0
                while offset < st.st_size:
                    count = os.readv(fd, [view[offset:]])
                    if count <= 0:
                        raise ObservationStoreError("semantic object is truncated")
                    offset += count
                if os.read(fd, 1):
                    raise ObservationStoreError("semantic object exceeds recorded size")
            finally:
                os.close(fd)
        if _sha256_bytes(buffer) != payload_sha:
            raise ObservationStoreError("semantic object payload SHA mismatch")
        try:
            text = buffer.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ObservationStoreError("semantic object is not UTF-8") from exc
        finally:
            del view
            del buffer
        semantic_object = self._codec.loads(text)
        del text
        if not isinstance(semantic_object, dict):
            raise ObservationStoreError("semantic object root is invalid")
        return semantic_object

    @staticmethod
    def _open_lock_file(parent_fd, name, label):
        fd = None
        try:
            try:
                fd = os.open(
                    name,
                    os.O_RDWR
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_CLOEXEC
                    | os.O_NOFOLLOW,
                    FILE_MODE,
                    dir_fd=parent_fd,
                )
                os.fchmod(fd, FILE_MODE)
                os.fsync(fd)
                os.fsync(parent_fd)
            except FileExistsError:
                before = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
                _validate_regular_stat(before, label=label, maximum=0)
                fd = os.open(
                    name,
                    os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                    dir_fd=parent_fd,
                )
                after = os.fstat(fd)
                _validate_regular_stat(after, label=label, maximum=0)
                if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
                    raise ObservationStoreError(f"{label} changed during open")
            _validate_regular_stat(os.fstat(fd), label=label, maximum=0)
            return fd
        except ObservationStoreError:
            if fd is not None:
                os.close(fd)
            raise
        except OSError as exc:
            if fd is not None:
                os.close(fd)
            raise ObservationStoreError(f"{label} cannot be opened") from exc

    @contextmanager
    def _flock(self, name, *, label, operation, hook):
        with self._path_directory((STORE_NAMESPACE, "locks"), create=True) as parent_fd:
            fd = self._open_lock_file(parent_fd, name, label)
            try:
                fcntl.flock(fd, operation)
            except OSError as exc:
                os.close(fd)
                raise ObservationStoreError(f"{label} operation failed") from exc
            try:
                self._call_hook(hook)
                yield
            finally:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                finally:
                    os.close(fd)

    @contextmanager
    def gc_shared_lock(self):
        """Hold the shared GC lock.

        Every writer holds this while publishing, so the read-only collector,
        which needs it exclusively and non-blocking, can never observe a
        half-published object, receipt or pin.  Writers always take this before
        any source lock; nothing ever takes it in the other order.
        """

        with self._flock(
            GC_LOCK_NAME,
            label="GC lock",
            operation=fcntl.LOCK_SH,
            hook="after_gc_shared_lock",
        ):
            yield

    @contextmanager
    def capacity_lock(self):
        """Serialize the capacity check and the write it admits.

        Two writers must not both measure the same free space, both pass, and
        then both write.  Holding this exclusively from the check until the
        publication is the simplest correct answer; it is not a reservation
        ledger and not a quota.  Writers always take it after the shared GC
        lock and before any source lock.
        """

        with self._flock(
            CAPACITY_LOCK_NAME,
            label="capacity lock",
            operation=fcntl.LOCK_EX,
            hook="after_capacity_lock",
        ):
            yield

    def _available_bytes(self):
        try:
            status = os.fstatvfs(self._root_fd)
        except OSError as exc:
            raise ObservationStoreError("store capacity cannot be measured") from exc
        # Space available to this user, never the root-only reserve.
        return status.f_bavail * status.f_frsize

    def assert_capacity(self, prospective_write_bytes):
        """Refuse a write that would not leave the reserve behind.

        Deliberately conservative: an idempotent rewrite is counted as if it
        were new, so the guard may refuse a write that would not actually grow
        the store.  That false negative is safe and not worth extra code.
        """

        _expect_nonnegative_int(
            prospective_write_bytes,
            maximum=MAX_OBJECT_BYTES + MAX_RECEIPT_BYTES,
            label="prospective write",
        )
        required = prospective_write_bytes + CAPACITY_RESERVE_BYTES
        available = self._available_bytes()
        if available < required:
            raise ObservationStoreCapacityError(
                "store capacity guard refused the write "
                f"required_bytes={required} available_bytes={available} "
                f"reserve_bytes={CAPACITY_RESERVE_BYTES}"
            )

    @contextmanager
    def _source_lock(self, source_key):
        _expect_sha(source_key, label="source key")
        with self._flock(
            f"{source_key}.lock",
            label="source lock",
            operation=fcntl.LOCK_EX,
            hook="after_source_lock",
        ):
            yield

    def _publish_receipt(self, source_key, receipt_id, receipt_bytes):
        if len(receipt_bytes) > self._max_receipt_bytes:
            raise ObservationStoreError("receipt exceeds 32 KiB bound")
        with self._receipt_directory(source_key, create=True) as parent_fd:
            filename = f"{receipt_id}.json"
            if _entry_exists(parent_fd, filename, label="observation receipt"):
                fd, st = self._open_regular(
                    parent_fd,
                    filename,
                    maximum=self._max_receipt_bytes,
                    label="observation receipt",
                )
                try:
                    existing = _read_bounded_regular(
                        fd,
                        st.st_size,
                        self._max_receipt_bytes,
                        label="observation receipt",
                    )
                finally:
                    os.close(fd)
                if st.st_size != len(receipt_bytes) or existing != receipt_bytes:
                    raise ObservationStoreCollisionError("observation receipt collision")
                return False

            temporary = self._temporary_name("receipt")
            fd = None
            linked = False
            try:
                fd = os.open(temporary, _WRITE_FLAGS, FILE_MODE, dir_fd=parent_fd)
                os.fchmod(fd, FILE_MODE)
                self._write_all(
                    fd,
                    receipt_bytes,
                    halfway_hook=lambda: self._call_hook("during_receipt_write"),
                )
                os.fsync(fd)
                try:
                    os.link(
                        temporary,
                        filename,
                        src_dir_fd=parent_fd,
                        dst_dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
                    linked = True
                except FileExistsError:
                    pass
            finally:
                if fd is not None:
                    os.close(fd)
                try:
                    os.unlink(temporary, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
            if linked:
                os.fsync(parent_fd)
            else:
                fd, st = self._open_regular(
                    parent_fd,
                    filename,
                    maximum=self._max_receipt_bytes,
                    label="observation receipt",
                )
                try:
                    existing = _read_bounded_regular(
                        fd,
                        st.st_size,
                        self._max_receipt_bytes,
                        label="observation receipt",
                    )
                finally:
                    os.close(fd)
                if st.st_size != len(receipt_bytes) or existing != receipt_bytes:
                    raise ObservationStoreCollisionError("observation receipt collision")
            return linked

    def _read_receipt(self, source_key, receipt_id):
        _expect_sha(receipt_id, label="receipt ID")
        with self._receipt_directory(source_key, create=False) as parent_fd:
            fd, st = self._open_regular(
                parent_fd,
                f"{receipt_id}.json",
                maximum=self._max_receipt_bytes,
                label="observation receipt",
            )
            try:
                payload = _read_bounded_regular(
                    fd,
                    st.st_size,
                    self._max_receipt_bytes,
                    label="observation receipt",
                )
            finally:
                os.close(fd)
        if len(payload) != st.st_size:
            raise ObservationStoreError("observation receipt is truncated")
        try:
            text = payload.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ObservationStoreError("observation receipt is not UTF-8") from exc
        receipt = self._codec.loads(text)
        if not isinstance(receipt, dict):
            raise ObservationStoreError("observation receipt root is invalid")
        return receipt

    @staticmethod
    def _source_from_document(document, object_kind):
        if object_kind == RESULT_OBJECT_KIND:
            source = document.get("source") if isinstance(document, dict) else None
        elif object_kind == SNAPSHOT_OBJECT_KIND:
            source = document
        else:
            raise ObservationStoreError("object kind is unsupported")
        if not isinstance(source, dict):
            raise ObservationStoreError("validated observation source is invalid")
        return _validate_source_identity(
            {
                "provider": source.get("provider"),
                "source_id": source.get("source_id"),
                "partition": source.get("partition"),
            }
        )

    @staticmethod
    def _status_for(document, object_kind):
        if object_kind == RESULT_OBJECT_KIND:
            completeness = document.get("completeness")
            if completeness is True:
                return {
                    "completeness": True,
                    "decision_status": "NOT_EVALUATED",
                    "normalization_status": "COMPLETE_CANDIDATE",
                    "transport_status": "FETCHED",
                }
            if completeness is False:
                return {
                    "completeness": False,
                    "decision_status": "HOLD",
                    "normalization_status": "INCOMPLETE_CANDIDATE",
                    "transport_status": "FETCHED",
                }
            raise ObservationStoreError("result completeness is invalid")
        if object_kind == SNAPSHOT_OBJECT_KIND:
            return {
                "completeness": True,
                "decision_status": "NOT_EVALUATED",
                "normalization_status": "COMPLETE_CANDIDATE",
                "transport_status": "FETCHED",
            }
        raise ObservationStoreError("object kind is unsupported")

    def _build_receipt(
        self,
        artifact,
        document,
        *,
        run_id,
        toolkit_head,
        raw_byte_count,
        object_byte_count,
    ):
        source = self._source_from_document(document, artifact["object_kind"])
        source_key = _source_key(source)
        receipt_id = _receipt_id(source_key, run_id)
        return {
            "artifact_ref": {
                "artifact_schema_version": artifact["artifact_schema_version"],
                "binding_payload_sha256": artifact["binding_payload_sha256"],
                "object_kind": artifact["object_kind"],
                "object_payload_sha256": artifact["object_payload_sha256"],
                "semantic_sha256": artifact["semantic_sha256"],
            },
            "observation_binding": copy.deepcopy(artifact["observation_binding"]),
            "receipt_id": receipt_id,
            "receipt_schema_version": RECEIPT_SCHEMA_VERSION,
            "run_id": run_id,
            "sizes": {
                "object_byte_count": object_byte_count,
                "raw_byte_count": raw_byte_count,
            },
            "source": source,
            "source_key": source_key,
            "status": self._status_for(document, artifact["object_kind"]),
            "validated_by": {"toolkit_head": toolkit_head},
        }

    def _validate_receipt(self, receipt, *, expected_source=None, expected_id=None):
        _expect_exact_fields(receipt, _RECEIPT_FIELDS, label="observation receipt")
        if (
            isinstance(receipt["receipt_schema_version"], bool)
            or not isinstance(receipt["receipt_schema_version"], int)
            or receipt["receipt_schema_version"] != RECEIPT_SCHEMA_VERSION
        ):
            raise ObservationStoreError("receipt schema version is invalid")
        run_id = _validate_run_id(receipt["run_id"])
        source = _validate_source_identity(receipt["source"])
        source_key = _source_key(source)
        if receipt["source_key"] != source_key:
            raise ObservationStoreError("receipt source key mismatch")
        if expected_source is not None and source != expected_source:
            raise ObservationStoreError("receipt source identity mismatch")
        expected_receipt_id = _receipt_id(source_key, run_id)
        if receipt["receipt_id"] != expected_receipt_id:
            raise ObservationStoreError("receipt ID mismatch")
        if expected_id is not None and receipt["receipt_id"] != expected_id:
            raise ObservationStoreError("receipt path identity mismatch")

        ref = receipt["artifact_ref"]
        _expect_exact_fields(ref, _ARTIFACT_REF_FIELDS, label="artifact reference")
        if (
            isinstance(ref["artifact_schema_version"], bool)
            or not isinstance(ref["artifact_schema_version"], int)
            or ref["artifact_schema_version"] != 1
        ):
            raise ObservationStoreError("artifact reference version is invalid")
        if ref["object_kind"] not in OBJECT_KINDS:
            raise ObservationStoreError("artifact reference kind is unsupported")
        for field in (
            "binding_payload_sha256",
            "object_payload_sha256",
            "semantic_sha256",
        ):
            _expect_sha(ref[field], label=field)

        _expect_exact_fields(
            receipt["validated_by"], _VALIDATED_BY_FIELDS, label="validator receipt"
        )
        if receipt["validated_by"]["toolkit_head"] != TOOLKIT_HEAD:
            raise ObservationStoreError("receipt toolkit HEAD mismatch")

        _expect_exact_fields(receipt["status"], _STATUS_FIELDS, label="receipt status")
        _expect_exact_fields(receipt["sizes"], _SIZE_FIELDS, label="receipt sizes")
        _expect_nonnegative_int(
            receipt["sizes"]["raw_byte_count"],
            maximum=MAX_RAW_BYTES,
            label="raw byte count",
        )
        _expect_nonnegative_int(
            receipt["sizes"]["object_byte_count"],
            maximum=self._max_object_bytes,
            label="object byte count",
        )
        if not isinstance(receipt["observation_binding"], dict):
            raise ObservationStoreError("observation binding must be an object")
        return source

    def _load_unlocked(self, source, receipt_id):
        source_key = _source_key(source)
        receipt = self._read_receipt(source_key, receipt_id)
        self._validate_receipt(receipt, expected_source=source, expected_id=receipt_id)
        ref = receipt["artifact_ref"]
        semantic_object = self._read_object_payload(
            ref, receipt["sizes"]["object_byte_count"]
        )
        artifact = {
            "artifact_schema_version": ref["artifact_schema_version"],
            "binding_payload_sha256": ref["binding_payload_sha256"],
            "object_kind": ref["object_kind"],
            "object_payload_sha256": ref["object_payload_sha256"],
            "observation_binding": copy.deepcopy(receipt["observation_binding"]),
            "semantic_object": semantic_object,
            "semantic_sha256": ref["semantic_sha256"],
        }
        self._codec.validate(artifact)
        document = self._codec.reconstruct(artifact)
        reconstructed_source = self._source_from_document(document, ref["object_kind"])
        if reconstructed_source != source:
            raise ObservationStoreError("reconstructed source identity mismatch")
        if receipt["status"] != self._status_for(document, ref["object_kind"]):
            raise ObservationStoreError("receipt status is not derived")
        canonical = self._codec.canonical_payload(artifact)
        try:
            if len(canonical) != receipt["sizes"]["object_byte_count"]:
                raise ObservationStoreError("canonical object size mismatch")
            if _sha256_bytes(canonical) != ref["object_payload_sha256"]:
                raise ObservationStoreError("canonical object payload mismatch")
        finally:
            del canonical
        return receipt, artifact, document

    def put_observation(self, artifact, *, run_id, toolkit_head, raw_byte_count):
        """Validate, persist, and reload one Artifact v1 observation."""

        self._codec.validate(artifact)
        run_id = _validate_run_id(run_id)
        if toolkit_head != TOOLKIT_HEAD:
            raise ObservationStoreError("toolkit HEAD argument mismatch")
        _expect_nonnegative_int(
            raw_byte_count, maximum=MAX_RAW_BYTES, label="raw byte count"
        )
        document = self._codec.reconstruct(artifact)
        payload = self._codec.canonical_payload(artifact)
        if len(payload) > self._max_object_bytes:
            raise ObservationStoreError("semantic object exceeds 256 MiB bound")
        if _sha256_bytes(payload) != artifact.get("object_payload_sha256"):
            raise ObservationStoreError("semantic object payload SHA mismatch")

        receipt = self._build_receipt(
            artifact,
            document,
            run_id=run_id,
            toolkit_head=toolkit_head,
            raw_byte_count=raw_byte_count,
            object_byte_count=len(payload),
        )
        self._validate_receipt(receipt)
        receipt_bytes = _canonical_bytes(receipt)
        if len(receipt_bytes) > self._max_receipt_bytes:
            raise ObservationStoreError("receipt exceeds 32 KiB bound")
        source = receipt["source"]
        source_key = receipt["source_key"]
        receipt_id = receipt["receipt_id"]
        prospective = len(payload) + len(receipt_bytes)
        with self.gc_shared_lock(), self.capacity_lock(), self._source_lock(
            source_key
        ):
            self.assert_capacity(prospective)
            self._ensure_object(receipt["artifact_ref"], payload)
            self._call_hook("after_object_publish_before_receipt")
            self._publish_receipt(source_key, receipt_id, receipt_bytes)
            del payload
            loaded_receipt, _, _ = self._load_unlocked(source, receipt_id)
        return loaded_receipt

    def get_receipt(self, source_identity, receipt_id):
        """Return a strict receipt only after its object fully verifies."""

        self._codec.verify_pin()
        source = _validate_source_identity(source_identity)
        _expect_sha(receipt_id, label="receipt ID")
        with self._source_lock(_source_key(source)):
            receipt, _, _ = self._load_unlocked(source, receipt_id)
        return receipt

    def load_observation(self, source_identity, receipt_id):
        """Return receipt, Artifact v1, and exact reconstructed observation."""

        self._codec.verify_pin()
        source = _validate_source_identity(source_identity)
        _expect_sha(receipt_id, label="receipt ID")
        with self._source_lock(_source_key(source)):
            return self._load_unlocked(source, receipt_id)


__all__ = [
    "CAPACITY_LOCK_NAME",
    "CAPACITY_RESERVE_BYTES",
    "FilesystemObservationStore",
    "GC_LOCK_NAME",
    "MAX_OBJECT_BYTES",
    "MAX_RECEIPT_BYTES",
    "ObservationStoreCapacityError",
    "ObservationStoreCollisionError",
    "ObservationStoreError",
    "RECEIPT_SCHEMA_VERSION",
    "STORE_SCHEMA_VERSION",
    "TOOLKIT_HEAD",
    "TOOLKIT_ROOT_ENV",
    "resolve_toolkit_root",
]
