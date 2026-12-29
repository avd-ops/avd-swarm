# Personal project, not for production, provided as is; not affiliated with the author's employer or Microsoft.
"""Cross-OS handle-based path confinement for local reads and atomic bundle writes (mcp-server-spec.md section 6).

- On Windows: opens handles without following reparse points, resolves `GetFinalPathNameByHandleW`,
  strips the canonical `\\\\?\\` extended-path prefix before case-folded separator-terminated prefix
  matching, rejects `\\\\?\\UNC\\`, Alternate Data Streams (`:`), device paths, reparse points/junctions/
  symlinks escaping root, and hardlinks (`nNumberOfLinks > 1`).
- On POSIX: walks components via `openat` + `O_NOFOLLOW`, checks `st_nlink <= 1`, and confirms final
  canonical containment inside `root`.
- Also enforces the Phase A redacted-export-only input guard (rejecting raw `.zip` packages,
  Stratusphere raw exports, and `C14` target-state manifests).
"""

from __future__ import annotations

import ctypes
import os
import re
import stat
import sys
from pathlib import Path

_WIN_RESERVED_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)
_RAW_INPUT_PATTERNS = (
    re.compile(r"\.zip$", re.IGNORECASE),
    re.compile(r"current[-_]state[-_]package", re.IGNORECASE),
    re.compile(r"stratusphere[-_]raw", re.IGNORECASE),
    re.compile(r"(?:^|[/\\_-])c14(?:$|[/\\._-])", re.IGNORECASE),
    re.compile(r"target[-_]state[-_]manifest", re.IGNORECASE),
    re.compile(r"override", re.IGNORECASE),
)


class PathConfinementError(ValueError):
    """Raised when a path escapes its root, uses an unsafe Windows/POSIX construct, or violates Phase A input rules."""


def _strip_win_extended_prefix(path_str: str) -> str:
    """Strip the canonical Windows extended-length prefix before prefix comparison; reject UNC."""
    if path_str.startswith(("\\\\?\\UNC\\", "\\\\.\\")):
        raise PathConfinementError(f"Unsafe Windows device or UNC path refused: {path_str!r}")
    if path_str.startswith("\\\\?\\"):
        return path_str[4:]
    if path_str.startswith("\\\\"):
        raise PathConfinementError(f"UNC network path refused: {path_str!r}")
    return path_str


def validate_relative_path(rel_path: str, *, allow_raw_name: bool = False) -> tuple[str, ...]:
    """Validate a caller-supplied relative path string and return clean path segments."""
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise PathConfinementError("Path must be a non-empty string without NUL bytes.")
    if rel_path.startswith(("\\\\", "//", "\\", "/")):
        raise PathConfinementError(f"Absolute, UNC, or device path refused: {rel_path!r}")
    if len(rel_path) >= 2 and rel_path[1] == ":" and rel_path[0].isalpha():
        raise PathConfinementError(f"Drive-qualified absolute path refused: {rel_path!r}")
    if ":" in rel_path:
        raise PathConfinementError(f"Alternate Data Stream or colon syntax refused: {rel_path!r}")

    normalized = rel_path.replace("\\", "/")
    parts = tuple(p for p in normalized.split("/") if p != "")
    if not parts:
        raise PathConfinementError("Path must refer to a file inside root.")

    for part in parts:
        if part in (".", ".."):
            raise PathConfinementError(f"Path traversal component refused: {rel_path!r}")
        if part.endswith((".", " ")):
            raise PathConfinementError(f"Trailing dot or space in path component refused: {part!r}")
        stem = part.split(".", 1)[0].upper()
        if stem in _WIN_RESERVED_NAMES:
            raise PathConfinementError(f"Reserved Windows device name refused: {part!r}")

    if not allow_raw_name:
        joined = "/".join(parts)
        for pat in _RAW_INPUT_PATTERNS:
            if pat.search(joined):
                raise PathConfinementError(
                    f"Raw collector package / C14 input refused in Phase A (redacted exports only): {joined!r}"
                )
    return parts


def _assert_inside_root(candidate_final: str, root_final: str) -> None:
    if os.name == "nt":
        cand = _strip_win_extended_prefix(candidate_final).rstrip("\\/")
        root = _strip_win_extended_prefix(root_final).rstrip("\\/")
        cand_cf = cand.replace("/", "\\").casefold()
        root_cf = root.replace("/", "\\").casefold()
        if cand_cf == root_cf:
            return
        if not cand_cf.startswith(root_cf + "\\"):
            raise PathConfinementError(f"Resolved path escapes confined root: {cand!r}")
    else:
        cand = os.path.normpath(candidate_final)
        root = os.path.normpath(root_final).rstrip("/")
        if cand == root:
            return
        if not cand.startswith(root + "/"):
            raise PathConfinementError(f"Resolved path escapes confined root: {cand!r}")


def _win_kernel32():
    """Return kernel32 with explicit 64-bit-safe argtypes/restype for HANDLE APIs."""
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
    k32.GetFileInformationByHandle.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    return k32


def _windows_handle_info(handle: int) -> tuple[str, int, int]:
    """Return (final_path, file_attributes, n_links) using Win32 handle APIs."""
    kernel32 = _win_kernel32()
    buf_len = 512
    for _ in range(4):
        buf = ctypes.create_unicode_buffer(buf_len)
        res = kernel32.GetFinalPathNameByHandleW(ctypes.c_void_p(handle), buf, buf_len, 0)
        if res == 0:
            err = ctypes.get_last_error()
            raise PathConfinementError(f"GetFinalPathNameByHandleW failed (winerr={err})")
        if res < buf_len:
            final_path = buf.value
            break
        buf_len = res + 16
    else:
        raise PathConfinementError("GetFinalPathNameByHandleW buffer exceeded")

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]

    class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("ftCreationTime", _FILETIME),
            ("ftLastAccessTime", _FILETIME),
            ("ftLastWriteTime", _FILETIME),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileSizeHigh", ctypes.c_uint32),
            ("nFileSizeLow", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    info = _BY_HANDLE_FILE_INFORMATION()
    if not kernel32.GetFileInformationByHandle(ctypes.c_void_p(handle), ctypes.byref(info)):
        err = ctypes.get_last_error()
        raise PathConfinementError(f"GetFileInformationByHandle failed (winerr={err})")
    return final_path, int(info.dwFileAttributes), int(info.nNumberOfLinks)


def _open_root_final(root: Path) -> str:
    raw = str(root)
    _strip_win_extended_prefix(raw)
    if not root.is_dir():
        raise PathConfinementError(f"Confined root directory does not exist: {raw!r}")
    resolved = os.path.realpath(str(root))
    if os.name == "nt":
        _strip_win_extended_prefix(resolved)
    return resolved


def _open_confined_win_handle(target: Path, *, for_write: bool = False) -> tuple[int, str, int, int]:
    """Open a Windows file handle with FILE_FLAG_OPEN_REPARSE_POINT and verify final path."""
    import msvcrt

    kernel32 = _win_kernel32()
    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    OPEN_EXISTING = 3
    CREATE_NEW = 1
    FILE_ATTRIBUTE_NORMAL = 0x00000080
    FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
    INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
    FILE_ATTRIBUTE_REPARSE_POINT = 0x0400

    desired = GENERIC_WRITE if for_write else GENERIC_READ
    disp = CREATE_NEW if for_write else OPEN_EXISTING
    flags = FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT

    handle = kernel32.CreateFileW(str(target), desired, FILE_SHARE_READ, None, disp, flags, None)
    if handle == INVALID_HANDLE_VALUE or handle is None:
        err = ctypes.get_last_error()
        if for_write and err in (80, 183):  # ERROR_FILE_EXISTS / ERROR_ALREADY_EXISTS
            raise FileExistsError(f"Refusing to overwrite existing file: {target.name!r}")
        if not for_write and err in (2, 3):
            raise FileNotFoundError(f"File not found: {target.name!r}")
        raise PathConfinementError(f"Cannot safely open {target.name!r} (winerr={err})")

    try:
        final_path, attrs, n_links = _windows_handle_info(handle)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise PathConfinementError(f"Reparse point / symlink / junction refused: {target.name!r}")
        if n_links > 1:
            raise PathConfinementError(f"Hardlinked file refused (nLinks={n_links}): {target.name!r}")
        fd_flags = os.O_WRONLY if for_write else os.O_RDONLY
        fd = msvcrt.open_osfhandle(handle, fd_flags)
        return fd, final_path, attrs, n_links
    except Exception:
        kernel32.CloseHandle(ctypes.c_void_p(handle))
        raise


def _check_win_intermediate_dirs(root: Path, dir_parts: tuple[str, ...]) -> None:
    """Reject any symlink or junction along intermediate directories on Windows."""
    cur = root
    FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
    for part in dir_parts:
        cur = cur / part
        if not cur.exists():
            continue
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode):
            raise PathConfinementError(f"Symlink directory refused: {part!r}")
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
            raise PathConfinementError(f"Junction / reparse point directory refused: {part!r}")


def _posix_walk_dir_fd(root_fd: int, dir_parts: tuple[str, ...], *, create: bool = False) -> int:
    """Component-wise POSIX openat(..., O_NOFOLLOW | O_DIRECTORY) traversal."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory = getattr(os, "O_DIRECTORY", 0)
    cur_fd = os.dup(root_fd)
    try:
        for part in dir_parts:
            if create:
                try:
                    os.mkdir(part, mode=0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
            next_fd = os.open(part, os.O_RDONLY | nofollow | directory, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception as exc:
        os.close(cur_fd)
        if isinstance(exc, FileNotFoundError):
            raise
        if isinstance(exc, OSError):
            raise PathConfinementError(f"Unsafe directory traversal refused: {exc}") from exc
        raise


def read_confined_bytes(root: Path, rel_path: str, *, max_bytes: int = 1024 * 1024, allow_raw_name: bool = False) -> bytes:
    """Safely read a file strictly inside `root` without following symlinks/junctions or hardlinks."""
    parts = validate_relative_path(rel_path, allow_raw_name=allow_raw_name)
    root_final = _open_root_final(root)

    if os.name == "nt":
        _check_win_intermediate_dirs(root, parts[:-1])
        target = root.joinpath(*parts)
        fd, final_path, _, _ = _open_confined_win_handle(target, for_write=False)
        try:
            _assert_inside_root(final_path, root_final)
            with os.fdopen(fd, "rb", closefd=True) as fh:
                data = fh.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise PathConfinementError(f"File exceeds max_bytes={max_bytes}: {rel_path!r}")
                return data
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            raise
    else:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        directory = getattr(os, "O_DIRECTORY", 0)
        root_fd = os.open(root_final, os.O_RDONLY | nofollow | directory)
        dir_fd = -1
        fd = -1
        try:
            dir_fd = _posix_walk_dir_fd(root_fd, parts[:-1], create=False)
            fd = os.open(parts[-1], os.O_RDONLY | nofollow, dir_fd=dir_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PathConfinementError(f"Non-regular file refused: {rel_path!r}")
            if st.st_nlink > 1:
                raise PathConfinementError(f"Hardlinked file refused (st_nlink={st.st_nlink}): {rel_path!r}")
            _assert_inside_root(os.path.realpath(str(root.joinpath(*parts))), root_final)
            with os.fdopen(fd, "rb", closefd=True) as fh:
                fd = -1
                data = fh.read(max_bytes + 1)
                if len(data) > max_bytes:
                    raise PathConfinementError(f"File exceeds max_bytes={max_bytes}: {rel_path!r}")
                return data
        except OSError as exc:
            if isinstance(exc, FileNotFoundError):
                raise
            raise PathConfinementError(f"Confined read failed for {rel_path!r}: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)
            if dir_fd >= 0:
                os.close(dir_fd)
            os.close(root_fd)


def read_confined_text(root: Path, rel_path: str, *, max_bytes: int = 1024 * 1024, allow_raw_name: bool = False) -> str:
    return read_confined_bytes(root, rel_path, max_bytes=max_bytes, allow_raw_name=allow_raw_name).decode("utf-8")


def write_confined_exclusive(root: Path, rel_path: str, data: bytes) -> Path:
    """Atomically create a brand-new file inside `root` (no overwrite, no symlink/junction/hardlink escape)."""
    parts = validate_relative_path(rel_path, allow_raw_name=True)
    root_final = _open_root_final(root)

    if os.name == "nt":
        _check_win_intermediate_dirs(root, parts[:-1])
        parent = root.joinpath(*parts[:-1])
        parent.mkdir(parents=True, exist_ok=True)
        _check_win_intermediate_dirs(root, parts[:-1])
        parent_final = os.path.realpath(str(parent))
        _assert_inside_root(parent_final, root_final)
        target = parent / parts[-1]
        fd, final_path, _, _ = _open_confined_win_handle(target, for_write=True)
        try:
            _assert_inside_root(final_path, root_final)
            with os.fdopen(fd, "wb", closefd=True) as fh:
                fh.write(data)
            return Path(_strip_win_extended_prefix(final_path))
        except Exception:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                target.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    else:
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        directory = getattr(os, "O_DIRECTORY", 0)
        root_fd = os.open(root_final, os.O_RDONLY | nofollow | directory)
        dir_fd = -1
        fd = -1
        try:
            dir_fd = _posix_walk_dir_fd(root_fd, parts[:-1], create=True)
            fd = os.open(parts[-1], os.O_WRONLY | os.O_CREAT | os.O_EXCL | nofollow, mode=0o600, dir_fd=dir_fd)
            with os.fdopen(fd, "wb", closefd=True) as fh:
                fd = -1
                fh.write(data)
            final_path = root.joinpath(*parts)
            _assert_inside_root(os.path.realpath(str(final_path)), root_final)
            return final_path
        except FileExistsError:
            raise
        except OSError as exc:
            raise PathConfinementError(f"Confined write failed for {rel_path!r}: {exc}") from exc
        finally:
            if fd >= 0:
                os.close(fd)
            if dir_fd >= 0:
                os.close(dir_fd)
            os.close(root_fd)


def list_confined_files(root: Path, subdir: str = "") -> list[str]:
    """List regular, non-symlink, non-raw files under `root[/subdir]` relative to `root`."""
    root_final = _open_root_final(root)
    base = root
    if subdir:
        parts = validate_relative_path(subdir, allow_raw_name=True)
        if os.name == "nt":
            _check_win_intermediate_dirs(root, parts)
        base = root.joinpath(*parts)
        if not base.is_dir():
            return []
        _assert_inside_root(os.path.realpath(str(base)), root_final)

    results: list[str] = []
    for entry in sorted(base.iterdir()):
        rel = entry.relative_to(root).as_posix()
        try:
            st = os.lstat(entry)
        except OSError:
            continue
        if stat.S_ISLNK(st.st_mode):
            continue
        if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & 0x0400):
            continue
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            continue
        try:
            validate_relative_path(rel)
        except PathConfinementError:
            continue
        results.append(rel)
    return results


def canonical_vault_path_sha256(vault_path: Path) -> str:
    """Compute SHA-256 of the canonical resolved vault path (used for external raw-local opt-in gate)."""
    resolved = os.path.realpath(str(vault_path))
    if sys.platform == "win32":
        resolved = _strip_win_extended_prefix(resolved).casefold()
    import hashlib

    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()
