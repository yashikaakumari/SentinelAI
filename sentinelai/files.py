"""Load source files from a folder or a zip archive, with strict size limits."""
import io
import os
import zipfile
import zlib
from pathlib import Path, PurePosixPath

from sentinelai.models import SourceFile

CODE_SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}
TEXT_SUFFIXES = {
    ".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties",
    ".sh", ".txt", ".pem", ".key", ".tf", ".xml", ".java", ".go", ".rb", ".php",
}
TEXT_NAMES = {"dockerfile", ".env", ".npmrc"}
SKIP_FOLDERS = {
    ".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", ".pytest_cache",
}
MAX_FILE_BYTES = 1_000_000
MAX_LOCK_FILE_BYTES = 5_000_000
MAX_FILES = 2000
MAX_TOTAL_BYTES = 30_000_000
MAX_ZIP_ENTRIES = 10_000


class InputError(ValueError):
    """The files given to the scanner cannot be accepted."""


def is_supported(path: str) -> bool:
    pure = PurePosixPath(path)
    name = pure.name.lower()
    if any(part in SKIP_FOLDERS for part in pure.parts[:-1]):
        return False
    if name in TEXT_NAMES or name.startswith(".env."):
        return True
    return pure.suffix.lower() in CODE_SUFFIXES | TEXT_SUFFIXES


def size_limit(path: str) -> int:
    is_lock_file = PurePosixPath(path).name.lower() == "package-lock.json"
    return MAX_LOCK_FILE_BYTES if is_lock_file else MAX_FILE_BYTES


def decode(data: bytes) -> str | None:
    """Return the text of a file, or None if it looks binary."""
    if b"\x00" in data:
        return None
    return data.decode("utf-8-sig", errors="replace")


class Collector:
    """Gathers files while keeping the totals inside the limits."""

    def __init__(self):
        self.files: list[SourceFile] = []
        self.warnings: list[str] = []
        self.total_bytes = 0

    def add(self, path: str, data: bytes) -> None:
        if len(data) > size_limit(path):
            self.warnings.append(f"{path}: skipped because the file is too large")
            return
        text = decode(data)
        if text is None:
            return
        self.total_bytes += len(data)
        if len(self.files) >= MAX_FILES or self.total_bytes > MAX_TOTAL_BYTES:
            raise InputError("The project is too large to scan in one go")
        self.files.append(SourceFile(path=path, content=text))


def load_path(root: Path) -> tuple[list[SourceFile], list[str]]:
    """Load one file or every supported file under a folder. Symbolic links are skipped."""
    if not root.exists():
        raise InputError(f"Path not found: {root}")
    collector = Collector()
    if root.is_file():
        with root.open("rb") as handle:
            collector.add(root.name, handle.read(size_limit(root.name) + 1))
        return collector.files, collector.warnings

    for folder, subfolders, names in os.walk(root):
        subfolders[:] = sorted(name for name in subfolders if name not in SKIP_FOLDERS)
        for name in sorted(names):
            full_path = Path(folder) / name
            relative = full_path.relative_to(root).as_posix()
            if full_path.is_symlink() or not full_path.is_file() or not is_supported(relative):
                continue
            try:
                with full_path.open("rb") as handle:
                    data = handle.read(size_limit(relative) + 1)
            except OSError:
                collector.warnings.append(f"{relative}: could not be read")
                continue
            collector.add(relative, data)
    return collector.files, collector.warnings


def load_zip(data: bytes) -> tuple[list[SourceFile], list[str]]:
    """Read a zip archive in memory. Nothing is written to disk."""
    collector = Collector()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ZIP_ENTRIES:
                raise InputError("The zip file has too many entries")
            for entry in entries:
                path = entry.filename.replace("\\", "/").lstrip("/")
                if entry.is_dir() or not is_supported(path):
                    continue
                # Read with a limit, because the size stored in the zip can be false.
                with archive.open(entry) as handle:
                    content = handle.read(size_limit(path) + 1)
                collector.add(path, content)
    except InputError:
        raise
    except (zipfile.BadZipFile, zlib.error, RuntimeError, NotImplementedError, OSError,
            EOFError) as error:
        raise InputError("The zip file is damaged, encrypted or not supported") from error
    return collector.files, collector.warnings
