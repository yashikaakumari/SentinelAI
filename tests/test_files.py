import io
import zipfile

import pytest

from sentinelai import files


def make_zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def test_zip_keeps_only_supported_files():
    data = make_zip(
        {"app.py": "x = 1", "node_modules/a.js": "x", "photo.png": "x", "blob.py": "a\x00b"}
    )
    loaded, _ = files.load_zip(data)
    assert [f.path for f in loaded] == ["app.py"]


def test_large_file_in_zip_is_skipped():
    data = make_zip({"big.py": "a" * (files.MAX_FILE_BYTES + 1)})
    loaded, warnings = files.load_zip(data)
    assert loaded == []
    assert "too large" in warnings[0]


def test_total_size_is_limited(monkeypatch):
    monkeypatch.setattr(files, "MAX_TOTAL_BYTES", 10)
    with pytest.raises(files.InputError):
        files.load_zip(make_zip({"a.py": "a" * 8, "b.py": "b" * 8}))


def test_invalid_zip_is_rejected():
    with pytest.raises(files.InputError):
        files.load_zip(b"not a zip")


def test_folder_loading_skips_links_and_ignored_folders(tmp_path):
    project = tmp_path / "project"
    (project / "venv").mkdir(parents=True)
    (project / "main.py").write_text("x = 1")
    (project / "venv" / "lib.py").write_text("x = 1")
    outside = tmp_path / "outside.py"
    outside.write_text("secret = 1")
    (project / "link.py").symlink_to(outside)
    loaded, _ = files.load_path(project)
    assert [f.path for f in loaded] == ["main.py"]


def test_missing_path_is_rejected(tmp_path):
    with pytest.raises(files.InputError):
        files.load_path(tmp_path / "nothing")
