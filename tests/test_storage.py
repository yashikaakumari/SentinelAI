from sentinelai.engine import scan_files
from sentinelai.models import SourceFile
from sentinelai.storage import ScanStore


def test_save_list_get_delete(tmp_path):
    store = ScanStore(str(tmp_path / "data" / "test.db"))
    result = scan_files([SourceFile(path="a.py", content="eval(x)")], "x'); DROP TABLE scans;--")
    store.save(result)
    assert store.get(result.id) == result
    assert store.recent()[0]["finding_count"] == 1
    assert store.delete(result.id)
    assert store.get(result.id) is None
    assert not store.delete(result.id)
