import os
import pytest
from pathlib import Path
from constare.workspace import Runs
from constare.model import Host

def test_runs_unwritable_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cache = tmp_path / "cache"
    cache.mkdir()
    runs = cache / "constare" / "runs"
    runs.mkdir(parents=True)
    os.chmod(cache / "constare", 0o555)
    
    host = Host(project=tmp_path, home=tmp_path, path=os.environ.get("PATH", ""), env={ "XDG_CACHE_HOME": str(cache) }, contained=False)
    
    with pytest.raises(OSError) as exc:
        with Runs(host, keep=False):
            pass
    assert "containment" in str(exc.value)
    assert "Permission denied" in str(exc.value)
