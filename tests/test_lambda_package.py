"""The remediation Lambda ships a subset of the package (see terraform/remediation/main.tf).

If someone imports cloudlab.core (or a third-party library) from the remediator, the
zip would deploy fine and crash on the first event. This test builds the same file set
and imports the handler in a clean interpreter that can see nothing else.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).parents[1]
SRC = ROOT / "src"
MAIN_TF = ROOT / "terraform" / "remediation" / "main.tf"


def package_files() -> list[str]:
    files = ["cloudlab/__init__.py", "cloudlab/iam_policy.py"]
    files += [p.relative_to(SRC).as_posix() for p in sorted((SRC / "cloudlab" / "fixes").glob("*.py"))]
    files += [p.relative_to(SRC).as_posix() for p in sorted((SRC / "cloudlab" / "remediator").glob("*.py"))]
    return files


def test_file_set_matches_terraform():
    tf = MAIN_TF.read_text()
    assert '["cloudlab/__init__.py", "cloudlab/iam_policy.py"]' in tf
    assert 'fileset(local.src_root, "cloudlab/fixes/*.py")' in tf
    assert 'fileset(local.src_root, "cloudlab/remediator/*.py")' in tf
    handler = re.search(r'handler\s*=\s*"([^"]+)"', tf)
    assert handler is not None
    assert handler.group(1) == "cloudlab.remediator.handler.lambda_handler"


def test_handler_imports_with_only_packaged_files(tmp_path):
    build = tmp_path / "pkg"
    for rel in package_files():
        target = build / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(SRC / rel, target)
    with zipfile.ZipFile(tmp_path / "remediator.zip", "w") as zf:
        for rel in package_files():
            zf.write(build / rel, rel)

    # boto3/botocore come from the Lambda runtime; give the child only those.
    import boto3
    import botocore

    deps = tmp_path / "runtime"
    deps.mkdir()
    for mod in (boto3, botocore):
        src = Path(mod.__file__).parent
        (deps / src.name).symlink_to(src, target_is_directory=True)
    for name in ("jmespath", "dateutil", "urllib3", "s3transfer", "six.py"):
        found = next((Path(p) / name for p in sys.path if (Path(p) / name).exists()), None)
        if found is not None:
            (deps / name).symlink_to(found, target_is_directory=found.is_dir())

    code = (
        "import sys; sys.path[:] = [p for p in sys.path if 'site-packages' not in p];"
        f"sys.path[:0] = [{str(tmp_path / 'remediator.zip')!r}, {str(deps)!r}];"
        "import cloudlab.remediator.handler as h;"
        "assert callable(h.lambda_handler);"
        "bad = sorted(m for m in sys.modules if m.startswith('cloudlab.') and"
        " not m.startswith(('cloudlab.fixes', 'cloudlab.remediator', 'cloudlab.iam_policy')));"
        "print('extra:', bad); assert not bad, bad"
    )
    result = subprocess.run(  # noqa: S603 - fixed interpreter, code built above
        [sys.executable, "-I", "-c", code], capture_output=True, text=True, check=False
    )
    assert result.returncode == 0, result.stderr
