"""Build the disposable native checker and emit its receipt."""
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
MSVC = Path("C:/Program Files/Microsoft Visual Studio/18/Community/VC/Tools/MSVC/14.51.36231")
KIT = Path("C:/Program Files (x86)/Windows Kits/10")
SDK = "10.0.26100.0"
SOURCE = HERE / "appcontainer_check.c"


def run(root):
    exe = root / "appcontainer_check.exe"
    include = [MSVC / "include", *(KIT/"Include"/SDK/k for k in ("shared", "ucrt", "um"))]
    libraries = [MSVC/"lib/x64", *(KIT/"Lib"/SDK/k/"x64" for k in ("ucrt", "um"))]
    compiler = MSVC / "bin/HostX64/x64/cl.exe"
    command = [str(compiler), "/nologo", "/W4", "/WX", "/O2", "/MT", "/TC",
               *("/I"+str(d) for d in include), str(SOURCE), "/Fe"+str(exe), "/link",
               *("/LIBPATH:"+str(d) for d in libraries), "userenv.lib", "advapi32.lib", "ole32.lib"]
    subprocess.run(command, cwd=root, check=True, timeout=30)
    fixture = subprocess.run([str(exe)], cwd=root, encoding="utf-8", capture_output=True, timeout=140)
    rows = []
    cleaned = []
    for line in fixture.stdout.splitlines():
        if line in ("fixture.profile_removed=0", "fixture.profile_removed=1"):
            cleaned.append(int(line[-1]))
            continue
        match = re.fullmatch(r"endpoint=(\d+) test=(\d+) actual=(\d+) expected=(\d+) granted=(\d+)", line)
        if not match:
            raise ValueError("Unexpected output from native fixture")
        rows.append(dict(zip(("endpoint", "test", "actual", "expected", "granted"), map(int, match.groups()))))
    if not fixture.returncode and (len(rows) != 12 or sorted(cleaned) != [0, 1]
                                   or any(row["actual"] != row["expected"] for row in rows)):
        raise ValueError("Incomplete native receipt")
    return {"result": "PASS" if fixture.returncode == 0 else "HOLD",
            "scope": "disposable_pipes_two_AppContainer_SIDs",
            "code": fixture.returncode, "diagnostic": fixture.stderr.splitlines(),
            "profiles_removed": cleaned,
            "observations": rows, "fixture_sha256": sha256(exe.read_bytes()).hexdigest(),
            "source_sha256": sha256(SOURCE.read_bytes()).hexdigest()}


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="ac-fixture-", dir=HERE) as folder:
        result = run(Path(folder))
    print(json.dumps(result, indent=2))
    raise SystemExit(result["code"])
