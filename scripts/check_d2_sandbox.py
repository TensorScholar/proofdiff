from __future__ import annotations

import os
import platform
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
EXPECTED_MACHINE = "arm64"


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_profile(*, python_executable: Path, python_prefix: Path, allowed_root: Path) -> str:
    return f"""\
(version 1)
(deny default)

(allow process*)
(allow sysctl-read)
(allow mach-lookup)

(allow file-read*
    (subpath "/System")
    (subpath "/usr/lib")
    (subpath "/usr/share")
    (subpath "/private/var/db")
    (subpath "/private/etc")
    (subpath {_quote(str(python_prefix))})
    (literal {_quote(str(python_executable))})
    (subpath {_quote(str(allowed_root))})
    (literal "/dev/null")
    (literal "/dev/urandom"))

(allow file-write*
    (subpath {_quote(str(allowed_root))}))

(deny network*)
"""


def _probe_source() -> str:
    return """\
from __future__ import annotations

import os
import socket
from pathlib import Path


def denied(exc: OSError) -> bool:
    return getattr(exc, "errno", None) in {1, 13}


allowed = Path(os.environ["PROOFDIFF_ALLOWED_FILE"])
if allowed.read_text(encoding="utf-8") != "allowed":
    raise SystemExit("allowed read returned unexpected content")
print("allowed_read=true")

for label, path_env in (
    ("denied_read", "PROOFDIFF_DENIED_FILE"),
    ("denied_write", "PROOFDIFF_DENIED_WRITE"),
):
    path = Path(os.environ[path_env])
    try:
        if label == "denied_read":
            path.read_text(encoding="utf-8")
        else:
            path.write_text("forbidden", encoding="utf-8")
    except OSError as exc:
        if not denied(exc):
            raise
        print(f"{label}=true")
    else:
        raise SystemExit(f"{label} boundary was not enforced")

try:
    connection = socket.create_connection(("1.1.1.1", 443), timeout=1.0)
except OSError as exc:
    if not denied(exc):
        raise
    print("network_denied=true")
else:
    connection.close()
    raise SystemExit("network boundary was not enforced")
"""


def run_smoke() -> None:
    if sys.platform != "darwin":
        raise RuntimeError(f"D2 sandbox smoke requires macOS, got {sys.platform}")
    machine = platform.machine().lower()
    if machine != EXPECTED_MACHINE:
        raise RuntimeError(f"D2 sandbox smoke requires {EXPECTED_MACHINE}, got {machine}")
    if not SANDBOX_EXEC.is_file():
        raise RuntimeError(f"sandbox executable missing: {SANDBOX_EXEC}")

    python_executable = Path(os.path.realpath(sys.executable))
    python_prefix = Path(os.path.realpath(sys.base_prefix))

    with (
        tempfile.TemporaryDirectory(prefix="proofdiff-d2-allowed-") as allowed_temp,
        tempfile.TemporaryDirectory(prefix="proofdiff-d2-denied-") as denied_temp,
    ):
        allowed_root = Path(allowed_temp)
        denied_root = Path(denied_temp)
        home = allowed_root / "home"
        home.mkdir()

        allowed_file = allowed_root / "allowed.txt"
        allowed_file.write_text("allowed", encoding="utf-8")
        denied_file = denied_root / "secret.txt"
        denied_file.write_text("secret", encoding="utf-8")
        denied_write = denied_root / "write.txt"

        probe = allowed_root / "probe.py"
        probe.write_text(_probe_source(), encoding="utf-8")
        profile = allowed_root / "profile.sb"
        profile.write_text(
            render_profile(
                python_executable=python_executable,
                python_prefix=python_prefix,
                allowed_root=allowed_root,
            ),
            encoding="utf-8",
        )

        env = {
            "PATH": os.environ.get("PATH", ""),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
            "HOME": str(home),
            "TMPDIR": str(allowed_root),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PROOFDIFF_ALLOWED_FILE": str(allowed_file),
            "PROOFDIFF_DENIED_FILE": str(denied_file),
            "PROOFDIFF_DENIED_WRITE": str(denied_write),
        }
        completed = subprocess.run(
            [
                str(SANDBOX_EXEC),
                "-f",
                str(profile),
                str(python_executable),
                "-B",
                str(probe),
            ],
            cwd=allowed_root,
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if completed.returncode != 0:
            raise RuntimeError(
                "D2 sandbox smoke failed: "
                f"exit={completed.returncode} stdout={completed.stdout!r} stderr={completed.stderr!r}"
            )

        observed = set(completed.stdout.splitlines())
        required = {
            "allowed_read=true",
            "denied_read=true",
            "denied_write=true",
            "network_denied=true",
        }
        missing = sorted(required - observed)
        if missing:
            raise RuntimeError(f"D2 sandbox smoke missing proofs: {missing}")

    print(f"D2 sandbox smoke passed: platform=macOS machine={machine} python={sys.version.split()[0]}")


def main() -> int:
    run_smoke()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
