from __future__ import annotations

import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
EXPECTED_MACHINE = "arm64"


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render_profile(
    *,
    python_executable: Path,
    python_prefix: Path,
    read_roots: tuple[Path, ...],
    write_root: Path,
) -> str:
    read_rules = "\n".join(f"    (subpath {_quote(str(path))})" for path in read_roots)
    return f"""\
(version 1)
(deny default)

(allow process*)
(allow sysctl-read)
(allow mach-lookup)

(allow file-read-data
    (literal "/"))

(allow file-read*
    (subpath "/System")
    (subpath "/usr/lib")
    (subpath "/usr/share")
    (subpath "/private/var/db")
    (subpath "/private/etc")
    (subpath {_quote(str(python_prefix))})
    (literal {_quote(str(python_executable))})
{read_rules}
    (literal "/dev/null")
    (literal "/dev/urandom"))

(allow file-write*
    (subpath {_quote(str(write_root))}))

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

write_target = Path(os.environ["PROOFDIFF_ALLOWED_WRITE"])
write_target.write_text("allowed", encoding="utf-8")
if write_target.read_text(encoding="utf-8") != "allowed":
    raise SystemExit("allowed write returned unexpected content")
print("allowed_write=true")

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
        tempfile.TemporaryDirectory(prefix="proofdiff-d2-runtime-") as runtime_temp,
        tempfile.TemporaryDirectory(prefix="proofdiff-d2-write-") as write_temp,
        tempfile.TemporaryDirectory(prefix="proofdiff-d2-denied-") as denied_temp,
    ):
        runtime_root = Path(os.path.realpath(runtime_temp))
        write_root = Path(os.path.realpath(write_temp))
        denied_root = Path(os.path.realpath(denied_temp))
        home = write_root / "home"
        home.mkdir()

        allowed_file = runtime_root / "allowed.txt"
        allowed_file.write_text("allowed", encoding="utf-8")
        allowed_write = write_root / "allowed-write.txt"
        denied_file = denied_root / "secret.txt"
        denied_file.write_text("secret", encoding="utf-8")
        denied_write = denied_root / "write.txt"

        probe = runtime_root / "probe.py"
        probe.write_text(_probe_source(), encoding="utf-8")
        profile = write_root / "profile.sb"
        profile.write_text(
            render_profile(
                python_executable=python_executable,
                python_prefix=python_prefix,
                read_roots=(runtime_root, write_root),
                write_root=write_root,
            ),
            encoding="utf-8",
        )

        env = {
            "PATH": os.environ.get("PATH", ""),
            "LANG": os.environ.get("LANG", "C.UTF-8"),
            "LC_ALL": os.environ.get("LC_ALL", "C.UTF-8"),
            "HOME": str(home),
            "TMPDIR": str(write_root),
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONNOUSERSITE": "1",
            "PROOFDIFF_ALLOWED_FILE": str(allowed_file),
            "PROOFDIFF_ALLOWED_WRITE": str(allowed_write),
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
            cwd=runtime_root,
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
            "allowed_write=true",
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
