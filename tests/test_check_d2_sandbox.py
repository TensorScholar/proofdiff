from __future__ import annotations

from pathlib import Path

from scripts import check_d2_sandbox


def test_profile_denies_network_and_limits_write_scope() -> None:
    profile = check_d2_sandbox.render_profile(
        python_executable=Path("/runtime/bin/python3.13"),
        python_prefix=Path("/runtime"),
        allowed_root=Path("/allowed"),
    )

    assert "(deny default)" in profile
    assert "(deny network*)" in profile
    assert '(subpath "/allowed")' in profile
    assert '(subpath "/runtime")' in profile
    assert '(literal "/runtime/bin/python3.13")' in profile
    assert "(allow file-write*" in profile
    assert "/Users/" not in profile


def test_profile_escapes_paths() -> None:
    profile = check_d2_sandbox.render_profile(
        python_executable=Path('/runtime/bin/python"3.13'),
        python_prefix=Path("/runtime"),
        allowed_root=Path("/allowed"),
    )

    assert 'python\\"3.13' in profile
