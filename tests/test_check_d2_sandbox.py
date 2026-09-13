from __future__ import annotations

from pathlib import Path

from scripts import check_d2_sandbox


def test_profile_denies_network_and_separates_read_write_scope() -> None:
    profile = check_d2_sandbox.render_profile(
        python_executable=Path("/runtime/bin/python3.13"),
        python_prefix=Path("/runtime"),
        read_roots=(Path("/candidate-runtime"), Path("/candidate-temp")),
        write_root=Path("/candidate-temp"),
    )

    assert "(deny default)" in profile
    assert "(deny network*)" in profile
    assert '(allow file-read-data\n    (literal "/"))' in profile
    assert '(subpath "/")' not in profile
    assert '(subpath "/candidate-runtime")' in profile
    assert '(subpath "/candidate-temp")' in profile
    assert '(subpath "/runtime")' in profile
    assert '(literal "/runtime/bin/python3.13")' in profile
    write_section = profile.split("(allow file-write*", 1)[1]
    assert '(subpath "/candidate-temp")' in write_section
    assert '(subpath "/candidate-runtime")' not in write_section
    assert "/Users/" not in profile


def test_profile_escapes_paths() -> None:
    profile = check_d2_sandbox.render_profile(
        python_executable=Path('/runtime/bin/python"3.13'),
        python_prefix=Path("/runtime"),
        read_roots=(Path("/candidate-runtime"),),
        write_root=Path("/candidate-temp"),
    )

    assert 'python\\"3.13' in profile
