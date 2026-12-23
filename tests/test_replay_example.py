"""Runs examples/replay_check.py, the script shown in the README's recording."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_replay_check_accepts_the_first_use_and_refuses_the_second():
    result = subprocess.run([sys.executable, str(ROOT / "examples" / "replay_check.py")],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.splitlines() == ["first use: accepted",
                                          "same proof again: refused: replayed"]
