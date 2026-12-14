"""Checks for median() and mean() in /app/stats.py, run with plain python3."""

import subprocess
import sys


def evaluate(expression):
    """Evaluate an expression against the agent's module in a separate process."""
    code = f"import sys; sys.path.insert(0, '/app'); import stats; print({expression})"
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True
    )
    return result.stdout.strip()


def test_median_of_odd_length_list():
    assert evaluate("stats.median([3, 1, 2])") == "2"
    assert evaluate("stats.median([7])") == "7"


def test_median_of_even_length_list():
    assert evaluate("stats.median([4, 1, 3, 2])") == "2.5"
    assert evaluate("stats.median([1, 2])") == "1.5"


def test_mean_is_unchanged():
    assert evaluate("stats.mean([1, 2, 3, 4])") == "2.5"


if __name__ == "__main__":
    for name, check in sorted(globals().items()):
        if name.startswith("test_"):
            check()
    print("all checks passed")
