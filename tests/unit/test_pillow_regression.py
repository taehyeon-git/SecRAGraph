"""Exercise the upstream ImageMath fix in a disposable child process."""

from __future__ import annotations

import json
import subprocess
import sys

import pytest

PROGRAM = """
import json
import sys
from PIL import Image, ImageMath

operation, mode, left, right = sys.argv[1:]
a = Image.new(mode, (1, 1), int(left))
b = Image.new(mode, (1, 1), int(right))
if operation == 'divide':
    result = ImageMath.lambda_eval(lambda args: args['a'] / args['b'], a=a, b=b)
else:
    result = ImageMath.lambda_eval(lambda args: args['a'] % args['b'], a=a, b=b)
print(json.dumps([result.mode, result.getpixel((0, 0))]))
"""


@pytest.mark.parametrize(
    ("operation", "mode", "left", "right", "expected"),
    [
        ("divide", "I", -(2**31), -1, -(2**31)),
        ("modulo", "I", -(2**31), -1, 0),
        ("divide", "L", 1, 2, 0),
        ("modulo", "L", 1, 2, 1),
        ("modulo", "L", 2, 1, 0),
        ("modulo", "L", 0, 1, 0),
    ],
)
def test_imagemath_preserves_integer_results_without_crashing(
    operation: str, mode: str, left: int, right: int, expected: int
) -> None:
    """CVE-2026-137940 must not terminate the process; normal math stays intact."""
    result = subprocess.run(  # noqa: S603 - fixed regression program and synthetic integers.
        [sys.executable, "-c", PROGRAM, operation, mode, str(left), str(right)],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == ["I", expected]
