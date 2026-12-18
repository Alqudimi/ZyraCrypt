"""Execute the docstring examples of the two user-facing modules.

Keeps ``pytest --doctest-modules zyracrypt/simple.py zyracrypt/cli.py``
honest inside the regular test run: if an example drifts away from the
real API, or someone deletes the examples, these tests fail. The guard
counts (``min_examples``) prevent the silent loss of the doctests — an
empty docstring would otherwise "pass" with zero attempts.
"""

import doctest

import pytest

import zyracrypt.cli as cli_module
import zyracrypt.doctor as doctor_module
import zyracrypt.simple as simple_module


@pytest.mark.parametrize(
    ("module", "min_examples"),
    [(simple_module, 12), (cli_module, 5), (doctor_module, 4)],
    ids=["simple", "cli", "doctor"],
)
def test_docstring_examples_pass(module, min_examples):
    """Every doctest example passes; the count guard prevents silent loss."""
    result = doctest.testmod(module, optionflags=doctest.ELLIPSIS)
    assert result.failed == 0, (
        f"{module.__name__}: {result.failed} docstring example(s) failed "
        f"({result.attempted} attempted)"
    )
    assert result.attempted >= min_examples, (
        f"{module.__name__}: only {result.attempted} doctest examples found, "
        f"expected at least {min_examples} — examples were probably deleted"
    )
