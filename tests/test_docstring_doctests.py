"""Execute the docstring examples of the two user-facing modules.

Keeps ``pytest --doctest-modules zyracrypt/simple.py zyracrypt/cli.py``
honest inside the regular test run: if an example drifts away from the
real API, or someone deletes the examples, these tests fail. The guard
counts (``min_examples``) prevent the silent loss of the doctests — an
empty docstring would otherwise "pass" with zero attempts.
"""

import doctest
import importlib.util

import pytest

import zyracrypt.cli as cli_module
import zyracrypt.doctor as doctor_module
import zyracrypt.simple as simple_module

# The cli.py docstring walks the hybrid keygen -> sign -> verify terminal
# flow, which needs a real PQC backend. The publish gate runs a bare
# install (no liboqs/pqcrypto/quantcrypt), so the cli doctest must skip
# there — the full extras CI job still validates it.
_HYBRID_BACKEND_AVAILABLE = (
    importlib.util.find_spec("oqs") is not None
    or importlib.util.find_spec("pqcrypto") is not None
    or importlib.util.find_spec("quantcrypt") is not None
)
_BACKEND_SKIP_REASON = (
    "cli doctest runs the hybrid signing flow, which requires a real PQC "
    "backend; the publish gate runs a bare install without one"
)


@pytest.mark.parametrize(
    ("module", "min_examples", "requires_backend"),
    [
        (simple_module, 12, False),
        (cli_module, 5, True),
        (doctor_module, 4, False),
    ],
    ids=["simple", "cli", "doctor"],
)
def test_docstring_examples_pass(module, min_examples, requires_backend):
    """Every doctest example passes; the count guard prevents silent loss."""
    if requires_backend and not _HYBRID_BACKEND_AVAILABLE:
        pytest.skip(_BACKEND_SKIP_REASON)
    result = doctest.testmod(module, optionflags=doctest.ELLIPSIS)
    assert result.failed == 0, (
        f"{module.__name__}: {result.failed} docstring example(s) failed "
        f"({result.attempted} attempted)"
    )
    assert result.attempted >= min_examples, (
        f"{module.__name__}: only {result.attempted} doctest examples found, "
        f"expected at least {min_examples} — examples were probably deleted"
    )
