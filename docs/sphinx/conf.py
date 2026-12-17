"""Sphinx configuration for the ZyraCrypt API documentation.

The build imports the installed ``zyracrypt`` package for autodoc. Optional
third-party backends (liboqs, pqcrypto, flask, pillow, ...) are mocked so the
documentation builds anywhere, including CI, without heavy dependencies.
"""

import os
import re

# -- Path setup ---------------------------------------------------------------

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# -- Project information ------------------------------------------------------

project = "ZyraCrypt"
author = "Abdulaziz Mohammed Alqudimi"
copyright = "2026, Abdulaziz Mohammed Alqudimi"  # noqa: A001

with open(os.path.join(REPO_ROOT, "pyproject.toml"), encoding="utf-8") as fh:
    _match = re.search(r'^version\s*=\s*"([^"]+)"', fh.read(), re.MULTILINE)
release = _match.group(1) if _match else "unknown"
version = release
html_title = f"ZyraCrypt {release} — documentation"

# -- General configuration ----------------------------------------------------

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.viewcode",
    "sphinx.ext.intersphinx",
]

templates_path = ["_templates"]
exclude_patterns = ["_build", "Thumbs.db", ".DS_Store"]

napoleon_google_docstring = True
napoleon_numpy_docstring = False
autodoc_member_order = "bysource"
autodoc_default_options = {
    "members": "",
    "undoc-members": "",
    "show-inheritance": "",
}

intersphinx_mapping = {
    "python": ("https://docs.python.org/3", None),
}

# Optional dependencies that may be absent on the build machine. Mocking keeps
# the API reference identical whether or not liboqs/pqcrypto/flask are present.
autodoc_mock_imports = [
    "PIL",
    "argon2",
    "boto3",
    "botocore",
    "defusedxml",
    "flask",
    "flask_cors",
    "nacl",
    "oqs",
    "pqcrypto",
    "quantcrypt",
    "zxcvbn",
]

# -- Options for HTML output --------------------------------------------------

html_theme = "furo"
html_baseurl = "https://alqudimi.github.io/ZyraCrypt/"
html_static_path = []

html_theme_options = {
    "source_repository": "https://github.com/Alqudimi/ZyraCrypt",
    "source_branch": "main",
    "source_directory": "docs/sphinx/",
    "light_css_variables": {
        "color-brand-primary": "#7C3AED",
        "color-brand-content": "#6D28D9",
    },
}
