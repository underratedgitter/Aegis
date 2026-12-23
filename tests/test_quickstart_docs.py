"""The quickstart text must keep matching what ships."""

import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text()
GETTING_STARTED = (ROOT / "docs" / "getting-started.md").read_text()
VERSION = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["version"]


def _anchors(markdown: str) -> set[str]:
    """GitHub heading slugs: lower case, punctuation dropped, spaces to hyphens."""
    headings = re.findall(r"^#{1,6} (.+)$", markdown, flags=re.MULTILINE)
    return {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in headings}


def test_every_getting_started_link_in_the_readme_points_at_a_real_heading():
    links = re.findall(r"\(docs/getting-started\.md#([^)]+)\)", README)

    assert links
    assert set(links) <= _anchors(GETTING_STARTED)


def test_the_wheel_quickstart_names_the_current_version_and_console_script():
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]["scripts"]
    section = GETTING_STARTED.split("## Run from the wheel")[1].split("\n## ")[0]

    assert f"aegis-{VERSION}-py3-none-any.whl" in section
    assert "aegis-control" in scripts and "\naegis-control\n" in section
