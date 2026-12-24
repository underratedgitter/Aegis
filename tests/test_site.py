"""The product page in docs/ is served as static files, so nothing else checks its links."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PAGE = (ROOT / "docs/index.html").read_text()
REPO = "https://github.com/underratedgitter/Aegis"


def test_every_link_on_the_page_resolves() -> None:
    ids = set(re.findall(r'\bid="([^"]+)"', PAGE))
    links = re.findall(r'\b(?:href|src)="([^"]+)"', PAGE)
    assert links
    for link in links:
        if link.startswith("#"):
            assert link[1:] in ids, link
        elif link.startswith(f"{REPO}/blob/main/"):
            assert (ROOT / link.removeprefix(f"{REPO}/blob/main/")).is_file(), link
        elif link.startswith("https://"):
            assert link.startswith(REPO), link
        else:
            assert (ROOT / "docs" / link).is_file(), link


def test_the_example_incident_script_finds_its_elements() -> None:
    script = (ROOT / "docs/site.js").read_text()
    wanted = set(re.findall(r'getElementById\("([^"]+)"\)', script))
    assert wanted
    for name in wanted:
        assert f'id="{name}"' in PAGE, name
