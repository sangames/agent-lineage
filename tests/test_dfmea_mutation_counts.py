"""Recomputes docs/dfmea.md's "Mutation checks" counts (how many S>=9 rows exist, and how
many of them are yes/not yet/n/a) directly from the file's own rows, so those numbers can
never quietly drift from what the rows themselves say."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DFMEA = (ROOT / "docs" / "dfmea.md").read_text()

ROW_RE = re.compile(r"^\| ([A-Z]+[0-9]+) \|.*\|\s*$")


def _s9_mutation_counts():
    total = yes = not_yet = na = 0
    for line in DFMEA.splitlines():
        m = ROW_RE.match(line)
        if not m:
            continue
        cells = line.split("|")
        if len(cells) < 11:
            continue
        ap = cells[-3].strip()
        if ap not in ("Low", "Medium", "High"):
            continue
        try:
            severity = int(cells[-7].strip())
        except ValueError:
            continue
        if severity < 9:
            continue
        total += 1
        mutation_cell = cells[-4]
        if "**yes**" in mutation_cell:
            yes += 1
        elif "**not yet**" in mutation_cell:
            not_yet += 1
        elif re.search(r"\bn/a\b", mutation_cell):
            na += 1
    return total, yes, not_yet, na


def test_dfmea_s9_row_count_and_mutation_split_are_stated_correctly():
    total, yes, not_yet, na = _s9_mutation_counts()
    assert yes + not_yet + na == total, (
        f"yes ({yes}) + not yet ({not_yet}) + n/a ({na}) does not add up to the S>=9 total "
        f"({total}) -- some row's Mutation-checked cell was not classified")
    assert f"({total} rows total)" in DFMEA, (
        f"docs/dfmea.md does not state the real S>=9 row count ({total})")
    assert f"{yes} came back **yes**" in DFMEA, (
        f"docs/dfmea.md does not state the real mutation-check 'yes' count ({yes})")
    assert f"{not_yet} (" in DFMEA and "came back **not yet**" in DFMEA, (
        f"docs/dfmea.md does not state the real mutation-check 'not yet' count ({not_yet})")
    assert f"{na} (" in DFMEA and "are **n/a**" in DFMEA, (
        f"docs/dfmea.md does not state the real mutation-check 'n/a' count ({na})")
