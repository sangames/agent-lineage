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


def _rows():
    """Every rated row: id -> (severity, occurrence, detection, AP, mutation cell). Occurrence
    and detection are None for a row that does not score them."""
    rows = {}
    for line in DFMEA.splitlines():
        m = ROW_RE.match(line)
        if not m:
            continue
        cells = line.split("|")
        if len(cells) < 11 or cells[-3].strip().strip("*") not in ("Low", "Medium", "High"):
            continue
        s, o, d = (int(c) if c.isdigit() else None for c in (x.strip() for x in cells[-7:-4]))
        rows[m.group(1)] = (s, o, d, cells[-3].strip().strip("*"), cells[-4])
    return rows


def _ap_by_rule(s, o, d):
    """The "Action Priority rule" section of docs/dfmea.md."""
    if s >= 9:
        return "High" if d >= 7 or o >= 4 else "Medium" if d >= 4 or o >= 3 else "Low"
    if s >= 7:
        return "Medium" if d >= 6 or o >= 4 else "Low"
    return "Low"


def test_every_scored_rows_action_priority_follows_the_rule():
    wrong = {i: (s, o, d, ap) for i, (s, o, d, ap, _) in _rows().items()
             if None not in (s, o, d) and ap != _ap_by_rule(s, o, d)}
    assert not wrong, f"rows whose AP disagrees with their own S/O/D: {wrong}"


def test_dfmea_action_priority_summaries_match_the_rows():
    rows = _rows()
    by_ap = {ap: [i for i, r in rows.items() if r[3] == ap] for ap in ("High", "Medium", "Low")}
    for ap in ("High", "Medium"):
        ids = ", ".join(f"`{i}`" for i in by_ap[ap])
        assert f"| {ap} | {len(by_ap[ap])} | {ids} |" in DFMEA
    assert f"| Low | {len(by_ap['Low'])} | everything else |" in DFMEA
    assert f"| **Total** | **{len(rows)}** | |" in DFMEA

    section = DFMEA.split("### Medium-AP rows")[1].split("### S >= 9 rows")[0]
    assert re.findall(r"^\| \*\*([A-Z]+[0-9]+)\*\* \|", section, re.M) == by_ap["Medium"]

    severe = [i for i, r in rows.items() if r[0] is not None and r[0] >= 9]
    listed = DFMEA.split("### S >= 9 rows (every one, regardless of AP)")[1].split("rows total")[0]
    assert set(re.findall(r"\b[A-Z]+[0-9]+\b", listed)) == set(severe)
    assert f"{len(severe)} rows total" in DFMEA


def test_dfmea_states_which_yes_rows_the_mutation_script_runs():
    script = (ROOT / "tools" / "mutation_pass.py").read_text()
    in_script = {i for entry in re.findall(r'dict\(row="([A-Z0-9+]+)"', script)
                 for i in entry.split("+")}
    yes = {i for i, r in _rows().items() if r[0] and r[0] >= 9 and "**yes**" in r[4]}
    run, other = sorted(yes & in_script), sorted(yes - in_script)
    text = " ".join(DFMEA.split())
    assert f"Of the {len(yes)} **yes** rows, {len(run)} are run by" in text
    assert f"The other {len(other)} ({', '.join(f'`{i}`' for i in other)})" in text
    stated = text.split("`tools/mutation_pass.py` (")[1].split(")")[0]
    assert sorted(re.findall(r"`([A-Z]+[0-9]+)`", stated)) == run


def test_how_we_know_quotes_the_dfmea_word_for_word():
    """The sentences docs/how-we-know.md puts in quotation marks under its failure-analysis point."""
    quotes = [
        "This is a row-by-row look at how agent-lineage's verifier, its two transport bindings, "
        "and the tooling around them could fail -- not just a list of what they are meant to do.",
        "57 rows are rated for severity, occurrence and detection, then given an Action "
        "Priority (High/Medium/Low).",
        'Four real bugs were found and fixed (see "Gaps found and closed during the v0.1 '
        'analysis")',
        "One gap (`R4`, the replay cache's amnesia on restart) is a real, open risk, not an "
        "oversight",
    ]
    page = " ".join((ROOT / "docs" / "how-we-know.md").read_text().split())
    source = " ".join(DFMEA.split())
    for quote in quotes:
        assert quote in source, f"not in docs/dfmea.md: {quote!r}"
        assert quote in page, f"not in docs/how-we-know.md: {quote!r}"
