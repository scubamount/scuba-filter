"""Writes rules.blood from hook.py and scuba_filter.py, so that the rules have one source.

    python3 rules.py          write rules.blood
    python3 rules.py --check  exit 1 when rules.blood is not what this would write

The tables of letters, digits and spaces are those of the Python that runs this.
"""
import pathlib
import re
import sys
import unicodedata

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.dont_write_bytecode = True
import hook  # noqa: E402
import scuba_filter  # noqa: E402
from re import _constants as op, _parser as parser  # noqa: E402
from _sre import unicode_tolower  # noqa: E402

NAMES = ("URL", "ENV", "NAMED", "QUOTED", "LINE", "WORD", "BARE", "TYPED", "FIRST", "REFERENCE", "EXAMPLE", "CALL", "PIECE", "MEET", "IGNORED")
MIXED = r"(?=[A-Za-z]{0,15}\d)[A-Za-z0-9]{16}"  # stands inside a function of scuba_filter.py


def starts_of(parsed):
    """What a match can start with, up to three letters, and whether more of the pattern may follow it."""
    found = {("", True)}
    for kind, value in parsed:
        if kind in (op.ASSERT, op.ASSERT_NOT, op.AT):
            continue
        if kind is op.LITERAL:
            more = {(chr(value).lower(), True)}
        elif kind is op.SUBPATTERN:
            more = starts_of(value[3])
        elif kind is op.BRANCH:
            more = set().union(*map(starts_of, value[1]))
        else:
            more = {("", False)}
        found = {((head + tail)[:3], goes_on) if is_open and len(head) < 3 else (head, is_open)
                 for head, is_open in found for tail, goes_on in more}
    return found


def heads(pattern):
    """The first three letters, in lower case, of everything that this pattern can match."""
    found = sorted({head for head, _ in starts_of(parser.parse(pattern.pattern, pattern.flags))})
    if not all(len(head) == 3 and head.isascii() for head in found):
        raise SystemExit(f"a name of fewer than three letters: {found}")
    return " ".join(found)


def ranges(pattern):
    """The first and the last character of each row of characters outside ASCII that match."""
    match, found, first = re.compile(pattern).match, [], None
    for code in range(128, 0x110001):
        if code < 0x110000 and match(chr(code)):
            first = code if first is None else first
        elif first is not None:
            found += [first, code - 1]
            first = None
    return found


def raw(text):
    if '"#' in text or "\n" in text or not text.isascii():
        raise SystemExit(f"cannot write this as a raw string: {text}")
    return f'r#"{text}"#'


def table(name, numbers):
    lines = [", ".join(map(str, numbers[at:at + 20])) for at in range(0, len(numbers), 20)]
    return f"priv const {name}: [u32; {len(numbers)}] = [\n    " + ",\n    ".join(lines) + "\n]\n"


def rule(pattern):
    if pattern.flags & ~(re.ASCII | re.MULTILINE | re.UNICODE | re.IGNORECASE):
        raise SystemExit(f"a flag that regex.blood does not know: {pattern.pattern}")
    ascii_only, lines = (str(bool(pattern.flags & flag)).lower() for flag in (re.ASCII, re.MULTILINE))
    return f"Rule {{ pattern: {raw(pattern.pattern)}, ascii: {ascii_only}, lines: {lines} }}"


def words(name, items):
    return f"priv const {name}: [str; {len(items)}] = [" + ", ".join(f'"{item}"' for item in items) + "]\n"


def generated():
    source = pathlib.Path(scuba_filter.__file__).read_text(encoding="utf-8")
    if MIXED not in source:
        raise SystemExit("scuba_filter.py has another pattern for a key such as sk-, see MIXED")
    if len(scuba_filter.KEYS) > 61:
        raise SystemExit("clean.blood keeps one bit of 64 for each entry of KEYS, URL, ENV and NAMED")
    parts = ["// Written by rules.py from hook.py and scuba_filter.py. Change those, then run rules.py again.\nnamespace filter\n",
             f"priv const KEYS: [Key; {len(scuba_filter.KEYS)}] = ["]
    for kind, starts, pattern in scuba_filter.KEYS:
        if pattern.flags != re.ASCII or min(map(len, starts)) < 2:
            raise SystemExit(f"clean.blood does not know this form of a key: {kind}")
        parts.append(f'    Key {{ kind: "{kind}", starts: "{" ".join(starts)}", pattern: {raw(pattern.pattern)} }},')
    parts[-1] = parts[-1][:-1]
    parts.append("]\n")
    rules = {name: getattr(scuba_filter, name) for name in NAMES}
    rules.update(MIXED=re.compile(MIXED), PLACEHOLDER=hook.PLACEHOLDER, TOKENS=re.compile(hook_tokens()))
    parts.append(f"priv const RULES: [Rule; {len(rules)}] = [")
    parts += [f"    {rule(pattern)}," for pattern in rules.values()]
    parts[-1] = parts[-1][:-1]
    parts.append("]\n\n// The places in RULES.")
    parts += [f"priv const {name}: u64 = {number}" for number, name in enumerate(rules)]
    parts.append("")
    for name in ("ENV", "NAMED"):
        parts.append(f'priv const {name}_HEADS: str = "{heads(getattr(scuba_filter, name))}"')
    parts.append("")
    parts += [words("READERS", hook.READERS), words("EDITORS", hook.EDITORS), words("PICTURES", hook.PICTURES)]
    parts.append(f"// Unicode {unicodedata.unidata_version}: rows of characters outside ASCII, the first and the last of each.")
    parts += [table("WORDS", ranges(r"\w")), table("DIGITS", ranges(r"\d")), table("SPACES", ranges(r"\s"))]
    lower = [number for code in range(128, 0x110000) if unicode_tolower(code) != code for number in (code, unicode_tolower(code))]
    parts += ["// A letter and its small letter.", table("LOWER", lower)]
    return "\n".join(parts).rstrip("\n") + "\n"


def hook_tokens():
    [found] = re.findall(r'^TOKENS = re\.match\(r"([^"]+)", ', pathlib.Path(hook.__file__).read_text(encoding="utf-8"), re.M)
    return found


if __name__ == "__main__":
    target, text = HERE / "rules.blood", generated()
    if sys.argv[1:] == ["--check"]:
        if target.read_text(encoding="utf-8") != text:
            sys.exit("rules.blood is old: run python3 blood/rules.py")
    else:
        target.write_text(text, encoding="utf-8")
