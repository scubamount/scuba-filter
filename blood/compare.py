"""Feeds the same events to hook.py and to the Blood executable and compares standard output, standard error and exit code byte by byte.

    python3 blood/compare.py                 the tests of the repository, every rule, broken events, made-up texts and files
    python3 blood/compare.py --library       the source code of Python's standard library as well
    python3 blood/compare.py --seed 7        other made-up texts and files
    python3 blood/compare.py --recorded FILE [FILE ...]  replay saved events, one file per event
    python3 blood/compare.py --time          seven pairs of whole runs for each kind of call, and no comparison of the rest
    python3 blood/compare.py --time --json   the same with every pair, in nanoseconds
"""
import argparse
import codecs
import json
import os
import pathlib
import platform
import random
import statistics
import subprocess
import sys
import tempfile
import time
import unittest

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
sys.dont_write_bytecode = True
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
import count  # noqa: E402
import scuba_filter  # noqa: E402
import test_scuba_filter as repository  # noqa: E402

PYTHON = [sys.executable, "-E", "-s", str(ROOT / "hook.py")]
BLOOD = ["sh", "-c", repository.HOOKS["PreToolUse"][0]["hooks"][0]["command"]]
SETTING = "CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS"
ENV = {name: value for name, value in os.environ.items() if name != SETTING}
ENV["CLAUDE_PLUGIN_ROOT"] = str(ROOT)
KEY = count.make("ghp_<w36>")
different = []
ran = 0


def run(command, event, env=None, cwd=None):
    done = subprocess.run(command, input=event, capture_output=True, env={**ENV, **(env or {})}, cwd=cwd)
    return done.returncode, done.stdout, done.stderr


def same(what, event, env=None, cwd=None):
    """Runs both programs and returns what the original gave."""
    global ran
    ran += 1
    old, new = run(PYTHON, event, env, cwd), run(BLOOD, event, env, cwd)
    if old != new:
        different.append((what, event, old, new))
    return old


def event_of(texts, name="PostToolUse"):
    return json.dumps({"hook_event_name": name, "tool_name": "Bash", "tool_input": {}, "tool_response": texts, "error": texts}).encode()


def narrow_failure(texts):
    """Keep a smaller example only if it still fails."""
    while len(texts) > 1:
        middle = len(texts) // 2
        for half in (texts[:middle], texts[middle:]):
            event = event_of([*half, KEY])
            old, new = run(PYTHON, event), run(BLOOD, event)
            if old != new:
                different[-1] = (different[-1][0], event, old, new)
                texts = half
                break
        else:
            break


def same_texts(what, texts, size=2000):
    """Many texts in one event. The key at the end makes both programs print all of them."""
    texts = list(texts)
    for at in range(0, len(texts), size):
        before = len(different)
        same(what, event_of([*texts[at:at + size], KEY]))
        if len(different) > before:
            narrow_failure(texts[at:at + size])


# ---- The tests of the repository

def repository_tests():
    """Its tests of the hook, with every event given to both programs, and the texts of its tests of the rules."""
    texts, original = [], repository.clean

    def hook(event, **env):
        code, out, err = same(f"tests: {event.get('tool_name')}", json.dumps(event).encode(), env)
        return code, out.decode(), err.decode()

    def clean(text, keep_lines=False):
        texts.append(text)
        return original(text, keep_lines)

    repository.hook, repository.clean, count.clean = hook, clean, clean
    suite = unittest.defaultTestLoader.loadTestsFromModule(repository)
    with open(os.devnull, "w") as stream:
        result = unittest.TextTestRunner(verbosity=0, stream=stream).run(suite)
    repository.clean = count.clean = original
    if not result.wasSuccessful():
        sys.exit(f"the tests of the repository fail: {result.failures + result.errors}")
    same_texts("texts of the tests", texts)
    return result.testsRun, len(texts)


# ---- Every rule

def every_rule(rnd):
    """Each start of each kind with values of many lengths and signs, in every place, and what stands just beside a key."""
    texts = [text for text, _ in [*count.filled([*count.KNOWN, count.JWT], count.PLACES, 3), *count.in_urls(60), *count.in_files(60), *count.private_keys(),
                                  *count.filled(["<p900>", "<p9000>"], count.LONG, 3), *count.filled(["<h40>", "<x16>"], count.TYPED, 5)]]
    texts += [place.format(count.make(key)) for place, key in count.NAMED.items() for _ in range(20)]
    texts += [count.make(line) for lines in count.ORDINARY.values() for line in lines for _ in range(5)]
    starts = [start for _, starts, _ in scuba_filter.KEYS for start in starts]
    for start in starts:
        for sign in "wshbudpl":
            for length in (8, 15, 16, 17, 19, 20, 21, 23, 24, 27, 30, 32, 33, 35, 36, 40, 43, 48, 60, 64, 100, 130):
                before = rnd.choice(["", " ", "a", "7", "_", "\\n", "%3D", "\x1b[32m", "\x1b[K", "[1m", "é", "12345678:", "\U0001f600"])
                texts.append(before + start + count.make(f"<{sign}{length}>") + rnd.choice(["", " ", "=", "é", "-", "\n", "_", "%3D", '"', "example"]))
    for key in [*count.KNOWN, count.JWT]:  # cut, changed and joined keys
        for _ in range(12):
            key_made = count.make(key)
            at = rnd.randrange(len(key_made) + 1)
            texts += [key_made[:at], key_made[at:], key_made[:at] + rnd.choice(["x", " ", "\n", "é", "EXAMPLE", "xxxxxxxxxxxx", "\ud800"]) + key_made[at:],
                      key_made + count.make(rnd.choice(count.KNOWN)), key_made.swapcase()]
    # At the exact boundaries for randomness, line starts, long words and nested names.
    texts += ["token=" + value for value in ("a1b" + "2" * 21, "a1bcdefg", "a1bcdefghijk-lm", '"a1b2\x1cc3d4"', '"a1b2c3d4token=a1b2c3d4"')]
    texts += ["cache_key=a1b2c3d4", "x\n" + " " * 119 + "token=a1b2c3d4;xyz", "TOKEN=" + "a" * 195 + ";b123",
              "token=" + "a" * 187 + "token=a1b2c3d4", "https://name:name@host", "https://name:NAME@host"]
    kinds = {kind for text in texts for kind in scuba_filter.clean(text)[1]}
    missing = ({kind for kind, _, _ in scuba_filter.KEYS} | {"password", "secret"}) - kinds
    if missing:
        sys.exit(f"no text for these rules: {missing}")
    same_texts("every rule", texts)
    for text in rnd.sample(texts, 40):
        for name in ("PostToolUse", "PostToolUseFailure"):
            same("one text", event_of(text, name))
    return len(texts)


# ---- Made-up texts

NAMES = """TOKEN SECRET PASSWORD PASSWD PASSPHRASE SMTP_PASS API_KEY APIKEY ACCESS_KEY PRIVATE_KEY SECRET_KEY_BASE API_KEY_2 token secret password passwd passphrase
 api_key x-api-key apiKey secretKey access_token auth _auth :_auth 'auth "auth authorization Bearer bearer Basic basic public_key publicKey cache-key cacheKey PublicKeyToken 1:secret
 pwd key Key KEY monkey tokens token_2 token_base ToKen SECRET_BASE toKen paßword to\u212aen \u017fecret Ⅷtoken""".split()
SIGNS = ["=", ":", " = ", ": ", " := ", "=>", " => ", "==", " === ", "::", ">", " ", "\t", "  ", '": "', "': '", '":"', '\\": \\"', "[", "[]", "('", '("', ", ", ",", '", "', "', '", "\n", "", "=\n",
         ", value: ", '","value":"', "\n  value: ", '" value="', "\x1b[m=\x1b[31m", "\x1b[0;1m: ", ': string = "', "=SecretStr('", " = b'", "=`", " \u00a0 ", "=\u2003", "\\\\\\\": \\\\\\\""]
VALUES = ["<w8>", "<w7>", "<w32>", "<h32>", "<x8>", "<x16>", "<x30>", "<l12>", "<a10>", "<d12>", "<p40>", "<s43>", "<w201>", "<x250>", "<p900>", "<w4>-<w4>-<w4>", "<d2>.<d3>.<w6>",
          "sunflower", "two sunflowers", "${TOKEN}", "$(cat x)", "<your-key>", "%TOKEN%", "%(password)s", "${A}<w12>", "<w12>{x}", "{x}<w12>", "xxxx<w12>", "<w8>XXXX", "your-key-here", "abababababab",
          "aBABababAB", "0x10f2_33ul", "1.2.3-beta4", "+12:30.5", "Uint8Array", "X25519PrivateKey", "x<w3>...", "<w9>\u2026", "get(<w8>)", "keys[0]", "a.b(<w9>", "<w5>\\u00e4<w9>", "&amp;<w9>", "%s<w9>",
          "é<w12>", "<w12>é", "\u0130\u0131\u017f\u212a\u0130\u0131\u017f\u212a", "ÄäÄäÄäÄä", "\U0001f600<w12>", "<w6>\u0663\u0664<w6>", "\ud800<w12>", "'<w9>", '"<w9>', "`<w9>", "\\'<w9>", '<w4>\\"<w8>', "<w4>''<w8>",
          "<w3>'\\''<w9>", "<w8>,<w4>=<w4>", "<w8>&<w4>=1", "<w8>&&<w4>", "<w8>;<w4>", "--<w12>", "-----BEGIN RSA " "PRIVATE KEY-----\n<p64>\n<p64>\n-----END RSA PRIVATE KEY-----", "ghp_<w36>", "sk-<w24>",
          "eyJ<s33>.eyJ<s90>.<s43>", "AKIA<b16>", "secret=<w12>", "a@<w9>", "<w9>@"]
ENDS = ["", '"', "'", "`", '\\"', '\\\\\\"', "\n", "\r\n", " # x", "  ", " x", ",", '",', "';", ")", "')", '")', "</password>", "</", "&page=2", ",B=2", "\\n", "\\r\\n", "\x1b[m", ";", "}", '"}', "@host/x", " \u2028", "\x1c", "\x85"]
BEFORE = ["", "", "\n", "\\n", "  ", "- ", "export ", '"', "'", "{", "a, ", "user:", "x" * 119 + "\n", "\n" + "é" * 118, "\n" + " " * 121, "# ", "://", "https://", "redis://:", "http://u:", "$", "--", "-----BEGIN ", "é", "\x1b[1m", "(", "?", "&"]


def made_up(rnd, number):
    for _ in range(number):
        text = "".join(rnd.choice(BEFORE) + rnd.choice(NAMES) + rnd.choice(SIGNS) + rnd.choice(BEFORE[:9] + [""] * 20)
                       + rnd.choice(VALUES) + rnd.choice(ENDS) for _ in range(rnd.choice((1, 1, 1, 2, 3))))
        text = count.make(text.replace("<your-key>", "<your\u200bkey>")).replace("\u200b", "-")
        if rnd.random() < 0.3:  # one wrong sign
            at = rnd.randrange(len(text) + 1)
            text = text[:at] + rnd.choice("\"'`\\=:,; \n\t&<>(){}[]@$%#aZ0é\ud83d\x1b") + text[at + rnd.randrange(2):]
        yield text


def only_signs(rnd, number):
    """Short pieces in any order: they reach the corners of the patterns."""
    pieces = [*NAMES, *SIGNS, *ENDS, *BEFORE, *"aA1b2C3d4_-./\\+=\"'`,;&", "xxxx", "::", "$(", "${", "}", "%", "<", ">", "[0]", "...", "\\u00e4", "key", "://a:b", "@", "eyJ", "sk-", "AA", "SG.", "-----"]
    for _ in range(number):
        yield "".join(rnd.choices(pieces, k=rnd.randrange(1, 40)))


# ---- Broken and odd events

def odd_events(rnd, folder):
    ok = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": KEY}
    good = json.dumps(ok)
    file = pathlib.Path(folder, "a.txt")
    file.write_text(f"token {KEY}\n" + "an ordinary line of a file\n" * 500)
    raw = [b"", b" ", b"\n", b"{", b"}", b"[", b"[]", b"{}", b"null", b"true", b"1", b'"a"', b"nul", b"NaN", b"-", b"01", b"\x00", b"\xff", b"\xfe\xff", b"\xff\xfe", b"\xef\xbb\xbf", b"\xef\xbb\xbf{}",
           b"{'a':1}", b'{"a":1,}', b'{"a" 1}', b'{"a":1 "b":2}', b'{a:1}', b"[1,]", b"[1 2]", b'{"a":1}x', b'{"a":1} \n\t\r', b'{"a":1}\x0b', b'["\x01"]', b'["\t"]', b'["\\x"]', b'["\\u12"]', b'["\\u123g"]',
           b'["\\', b'["a', b"[1.]", b"[.5]", b"[+1]", b"[1e]", b"[1e+]", b"[-]", b"[- 1]", b"[--1]", b"[Infinity]", b"[-Infinity]", b"[-NaN]", b"[tru]", b"[1", b'{"a":', b'{"a"', b'{"a":1,"b"', b"/**/{}",
           b'{"hook_event_name": "PostToolUse", "tool_response": "\xff"}', b'["\xed\xa0\x80"]', b'["\xc0\x80"]', b'["\xf5\x80\x80\x80"]', b'["\xe2\x82"]', b"[" * 200_000, b"[" + b"9" * 4300 + b"]", b"[" + b"9" * 4301 + b"]",
           b"[-" + b"9" * 4300 + b"]"]
    for data in raw:
        same("broken JSON", data)
        same("broken JSON", good[:-1].encode() + b', "x": ' + data + b"}")
        same("broken JSON", good[:-1].encode() + b', "x": [' + data)
    for encoding in ("utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-32-le", "utf-32-be", "utf-8-sig"):
        for text in (good, "[]", "1", json.dumps({**ok, "x": "é\U0001f600\ud800"}, ensure_ascii=False)):
            data = text.encode(encoding, "surrogatepass")
            for part in (data, data[:-1], data[:-2], data + b"\0", codecs.BOM_UTF16_LE + data, b"\0" + data):
                same(encoding, part)
    values = [None, True, False, 0, -0.0, 0.0, 1, 1.5, float("nan"), float("inf"), 10**30, "", "a", KEY, [], [KEY], {}, {"a": KEY}, {KEY: KEY}]
    for field in ("hook_event_name", "tool_name", "tool_response", "tool_input", "error", "cwd"):
        for name in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            full = {"hook_event_name": name, "tool_name": "Bash", "tool_input": {"command": "ls"}, "tool_response": KEY, "error": KEY, "cwd": folder}
            for value in values:
                same("odd field", json.dumps({**full, field: value}).encode())
                if field == "tool_input" or field == "cwd":
                    same("odd field", json.dumps({**full, "tool_name": "Read", "tool_input": {"file_path": "a.txt"}, field: value}).encode())
            same("missing field", json.dumps({key: value for key, value in full.items() if key != field}).encode())
    for name in ("Stop", "SessionStart", "pretooluse", "PreToolUse ", "\ud800"):
        same("other event", json.dumps({**ok, "hook_event_name": name}).encode())
    placeholders = ["[Scuba Filter: GitHub token removed]", "[Scuba Filter: x removed]", "[Scuba Filter:  removed]", "[Scuba Filter: " + "a" * 40 + " removed]", "[Scuba Filter: " + "a" * 41 + " removed]",
                    "[Scuba Filter: é中\u0301 removed]", "[Scuba Filter: Ⅷ٣ removed]", "[Scuba Filter: a\nb removed]", "[Scuba Filter: a-b removed]", "x[Scuba Filter: a removed removed]", "[Scuba Filter: a removed"]
    for text in placeholders:
        for tool in ("Bash", "Write", "mcp__a__b", "Read", "Grep", "Agent", 5, None):
            same("placeholder", json.dumps({"hook_event_name": "PreToolUse", "tool_name": tool, "cwd": "/", "tool_input": {"command": text, "file_path": "x"}}).encode())
        for value in ({text: 1}, [text], {"a": [{"b": text}]}, text, {"a": text[:20], "b": text[20:]}):
            same("placeholder", json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": value}).encode())
    # names that come twice, numbers and escapes as Python writes them again
    same("names twice", b'{"hook_event_name":"Stop","tool_name":"Bash","tool_response":{"a":"%s","b":1,"a":"x","c":2,"b":{"d":"%s"}},"hook_event_name":"PostToolUse"}' % (KEY.encode(), KEY.encode()))
    same("names twice", b'{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"a":"[Scuba Filter: x removed]","a":"x"}}')
    numbers = [rnd.choice(("", "-")) + rnd.choice((str(rnd.randrange(10**rnd.randrange(1, 40))), f"{rnd.random() * 10 ** rnd.randrange(-20, 30)!r}", f"{rnd.randrange(10**6)}e{rnd.randrange(-340, 320)}",
                                                   f"0.{'0' * rnd.randrange(8)}{rnd.randrange(10**17)}", f"{rnd.randrange(10**17)}.0E+{rnd.randrange(9)}")) for _ in range(20_000)]
    numbers += ["-0", "0", "-0.0", "0e5", "1e400", "-1e400", "5e-324", "2.2250738585072014e-308", "1.7976931348623157e308", "1e15", "1e16", "1e17", "9999999999999998.0", "0.0001", "0.00001", "123456789012345678", "NaN", "Infinity", "-Infinity"]
    same("numbers", b'{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":["%s",%s]}' % (KEY.encode(), ",".join(numbers).encode()))
    every = "".join(map(chr, [*range(0x3000), *range(0xd7f0, 0xe010), *range(0xfff0, 0x10010), *range(0x1f600, 0x1f610), 0x10ffff]))
    same("every character", event_of([every, KEY]))
    same("every character", json.dumps({**ok, "tool_response": [every, KEY]}, ensure_ascii=False).encode("utf-8", "surrogatepass"))
    same("a lone half", b'{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":["%s","\\ud83d\\ude00\\ud83d\\u0041\\ude00\\uD83D","\xed\xa0\xbd\xed\xb8\x80"]}' % KEY.encode())
    many = {f"name{number}": number for number in range(3000)}
    same("many names", event_of([many, KEY]))
    for deep in (900, 990, 992, 994, 995, 996, 997, 998, 999, 1000, 1500, 50_000):
        for begin, end in (("[", "]"), ('{"a":', "}")):
            for leaf in ("1", "[]", '"plain text"'):
                body = begin * deep + leaf + end * deep
                same(f"{deep} levels of {begin} around {leaf}", f'{{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{body}}}'.encode())
        same(f"{deep} levels", f'{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"[" * deep}{"]" * deep}}}'.encode())
    line = "an ordinary line of a log, with nothing to hide\n"
    for text in (line * 60_000, line * 60_000 + KEY, "a" * 5_000_000, f"token {KEY}\n" * 40_000, 'token="' * 100_000, "eyJ" * 500_000, "A1" * 500_000, "\\n" * 500_000, "é" * 1_000_000 + KEY, "{" * 1_000_000,
                 "-----BEGIN RSA " "PRIVATE KEY-----" * 5_000, "PASSWORD=" + "aB3" * 300_000, "password: '" + "a\\" * 200_000):
        same("very large", event_of({"stdout": text, "stderr": ""}))


# ---- Files that Read shows

def boundary_events(folder):
    same_texts("line limit and case folding", ["TOKEN=" + "a" * 195 + "'b123", "TOKEN=dummİtest"])
    path = pathlib.Path(folder, "across")
    path.write_text("token:" + "\n" * 300 + "a1b2c3d4\n")
    for call in ({"offset": 301}, {"limit": 1}):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": folder, "tool_input": {"file_path": str(path), **call}}
        same("key across 300 lines", json.dumps(event).encode())


def odd_reads(rnd, folder, number):
    folder = pathlib.Path(folder)

    def read(path, env=None, cwd=str(folder), **call):
        event = json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": cwd, "tool_input": {"file_path": str(path), **call}}).encode()
        return same(f"Read {path} {call}", event, env, str(folder))

    long = f"token {KEY}\n" + "an ordinary line of a file\n" * 1500
    contents = {
        "empty": b"", "one": KEY.encode(), "no-end": (long + KEY).encode(), "crlf": long.replace("\n", "\r\n").encode(), "cr": long.replace("\n", "\r").encode(), "nul": long.encode().replace(b"file", b"\0\0"),
        "bad-utf-8": long.encode().replace(b"file", b"\xff\xe2\x82\xed\xa0\x80\xf0\x9f"), "bad-end": long.encode() + b"\xf0\x9f\x98", "bom": b"\xef\xbb\xbf" + long.encode(),
        "utf-16": long.encode("utf-16"), "utf-16-be": codecs.BOM_UTF16_BE + long.encode("utf-16-be"), "utf-16-odd": long.encode("utf-16") + b"\x3d", "utf-16-half": long.encode("utf-16") + b"\x3d\xd8",
        "utf-16-halves": b"\xff\xfe" + bytes(rnd.choice(b"\x00\xd8\xdc\x0a\x41") for _ in range(40_000)) + long.encode("utf-16-le"), "only-bom": b"\xff\xfe", "half-bom": b"\xff",
        "bad-bytes": bytes(rnd.choice(b"\n\x80\xbf\xc2\xe0\xa0\xed\x9f\xf0\x90\xf4\x8fA") for _ in range(30_000)) + long.encode(), "a.png": long.encode(), "a.JPG": long.encode(), "long-line": (KEY + " " + "word " * 5000).encode(),
        "edge": ("env:\n- name: API_KEY\n  value: " + count.make("<w32>") + "\n- name: PORT\n").encode(), "sp ace é": long.encode(),
        "ten-parts": ((f"token {KEY}\n" + "x" * 9900 + "\n") * 11).encode(),
    }
    for name, content in contents.items():
        (folder / name).write_bytes(content)
        for call in ({}, {"offset": 2}, {"limit": 3}, {"offset": 700, "limit": 600}):
            read(name, **call)
    numbers = [None, True, False, 0, -0.0, 1, -1, -2, -5, -299, -300, -301, -302, -1400, 2, 3, 299, 300, 301, 302, 1500, 1501, 1502, 1800, 1801, 1802, 5000, 10**15, 10**30, -10**30, 10**400, 1.0, 1.5, 2000.0, -3.5, 1e300,
               float("nan"), float("inf"), float("-inf"), "", "1", "a", [], [1], {}, {"a": 1}]
    for name in ("no-end", "edge"):
        for value in numbers:
            read(name, offset=value)
            read(name, limit=value)
            read(name, offset=rnd.choice(numbers), limit=value)
            read(name, offset=value, limit=rnd.choice(numbers))
            read("missing", offset=value, limit=value)
    os.symlink(folder / "no-end", folder / "link")
    os.symlink(folder / "nothing", folder / "broken-link")
    (folder / "closed").write_bytes(long.encode())
    (folder / "closed").chmod(0)
    (folder / "closed.ipynb").write_bytes(b"{}")
    (folder / "closed.ipynb").chmod(0)
    os.mkfifo(folder / "pipe")
    (folder / "home").mkdir()
    (folder / "home" / "no-end").write_bytes(long.encode())
    for name in ("link", "broken-link", "closed", "closed.ipynb", "pipe", "", ".", "..", "/", "/dev/null", "no-end/", "./no-end", "a\0b", "no-end\0", "\ud800", "\udcff", "é\udcff", "~", "~/", "~/no-end", "~//no-end", "~root/no-end",
                 "~nobody-has-this-name/x", "~\0/x", "~\ud800/x", "~\udcff/x", "sp ace é", "NO-END", folder / "no-end"):
        read(name)
        read(name, offset="x")
        for home in (str(folder / "home"), str(folder / "home") + "//", "", "/", "home"):
            read(name, env={"HOME": home})
    for cwd in ("", ".", "/", str(folder) + "/", "home", "\ud800", "a\0"):
        read("no-end", cwd=cwd)
        read(folder / "no-end", cwd=cwd)
    for setting in ("", "0", "1", "10", "100", "1000", "25000", "25001", " +0030", "\t\v 77x", "\u00a0\u0663\u0664", "\u3000\uff11\uff10\uff10", "1" * 13, "9" * 40, "-5", "+-5", "x", "1e3", "\U0001d7d9\U0001d7d8"):
        read("no-end", env={SETTING: setting}, limit=8)
        read("no-end", env={SETTING: setting}, limit=200)
    same("a setting that is no UTF-8", json.dumps({"hook_event_name": "PreToolUse", "tool_name": "Read", "cwd": str(folder), "tool_input": {"file_path": "no-end", "limit": 200}}).encode(), {SETTING: "\udcff1"})

    lines = ["", "a", "an ordinary line of a file", "x" * 300, "é" * 90, "- name: API_KEY", "password:", "}", "  user: app", '"token":', "-----BEGIN " "PRIVATE KEY-----", "-----END PRIVATE KEY-----"]
    for _ in range(number):
        text = []
        for _ in range(rnd.randrange(1, 12)):
            text += rnd.choice((lambda: [rnd.choice(lines)] * rnd.choice((1, 5, 40, 290, 700)), lambda: [rnd.choice(lines) for _ in range(rnd.randrange(60))], lambda: [next(made_up(rnd, 1))],
                                lambda: next(iter(count.private_keys()))[0].split("\n"), lambda: [f"token {count.make('ghp_<w36>')}"], lambda: ["  value: " + count.make("<w32>")]))()
        (folder / "made").write_bytes((rnd.choice(("\n", "\n", "\r\n")).join(text) + rnd.choice(("", "\n"))).encode("utf-8", "replace"))
        for _ in range(2):
            call = {}
            if rnd.random() < 0.7:
                call["offset"] = rnd.randrange(1, len(text) + 20)
            if rnd.random() < 0.7:
                call["limit"] = rnd.choice((1, 5, 50, 400, 2000))
            before = len(different)
            read("made", **call)
            if len(different) > before:
                with tempfile.NamedTemporaryFile(prefix="scuba-filter-different-", delete=False) as kept:
                    kept.write((folder / "made").read_bytes())
                print(f"kept the file as {kept.name}")

    def cell(source, *outputs):
        return {"cell_type": "code", "source": source, "outputs": list(outputs)}

    words, key = ["x = 1\n"] * 2000, f"token = '{KEY}'"
    books = [None, 1, "a", [], [1], {}, {"cells": None}, {"cells": 1}, {"cells": ""}, {"cells": "ab"}, {"cells": {}}, {"cells": {"a": 1}}, {"cells": []}, {"cells": [1]}, {"cells": [{}]}, {"cells": [{"source": None}]},
             {"cells": [cell(words), {"source": key}]}, {"cells": [cell(words), cell([key, "b\n", ""])]}, {"cells": [cell(words), cell(5), cell({"a": key}), cell(True), cell(0), cell(1e22)]}, {"cells": [cell([1])]},
             {"cells": [cell(words, 1)]}, {"cells": [cell(words, {"text": 5})]}, {"cells": [cell(words, {"text": {"a": key, "b": [key, 1.5, None]}})]}, {"cells": [cell(words, {"text": {}, "data": None})]},
             {"cells": [cell(words, {"data": []})]}, {"cells": [cell(words, {"data": {"text/plain": key, "text/html": "x" * 20_000}})]}, {"cells": [cell(words, {"data": {"image/png": "é" * 11_800}}, {"evalue": key})]},
             {"cells": [cell(words, {"data": {"image/png": "é" * 12_000}}, {"evalue": key})]}, {"cells": [{"source": words, "outputs": None}]}, {"cells": [{"source": words, "outputs": {}}]}, {"cells": [{"source": words, "outputs": "a"}]},
             {"cells": [{"outputs": [1]}]}, {"cells": [{"outputs": []}]}, {"cells": [cell(words), cell("\ud800")]}, {"cells": [cell(key)]}, {"cells": [cell("é" * 4900 + key)]}, {"cells": [cell("a" * 9_700 + " " + key)]},
             {"cells": [cell("a" * 9_800 + " " + key)]}, {"cells": [cell("a" * 9_801 + " " + key)]}, {"cells": [cell("\x01\x7f\"\\\n" * 1200 + key)]}]
    for number_of_book, book in enumerate(books):
        for data in (json.dumps(book).encode(), json.dumps(book, indent=1).replace("\n", "\r\n").encode()):
            (folder / "a.ipynb").write_bytes(data)
            read("a.ipynb", offset=rnd.choice((1, None, "x")))
    for data in (b"", b"{", b"\xef\xbb\xbf{}", b'{"cells": [{"source": "\xff"}]}', b'{"cells": [{"source": "' + b"\xff" * 9000 + b" " + KEY.encode() + b'"}]}', b"[" * 200_000, b"{}".decode().encode("utf-16"),
                 b'{"cells": [{"source": "' + b"a" * 12_000 + KEY.encode() + b'", "outputs": [{"text": {"a": ' + b"[" * 1100 + b"]" * 1100 + b"}}]}]}"):
        (folder / "B.IPYNB").write_bytes(data)
        read("B.IPYNB")


# ---- Time

def timed(json_output, folder):
    line = "an ordinary line of a log, with nothing to hide\n"
    source = (ROOT / "scuba_filter.py").read_text(encoding="utf-8")
    pathlib.Path(folder, "short.py").write_text(source[:8000])
    pathlib.Path(folder, "long.txt").write_text(line * 1000 + f"token {KEY}\n" + line * 1000)

    def event(name, tool, **fields):
        return json.dumps({"session_id": "a", "cwd": folder, "hook_event_name": name, "tool_name": tool, **fields}).encode()

    def bash(text):
        return {"stdout": text, "stderr": "", "interrupted": False, "isImage": False}

    works = {
        "before Bash": event("PreToolUse", "Bash", tool_input={"command": "git status --short", "description": "Show the changes"}),
        "before Bash, stopped": event("PreToolUse", "Bash", tool_input={"command": "echo 'TOKEN=[Scuba Filter: GitHub token removed]' > .env"}),
        "before Read, 8 KB of source": event("PreToolUse", "Read", tool_input={"file_path": folder + "/short.py"}),
        "before Read, 96 KB with a key": event("PreToolUse", "Read", tool_input={"file_path": folder + "/long.txt"}),
        "after Bash, 1 KB, no key": event("PostToolUse", "Bash", tool_input={"command": "ls"}, tool_response=bash(line * 21)),
        "after Bash, 1 KB, one key": event("PostToolUse", "Bash", tool_input={"command": "cat .env"}, tool_response=bash(line * 20 + f"GITHUB_TOKEN={KEY}\n")),
        "after Bash, 30 KB of source": event("PostToolUse", "Bash", tool_input={"command": "cat a.py"}, tool_response=bash((source * 3)[:30_000])),
        "after Bash, 1 MB log": event("PostToolUse", "Bash", tool_input={"command": "cat a.log"}, tool_response=bash(line * 20_833)),
        "after Bash, 1 MB of source": event("PostToolUse", "Bash", tool_input={"command": "cat a.py"}, tool_response=bash((source * 80)[:1_000_000])),
        "after a failed call": event("PostToolUseFailure", "Bash", tool_input={"command": "false"}, error="Exit code 1"),
    }
    load, runs = os.getloadavg(), []
    for work, data in works.items():
        if run(PYTHON, data) != run(BLOOD, data):  # this is the warm-up too
            sys.exit(f"different: {work}")
        file = pathlib.Path(folder, "event.json")
        file.write_bytes(data)
        for pair in range(7):
            order = ("old", "new") if pair % 2 == 0 else ("new", "old")
            row = {"work": work, "pair": pair + 1, "first": order[0]}
            for which in order:
                with open(file, "rb") as standard_input:  # a pipe from Python would add the time of its small writes
                    start = time.perf_counter_ns()
                    subprocess.run(PYTHON if which == "old" else BLOOD, stdin=standard_input, stdout=subprocess.DEVNULL, env=ENV, check=True)
                    row[which + "_ns"] = time.perf_counter_ns() - start
            runs.append(row)
    if json_output:
        version = subprocess.run(["blood", "--version"], capture_output=True, text=True).stdout.strip()
        print(json.dumps({"program": "scuba-filter hook", "machine": f"{platform.machine()}, {platform.platform()}", "versions": {"python": platform.python_version(), "blood": version}, "load": load, "runs": runs}, indent=1))
        return
    print(f"load {load[0]:.1f}, Python {platform.python_version()}, medians of seven pairs in ms\n\n| Call | Python | Blood |\n|---|---:|---:|")
    for work in works:
        old, new = (statistics.median(row[which] for row in runs if row["work"] == work) / 1e6 for which in ("old_ns", "new_ns"))
        print(f"| {work} | {old:.1f} | {new:.1f} |")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--texts", type=int, default=20_000, help="made-up texts")
    parser.add_argument("--files", type=int, default=60, help="made-up files")
    parser.add_argument("--library", action="store_true")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--time", action="store_true")
    mode.add_argument("--recorded", nargs="+", type=pathlib.Path, metavar="FILE")
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    if not os.access(HERE / "scuba-filter-hook", os.X_OK):
        sys.exit("Build the Blood executable before comparing it with Python.")
    if options.time:
        with tempfile.TemporaryDirectory() as folder:
            return timed(options.json, folder)
    if options.recorded:
        for path in options.recorded:
            same(str(path), path.read_bytes())
        for path, *_ in different:
            print(f"different: {path}", file=sys.stderr)
        print(f"{ran} recorded events, {len(different)} with another result")
        return bool(different)
    rnd = random.Random(options.seed)
    count.rnd.seed(options.seed)
    print("{} tests of the repository, {:,} texts of its rules".format(*repository_tests()))
    print(f"{every_rule(rnd):,} texts for every rule")
    same_texts("made-up texts", made_up(rnd, options.texts))
    same_texts("made-up signs", only_signs(rnd, options.texts))
    print(f"{2 * options.texts:,} made-up texts")
    for label, texts in (("names", made_up(rnd, options.texts)), ("signs", only_signs(rnd, options.texts))):
        # Hooks above get lone surrogates as JSON escapes. The module passes UTF-8.
        data = "\n".join(texts).encode("utf-8", "replace")
        reference = run([sys.executable, "-I", "-S", ROOT / "scuba_filter.py"], data)
        native = run(["sh", ROOT / "hooks/run.sh", "--text", ROOT], data)
        if native != reference:
            sys.exit(f"different module output for {label}")
    print("Module text, counts and exit status match for both batches")
    with tempfile.TemporaryDirectory() as folder:
        odd_events(rnd, folder)
    with tempfile.TemporaryDirectory() as folder:
        odd_reads(rnd, folder, options.files)
        boundary_events(folder)
    if options.library:
        texts = count.library()
        same_texts("standard library", texts, 40)
        print(f"{len(texts):,} files of the standard library")
    print(f"{ran:,} events for both programs, {len(different)} with another result")
    for what, event, old, new in different[:40]:
        print(f"\n{what}\n  event  {event[:1500]!r}\n  Python {old[0]} {old[1][:700]!r} {old[2][:200]!r}\n  Blood  {new[0]} {new[1][:700]!r} {new[2][:200]!r}")
    return bool(different)


if __name__ == "__main__":
    sys.exit(main())
