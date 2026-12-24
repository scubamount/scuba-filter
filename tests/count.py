"""Counts what Scuba Filter removes and what it leaves alone, and measures the time of one hook call.

    python3 tests/count.py

Every key is made up while the script runs, always the same ones. The formats are the publicly known ones of each service.
"""
import base64
import json
import pathlib
import platform
import random
import re
import statistics
import string
import subprocess
import sys
import sysconfig
import time
import urllib.parse

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from scuba_filter import clean  # noqa: E402

rnd = random.Random(1)
BOTH = string.ascii_letters + string.digits
SIGNS = {"a": string.ascii_letters, "w": BOTH, "s": BOTH + "-_", "p": BOTH + "+/", "x": BOTH + string.punctuation,
         "l": string.ascii_lowercase + string.digits, "u": string.ascii_uppercase + string.digits,
         "b": string.ascii_uppercase + "234567", "d": string.digits, "h": "0123456789abcdef"}


def make(template):
    """'ghp_<w36>' gives ghp_ and 36 random letters and digits."""
    return re.sub(r"<([a-z])(\d+)>", lambda m: "".join(rnd.choices(SIGNS[m[1]], k=int(m[2]))), template)


# One entry for each format. Some are written in two pieces, so that a secret scanner does not report this file.
KNOWN = [
    "AKIA<b16>", "ASIA<b16>", "ABSKQmVkcm9ja0FQSUtleS<p110>", "bedrock-api-key-<p900>", "AIza<s35>", "AQ.Ab<s48>", "GOCSPX-<s28>", "ya29.<s140>",
    "ghp_<w36>", "gho_<w36>", "ghu_<w36>", "ghs_<w36>", "ghs_<s36>.<s300>.<s86>", "ghr_<w76>", "github_pat" "_<w22>_<w59>",
    "glpat-<s20>", "glpat-<s27>.<l2>.<l9>", "gldt-<s20>", "glrt-<s20>", "glcbt-<h2>_<s20>", "glptt-<h40>",
    "sk-ant-api03-<s93>AA", "sk-ant-oat01-<s93>AA", "sk-proj-<s74>T3BlbkFJ<s74>", "sk-<w20>T3BlbkFJ<w20>", "sk-or-v1-<h64>", "sk-<h32>",
    "hf_<w34>", "gsk_<w52>", "xai-<w80>", "pplx-<w48>", "r8_<w37>", "nvapi-<s64>",
    "xox" "b-<d12>-<d12>-<w24>", "xox" "p-<d12>-<d12>-<d13>-<h32>", "xapp-1-<u11>-<d13>-<h64>",
    "https://hooks.slack.com/services/T<u10>/B<u10>/<w24>", "https://discord.com/api/webhooks/<d19>/<s68>",
    "https://ptb.discord.com/api/webhooks/<d19>/<s68>", "https://discord.com/api/v10/webhooks/<d19>/<s68>", "<d10>:AA<s33>",
    "sk_live_<w24>", "rk_live_<w99>", "sk_test_<w24>", "whsec_<p32>", "SG.<s22>.<s43>", "npm_<w36>", "pypi-AgE<s160>", "rubygems_<h48>",
    "dckr_pat_<s27>", "cfut_<w48>", "cfat_<w48>", "vcp_<w56>", "vck_<w56>", "dop_v1_<h64>", "HRKU-<s60>", "sb_secret_<s31>", "sbp_<h40>",
    "dapi<h32>", "hvs.<s95>", "tskey-auth-<w17>-<w32>", "ops_eyJ<p250>", "glsa_<w32>_<h8>", "glc_<p120>", "sntryu_<h64>", "NRAK-<u27>",
    "lin_api_<w40>", "ntn_<d11><w35>", "figd_<s40>", "PMAK-<h24>-<h34>", "ATATT3<s180>=<h8>", "shpat_<h32>", "AGE-SECRET-KEY-1<u58>",
    "sig=<w43>=", "sig=<w43>%3D",
]
JWT = "eyJ<s33>.eyJ<s90>.<s43>"
PLACES = [
    "{}", "value: {}", '{{"x": "{}"}}', "got {} back", "first\\n{}\\nlast", "+    x = '{}'", "https://example.com/?q={}&page=2",
    "https://example.com/?next=%2F%3Fq%3D{}", "\x1b[32m{}\x1b[0m", "\x1b[01;31m\x1b[K{}\x1b[m",
]
NAMED = {
    "MISTRAL_API_KEY={}": "<w32>", "TWILIO_AUTH_TOKEN={}": "<h32>", "export AWS_SECRET_ACCESS_KEY={}": "<p40>", "DB_PASSWORD={}": "<x12>",
    'JWT_SECRET="{}"': "<s43>", "aws_secret_access_key = {}": "<p40>", '"client_secret": "{}",': "<w40>", "api_key: {}": "<h32>",
    '"apiKey":"{}"': "<w32>", '{{\\"access_token\\": \\"{}\\"}}': "<w40>", "> Authorization: Bearer {}": "<s43>", '-H "x-api-key: {}"': "<w32>",
    "--token {} --verbose": "<w32>", "?access_token={}&page=2": "<w32>", "<password>{}</password>": "<w20>",
}
LONG = ['"refresh_token": "{}"', "aws_session_token = {}", "AWS_SESSION_TOKEN={}", "    token: {}", "--token {} --verbose"]
TYPED = ['const apiKey: string = "{}";', 'api_key: str = "{}"', "let token: &'static str = \"{}\";", 'var token string = "{}"', 'let apiKey: String = "{}"',
         'static const char api_key[] = "{}";']
URLS = ["postgres:" "//app:{}@db.example.com:5432/shop", "redis:" "//:{}@cache.example.com", "https:" "//bot:{}@git.example.com/x.git"]


def yaml(value):
    """The value as it stands in a YAML file: plain, or in quotes when it could be taken for something else."""
    return "'" + value.replace("'", "''") + "'" if value[0] in "-?:,[]{}#&*!|>'\"%@`" or value[-1] == ":" else value


FILES = {
    "YAML": lambda value: f"db:\n  password: {yaml(value)}\n  user: app", "Kubernetes": lambda value: f"- name: DB_PASSWORD\n  value: {yaml(value)}",
    "JSON": lambda value: json.dumps({"user": "app", "password": value}), "JSON in JSON": lambda value: json.dumps({"x": json.dumps({"password": value})}),
    ".env": lambda value: f"A=1\nDB_PASSWORD={value}\nB=2", "INI": lambda value: f"[db]\npassword = {value}", "Python": lambda value: f"db_password = {value!r}",
}
WORDS = "amber canyon forest harbor island ladder maple meadow orange planet river silver summer thunder valley window".split()
HIDDEN = {
    "A GitHub token cut in two by a line break": lambda key: f"{key[:20]}\n{key[20:]}",
    "A GitHub token in base64": lambda key: base64.b64encode(key.encode()).decode(),
    "A random key of an unknown kind, without a name": lambda key: f"value: {key[4:]}",
}
ORDINARY = {
    "Lock files": [
        '"resolved": "https://registry.npmjs.org/a-package/-/a-package-1.<d2>.3.tgz",', '"integrity": "sha512-<p86>==",',
        'checksum = "<h64>"', "    --hash=sha256:<h64> \\", "github.com/some/module v1.<d2>.0 h1:<p43>=",
        'resolved "https://example.com/a.tgz#<h40>"', '{ url = "https://example.org/<h2>/<h2>/<h60>/a.whl", hash = "sha256:<h64>", size = <d6> }',
    ],
    "Hashes, IDs and public keys": [
        "<h64>  archive.tar.gz", "commit <h40>", 'etag: W/"<h32>"', "image@sha256:<h64>", "id: <h8>-<h4>-<h4>-<h4>-<h12>",
        "/orders/<h8>-<h4>-<h4>-<h4>-<h12>/items", "disk-<h8>-<h4>-<h4>-<h4>-<h12>", "task-<h32>", "cache-key: linux-npm-<h64>",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI<p43> me", "public_key: <p43>=", '"publicKey": "<p43>="', 'cacheKey: "<h64>"', "Version=4.0.0.0, PublicKeyToken=<h16>", "data:image/png;base64,iVBORw0KGgo<p400>",
        "-----BEGIN CERTIFICATE-----\nMII<p61>\n<p64>\n-----END CERTIFICATE-----",
    ],
    "Logs": [
        "2026-05-0<d1> T10:<d1>0:12Z INFO request <h16> GET /api/v1/users/<d6> 200 <d3> ms", "pod/web-<h9>-<l5> Started container",
        '192.0.2.7 - - [05/May/2026] "GET /static/app.<h8>.js HTTP/1.1" 200 <d5>', "trace_id=<h32> span_id=<h16> token refresh ok",
        "usage input_tokens=<d5> output_tokens=<d3> max_tokens=<d4>", '"output_cost_per_token": 7.<d15>e-05,',
        '{"level":"info","token_type":"bearer","expires_in":<d4>,"request_id":"req_<w24>"}', "error: invalid token at line <d3>, column <d2>",
    ],
    "Examples and references": [
        "API_KEY=your-api-key-here", "API_KEY=service-<your-key>", 'PASSWORD="s1mple7"', "GITHUB_TOKEN=$GITHUB_TOKEN", 'OPENAI_API_KEY="<your key>"', "TOKEN=${{ secrets.DEPLOY_TOKEN }}",
        "PASSWORD=changeme", "PASSWORD=********", "TOKEN=%DEPLOY_TOKEN%", "PASSWORD=%(password)s", "TOKEN=staging-${NAME}", "TOKEN=staging-$(date)", "API_KEY=abc-xxxxxxxx-123",
        "run `API_KEY=your-api-key`", "TOKEN=glpat-1234\u2026", "Authorization: Bearer $TOKEN", "Authorization: Bearer YOUR_ACCESS_TOKEN", "ghp_" + "x" * 36,
        "export GITLAB_TOKEN=glpat-...", "AKIA" "IOSFODNN7EXAMPLE", "postgres:" "//user:password@localhost/db",
        "postgres:" "//$USER:$PASSWORD@$HOST/db", "postgres:" "//postgres:postgres@localhost/db", '"token": "unexpected-end-of-input"',
        "api_key = os.environ['SERVICE_API_KEY']", "token = this.byte2Token.get(bytes[1])", '#define kDeviceLinkCapabilities2Key "DeviceLinkCapabilities2"', "UNEXPECTED_TOKEN=0x10100, /* syntax */",
        "private_key: x25519.X25519PrivateKey",
        "region: ASIA" "PACIFICSOUTHEAST", "password: string",
    ],
    "Code and settings": [
        "password: z.string().min(8),", "secretKey: Uint8Array,", "token: Oauth2TokenProvider,", "const token = response.data.oauth2Response.value;", "const token = tokens[i];",
        "const pair = { privateKey: bufToB64Url(secret, 32) };", "token = hashlib.md5(", 'mapKey = "decodeUtf8String"', "PASSWORD=os.environ['DB_PASSWORD']",
        "TOKEN=getToken(process.argv[2])",
        "e.ERR_INVALID_PASSWORD=mn,e.ERR_INVALID_PASSWORD_TYPE=Ge,e.ERR_OTHER=Ke;", "var e={};e.ERR_INVALID_PASSWORD=mn,e.ERR_INVALID_PASSWORD_TYPE=Ge,e.ERR_OTHER=Ke;",
        'scale_key = f"{prefix}.layer_{i}.w1"', 'script_key = f"{prefix}v1b2c{i}"', "const VALID_KEY = `[a-z0-9]${RANGE}{0,240}@[a-z]`;", 'token = "%s:%s@%s"',
        'set(_key "${CMAKE_MATCH_1}")', "token = crypto::b64Url2(raw)",
        "const FIRST_TOKEN = -0x3f879678", "const secretValue = 0x53c237_53c237", "#define CKA_TOKEN 0x00000001UL", '#define kIOFBI2CInterfaceInfoKey "IOFBI2CInterfaceInfo"', "#define FILTER_E_PASSWORD ((HRESULT)0x8004170B)",
        "basic::flag<4>(0b0010);", "self.xapp.register_callback(handler)", "sbp_management_request_query_logins(agent, request)",
        "ssl_key: /etc/ssl/private/server.key", "private_key: ~/.ssh/id_ed25519", '"path-key": "^3.1.0",', '"registry-auth-token": "^5.1.0-rc.1",', '"eos_token": "<|im_end|>"',
        '"password": "must have A-Z, a-z, 0-9"', '"password": "\\u5bc6\\u7801\\u9519\\u8bef"', '"passphrase": "p\u02c8\u00e6sf\u0279\u02ccAz"', '<code class="token">&lt;&gt;</code>',
        'hotKey: "cmd+shift+p"', "primary_key: id,org_id,created_at", 'authorization: "AWS4-HMAC-SHA256"', "arn:aws:secretsmanager:eu-west-1:<d12>:secret:prod/app-<w6>",
        "HostKeyAlgorithms sk-" "ssh-ed25519-cert-v01" "@openssh.com", "sk-" "SK-Chirp3-HD-Achernar", "sk-" "internationalization", "https://www.example.com/news/sk-" "hynix-hbm4-mass-production-2026",
        "https://www.example.com/pypi-suspends-new-user-registration-to-block-malware-campaign/", "https://www.example.com/xoxo-valentines-day-gift-ideas",
    ],
}


def private_keys():
    """Pairs of a text and the key in it: 6 kinds, each in 6 places."""
    for kind, size in [("RSA PRIVATE KEY", 25), ("EC PRIVATE KEY", 2), ("PRIVATE KEY", 25), ("OPENSSH PRIVATE KEY", 5), ("ENCRYPTED PRIVATE KEY", 28),
                       ("PGP PRIVATE KEY BLOCK", 50)]:
        body = make(f"<p{64 * size + 24}>==")
        head = [f"-----BEGIN {kind}-----"] + ["Comment: build@example.org", ""] * kind.startswith("PGP")
        lines = [*head, *(body[i:i + 64] for i in range(0, len(body), 64)), f"-----END {kind}-----"]
        text = "\n".join(lines)
        coded = base64.b64encode(text.encode()).decode()
        yield text, body
        yield json.dumps({"private_key": text}), body
        yield "\n".join(f"examples/app.yaml-{i}-    {line}" for i, line in enumerate(lines)), body
        yield "\n".join("-" + line for line in lines), body
        yield text[:-90], body[:-20]  # the end is cut off
        yield f"client-key-data: {coded}", coded[60:]


def filled(templates, places, times):
    """Pairs of a text and the key in it. The first four characters only say the kind, so they may stay."""
    for template in templates:
        for place in places:
            for _ in range(times):
                key = make(template)
                yield place.format(key), key[4:]


def in_urls(times):
    """The same for passwords with any sign in a URL."""
    keys = (urllib.parse.quote(make("<x20>"), safe="") for _ in range(times * len(URLS)))
    return [(place.format(key), key) for place, key in zip(URLS * times, keys)]


def in_files(times):
    """The same for passwords with any sign in files."""
    return [(write(key), key) for write in FILES.values() for key in (make("<x16>") for _ in range(times))]


def removed(text, key):
    """True when no 10 characters of the key in a row are left. Backslashes and quotes do not count: JSON and YAML add some."""
    text, key = (re.sub(r"[\\'\"]", "", part) for part in (clean(text)[0], key))
    return not any(key[i:i + 10] in text for i in range(max(1, len(key) - 9)))


def row(name, pairs):
    pairs = list(pairs)
    print(f"| {name} | {len(pairs):,} | {sum(removed(*pair) for pair in pairs):,} |")


def library():
    """The source code of the standard library of the Python that runs this script."""
    top = pathlib.Path(sysconfig.get_paths()["stdlib"])
    return [path.read_text(encoding="utf-8", errors="replace") for path in sorted(top.rglob("*.py")) if "site-packages" not in path.parts]


def hook_time(size):
    """The median time in ms of 21 runs of the hook, start of Python included."""
    text = ("an ordinary line of a log, with nothing to hide\n" * (size // 48 + 1))[:size] + make("\nghp_<w36>")
    event = json.dumps({"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": {"stdout": text, "stderr": ""}}).encode()
    times = []
    for _ in range(21):
        start = time.perf_counter()
        subprocess.run([sys.executable, "-E", "-s", str(ROOT / "hook.py")], input=event, stdout=subprocess.DEVNULL, check=True)
        times.append((time.perf_counter() - start) * 1000)
    return f"{statistics.median(times):.0f} ms"


if __name__ == "__main__":
    print("| Made-up keys | Tried | Removed |\n|---|---:|---:|")
    row("Private keys: 6 kinds in 6 places", (pair for _ in range(20) for pair in private_keys()))
    row(f"Keys with a known start: {len(KNOWN)} formats in {len(PLACES)} places", filled(KNOWN, PLACES, 10))
    row(f"JSON web tokens in {len(PLACES)} places", filled([JWT], PLACES, 60))
    row("Passwords with any sign in URLs", in_urls(200))
    row(f"Values behind {len(NAMED)} names such as API_KEY", (pair for place, key in NAMED.items() for pair in filled([key], [place], 200)))
    row(f"Passwords of 16 characters with any sign in {len(FILES)} kinds of files", in_files(200))
    row(f"Values of 900 characters in {len(LONG)} places", filled(["<p900>"], LONG, 100))
    row(f"Values behind a name with a type, in {len(TYPED)} languages", filled(["<w40>"], TYPED, 200))
    row("Passwords of 9 characters in YAML", filled(["<w9>"], ["password: {}"], 200))
    row("Passwords with any sign in the middle of a line, without quotes", filled(["<x16>"], ["tool --password {} --verbose"], 200))
    words = [f"{rnd.choice(WORDS)}-{rnd.choice(WORDS)}-{make('<d2>')}" for _ in range(200)]
    row("Passwords made of words, such as maple-harbor-42", ((f"password: {key}", key) for key in words))
    for name, hide in HIDDEN.items():
        row(name, ((text, text[10:]) for text in (hide(make("ghp_<w36>")) for _ in range(200))))
    print("\n| Ordinary text | Lines | Changed |\n|---|---:|---:|")
    for name, templates in ORDINARY.items():
        lines = {make(template) for template in templates for _ in range(200)}  # a line without a random part counts once
        print(f"| {name} | {len(lines):,} | {sum(clean(line)[0] != line for line in lines):,} |")
    texts = library()
    print(f"| Source code: the standard library of Python {platform.python_version()} | {sum(text.count(chr(10)) for text in texts):,} "
          f"| {sum(len(clean(text)[1]) for text in texts):,} |")
    print(f"\nOne run of the hook: {hook_time(1000)} for 1 KB, {hook_time(100_000)} for 100 KB, {hook_time(1_000_000)} for 1 MB")
