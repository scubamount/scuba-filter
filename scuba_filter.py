#!/usr/bin/env python3
"""Scuba Filter replaces API keys, tokens and private keys in text.

    python3 scuba_filter.py < input > output

It knows a key by its shape (KEYS) or by its place (URL, ENV, NAMED).
It reads to the end of the input before it writes. It stores nothing and sends nothing.
"""
import re
import sys

# A key starts where a word starts, after \n in JSON, after %3D in a URL, or after a color code such as [32m or [K.
START = (r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt])|(?<=%[0-9A-Fa-f]{2})"
         r"|(?<=[\[;]m)|(?<=[\[;]\dm)|(?<=[\[;]\d\dm)|(?<=[\[;]\d\d\dm)|(?<=\[K))")

# Between two pieces of a private key: line breaks, quotes, line numbers, file names.
GAP = r"(?:(?!-----)[\s\S]){0,200}?"

# Color codes, as grep and git print them around a name.
COLOR = r"(?:\x1b\[[\d;]*[mK])*"

# The kind, how it starts, what follows.
KEYS = [
    ("private key", "-----BEGIN",
        r" [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----"
        rf"(?:{GAP}[A-Za-z0-9+][A-Za-z0-9+/]{{39,}})+"
        rf"(?:{GAP}-?-----END [A-Z0-9 ]{{0,40}}PRIVATE KEY(?: BLOCK)?-----|(?:\\n|\s)+[A-Za-z0-9+/]{{8,}}=*)?"),
    ("private key", "LS0tLS1CRUdJTiB",  # the same in base64, as in a kubeconfig file
        r"(?:[SE]U0EgUFJJVkFUR|FQyBQUklWQVRF|QUklWQVRF|PUEVOU1NIIFBSSVZBVE|FTkNSWVBURUQgUFJJVkFUR|QR1AgUFJJVkFUR)"
        r"(?:[A-Za-z0-9+/=]|\s(?=[A-Za-z0-9+/=]{20}))+"),
    ("private key", "AGE-SECRET-KEY-", r"[0-9A-Z-]{50,}"),
    ("JSON web token", "eyJ", r"(?<![_-]eyJ)[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    ("AWS key", "AKIA", r"[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ("AWS key", "ASIA", r"(?=[A-Z]{0,15}[2-7])[A-Z2-7]{16}(?![A-Za-z0-9])"),
    ("AWS key", "ABSKQmVkcm9ja0FQSUtleS bedrock-api-key-", r"[\w+/=-]{100,}"),
    ("Google key", "AIza", r"[\w-]{35}(?![\w+/=-])"),
    ("Google key", "AQ.Ab GOCSPX- ya29.", r"[\w.-]{20,}"),
    ("GitHub token", "ghp_ gho_ ghu_ ghs_ ghr_", r"[\w.-]{36,}"),
    ("GitHub token", "github_pat", r"_\w{36,}"),
    ("GitLab token", "glpat- gloas- gldt- glrt- glrtr- glcbt- gljsrt- glptt- glft- glimt- glagent- glwt- glsoat- glffct- glhcat-",
        r"[\w.-]{20,}"),
    ("Anthropic key", "sk-ant-", r"[\w-]{20,}"),
    ("API key", "sk-", r"[\w-]{20,}"),  # OpenAI, OpenRouter, DeepSeek and others
    ("Hugging Face token", "hf_", r"[A-Za-z0-9]{30,}"),
    ("Groq key", "gsk_", r"[A-Za-z0-9]{40,}"),
    ("xAI key", "xai-", r"[A-Za-z0-9]{60,}"),
    ("Perplexity key", "pplx-", r"[A-Za-z0-9]{40,}"),
    ("Replicate token", "r8_", r"[A-Za-z0-9]{36,}"),
    ("NVIDIA key", "nvapi-", r"[\w-]{60,}"),
    ("Slack token", "xoxb xoxp xoxa xoxr xoxs xoxc xoxd xoxe", r"[.-][\w.-]{15,}"),
    ("Slack token", "xoxo- xapp-", r"\d[\w-]{15,}"),  # both are ordinary words too, so a digit must follow
    ("Slack webhook", "https://hooks.slack.com/", r"[a-z]+/[\w/+-]{20,}"),
    ("Discord webhook", "https://discord.com/api/ https://discordapp.com/api/ https://ptb.discord.com/api/ https://canary.discord.com/api/",
        r"(?:v\d+/)?webhooks/\d+/[\w-]{60,}"),
    ("Telegram token", "AA", r"(?<=\d{8}:AA)[\w-]{33}(?![\w-])"),
    ("Stripe key", "sk_live_ sk_test_ sk_prod_ rk_live_ rk_test_ rk_prod_ whsec_", r"[A-Za-z0-9+/=]{16,}"),
    ("SendGrid key", "SG.", r"[\w-]{16,}\.[\w-]{32,}"),
    ("npm token", "npm_", r"[A-Za-z0-9]{36,}"),
    ("PyPI token", "pypi-AgE", r"[\w-]{50,}"),
    ("RubyGems key", "rubygems_", r"[a-f0-9]{48}"),
    ("Docker token", "dckr_pat_ dckr_oat_", r"[\w-]{20,}"),
    ("Cloudflare token", "cfk_ cfut_ cfat_ cfoat_ cfast_", r"[\w-]{40,}"),
    ("Vercel token", "vcp_ vci_ vca_ vcr_ vck_", r"[A-Za-z0-9]{24,}"),
    ("DigitalOcean token", "dop_v1_ doo_v1_ dor_v1_", r"[a-f0-9]{64}"),
    ("Heroku key", "HRKU-", r"[\w-]{36,}"),
    ("Supabase key", "sb_secret_", r"[\w-]{30,}"),
    ("Supabase key", "sbp_", r"(?:[a-z0-9]+_)?[a-f0-9]{40}"),
    ("Databricks token", "dapi", r"[a-f0-9]{32}"),
    ("Vault token", "hvs. hvb. hvr.", r"[\w-]{24,}"),
    ("Tailscale key", "tskey-", r"[a-z]+-[\w-]{20,}"),
    ("1Password token", "ops_eyJ", r"[\w+/=-]{100,}"),
    ("Grafana token", "glsa_ glc_", r"[\w+/=]{32,}"),
    ("Sentry token", "sntrys_ sntryu_", r"[\w+/=-]{40,}"),
    ("New Relic key", "NRAK-", r"[A-Z0-9]{27}"),
    ("Linear key", "lin_api_ lin_oauth_", r"[A-Za-z0-9]{32,}"),
    ("Notion token", "ntn_ secret_", r"[A-Za-z0-9]{40,}"),
    ("Figma token", "figd_", r"[\w-]{40,}"),
    ("Postman key", "PMAK-", r"[a-f0-9]{24}-[a-f0-9]{34}"),
    ("Atlassian token", "ATATT3", r"[\w=-]{100,}"),
    ("Azure signature", "sig=", r"(?:[A-Za-z0-9+/]|%2[BFbf]){43}(?:=|%3[Dd])"),  # opens a shared link for everyone who has it
    ("Shopify token", "shpat_ shpca_ shppa_ shpss_", r"[a-fA-F0-9]{32}"),
]


def compiled(starts, rest):
    start = "|".join(map(re.escape, starts.split()))
    return re.compile(f"(?={start}){START}(?:{start}){rest}", re.ASCII)  # the first look is only for speed


KEYS = [(kind, starts.split(), compiled(starts, rest)) for kind, starts, rest in KEYS]

# A password in a URL.
URL = re.compile(r"://([^\s/:@\"'<>]{0,200}):(?!\1@)(?P<value>[^\s/\"'<>]{4,200})@")

# NAME=value in capitals, as in a .env file: any value of 8 characters or more.
ENV = re.compile(r"(?=[APST_])(?:TOKEN|SECRET|PASSW(?:OR)?D|PASSPHRASE|_PASS|(?:API|ACCESS|PRIVATE|SECRET)_?KEY)(?:_BASE|_?\d{1,2})?" + COLOR + "(?P<sign>=)" + COLOR)

# Any other name that tells of a secret, up to its value: only a value of 8 characters or more that looks random.
NAMED = re.compile(
    r"(?=[ABKPSTabkpst])"                                                # only for speed
    r"(?:(?i:(?<=[_-])(?<!public[_-])(?<!cache[_-])key"                  # api_key, x-api-key
    r"|(?:api|access|private|secret)key"                                 # apikey
    r"|(?<!publickey)token|(?<!\d:)secret|passw(?:or)?d|passphrase|authorization|bearer|basic"
    r"|(?<=:_)auth|(?<=[\"'])auth)"                                      # .npmrc, .docker/config.json
    r"|(?<=[a-z0-9])(?<!ublic)(?<!ache)Key(?=[\\\"'\]]*\s*[:=>,]))"      # apiKey
    r"(?i:_base|_?\d{1,2})?"                                             # secret_key_base, api_key_2
    r"\\*[\"'`]?(?:\[\w*\]|\])?" + COLOR +                                # "password", environ["API_KEY"], key[]
    r"(?:(?P<sign>\s*(?:=>|:=|={1,3}|:(?!:)|>)\s*" + COLOR +              # a sign
    r"|,?\s*\\?[\"']?[Vv]alue\\?[\"']?\s*[:=]\s*)"                       # name: API_KEY, value: ...
    r"|(?:(?<=[\"'`]),|\()\s*(?=\\?[\"'`])"                              # setdefault("API_KEY", "...")
    r"|[ \t]+)", re.ASCII)                                               # --token ...

# The forms of a value: in quotes, the rest of the line, a word in a .env file, a word with the signs of a key, behind a type or in a call.
QUOTES = (r"""[bfru@$]{0,2}(?:"((?:\\.|[^\\"\n]){8,})"|'((?:'\\''|''|\\.|[^\\'\n]){8,})'|`([^`\n]{8,})`"""
          r"""|\\"((?:\\\\\\?.|[^\\"\n]){8,})\\"|\\{3,}"([^\\"\n]{8,})\\{3,}")""")  # \"...\" in JSON inside JSON, and one deeper
QUOTED = re.compile(QUOTES + r"|(?<=>)([^<>\s]{8,})</")                  # <password>...</password>
LINE = re.compile(r"""(?:["'`]|[bfru@$]{1,2}(["'`]))?((?!["'`])(?:[^\s&;,\\]|[&;,](?![\w.-]{1,60}=)|\\(?![nr])){8,200}(?<!["'`,;)]))"""
                  r"""(?(1)\1)["'`,;)]*(?=[ \t\r]*$|[ \t]+#|\\[nr])""", re.M)
WORD = re.compile(r"""((?:[^\s"'\\,]|,(?![\w.]{1,60}=)){8,})""")
BARE = re.compile(r"""(?:\\?["'`])?((?:[\w+/=.~:!#$%^*@-]|&(?![\w.-]{1,60}=|&)){8,})[(\[]?""", re.ASCII)
TYPED = re.compile(r"(?:(?:&')?[^\"'`=\n]{1,40}[ \t]=[ \t]*|[\w.]{1,40}\()" + QUOTES)  # apiKey: string = "...", SecretStr("...")

# LINE is only safe when the name is the first thing in its line, as in YAML, .env and INI.
FIRST = re.compile(r"(?:\A|\n|\\n)[^\"'`=(){}<&?;,\n]*(?:[\"'`][\w.-]*)?$")

# What stands for a value: ${TOKEN}, $(command), {token}, %(token)s, <token>, %TOKEN%, $TOKEN.
REFERENCE = re.compile(r"\$?\{[^{}]*\}|\$\([^)]*\)*|%\(\w+\)s|<[^<>]*>|^%\w+%$|^[$<{(\[]+(?=[\w .:/|-]*\W?$)")

# Values that are no keys.
EXAMPLE = re.compile(
    r"(?i).*(?:\.\.\.|\u2026)|.{0,60}(?-i:xxxx|XXXX)"                    # dots or x for the rest
    r"|(.{1,4}?)\1+$"                                                    # always the same
    r"|[~^v]?-?(?:0x[\da-f_]+u?l*|[+.]?\d[-+\d.:tze]*|\d+\.\d+[\w.+-]*)\W?$"    # a number, a date, a version
    r"|.{0,60}(?:key|token|secret|array|sha)-?\d{0,4}$"                  # a name in code: X25519PrivateKey, Uint8Array
    r"|(?=[a-z_. -]*\W?$).*(?:key|token|secret|pass|your|example|change|here|xxx|dummy|test)")  # your-key-here
CALL = re.compile(r"[\w.$#&*!>:-]*\w[(\[](?:.*[)\]])?[,:;\s]*$")         # get(x), keys[0]

# A random value has many short pieces, and many places where a letter and a digit meet. A piece is a word or a number with the
# separators before it, or a row of other signs. Parts of code and text such as [0], %s, \u00e4 and &amp; do not count.
# With smaller numbers in looks_random the filter finds more keys and takes more words for keys.
PIECE = re.compile(r"[-_./:\\+,]*(?:[A-Z]?[a-z]+|[A-Z]{1,4}|\d+)|[^A-Za-z\d]+")
MEET = re.compile(r"[A-Za-z](?=\d)|\d(?=[A-Za-z])")
IGNORED = re.compile(r"\[[^\[\]]*\]|%-?\d*l?[a-z](?![A-Za-z\d])|\\u[\da-fA-F]{4}|&#?\w+;")


def looks_random(value):
    value = IGNORED.sub("", value)
    pieces, meets = len(PIECE.findall(value)), len(MEET.findall(value))
    return (len(value) >= 8 and value.isascii() and not re.search(r"\s", value)
            and (pieces + meets >= max(5, 0.4 * len(value)) or meets >= max(3, len(value) / 8)))


def is_secret(value, any_value):
    """With any_value the name is proof enough, and only references and examples stay."""
    rest = REFERENCE.sub("", value)
    return not EXAMPLE.match(rest) and (any_value and rest == value or looks_random(rest))


def secrets(text, names, forms, any_value):
    """The start and the end of each secret behind one of these names."""
    read = 0
    for name in names.finditer(text):
        if name.end() < read:
            continue  # this name is a part of a value
        first = name["sign"] and FIRST.search(text, max(0, name.start() - 120), name.start())
        for form in forms:
            value = form.match(text, name.end()) if first or form is not LINE else None
            if not value:
                continue
            start, end = value.span(value.lastindex)
            if form in (WORD, BARE) and end - start > 200:
                read = end  # read a long word only once
            call = form in (LINE, WORD, BARE) and CALL.match(text[start:value.end()])
            if not call and is_secret(text[start:end], any_value):
                yield start, end
                read = end
                break


def clean(text, keep_lines=False):
    """Returns the text without keys, and the kind of each key that was replaced. With keep_lines every other line keeps its number."""
    found = []

    def placeholder(kind, key):
        found.append(kind)
        return f"[Scuba Filter: {kind} removed]" + "\n" * (key.count("\n") if keep_lines else 0)

    def by_shape(kind):
        def replace(match):
            key = match.group()
            if kind != "private key" and (len(set(key[-12:])) < 3 or "example" in key.lower()):
                return key  # a row of x, or the key in the documentation of AWS
            if kind == "API key" and not (looks_random(key) or re.search(r"(?=[A-Za-z]{0,15}\d)[A-Za-z0-9]{16}", key)):
                return key  # a name such as sk-ssh-ed25519
            return placeholder(kind, key)
        return replace

    def by_place(kind, places):
        parts, copied = [], 0
        for start, end in places:
            parts += [text[copied:start], placeholder(kind, text[start:end])]
            copied = end
        return "".join(parts) + text[copied:]

    for kind, starts, pattern in KEYS:
        if any(start in text for start in starts):  # this look is much faster than the pattern
            text = pattern.sub(by_shape(kind), text)
    text = by_place("password", (url.span("value") for url in URL.finditer(text) if is_secret(url["value"], True)))
    text = by_place("secret", secrets(text, ENV, (QUOTED, LINE, WORD), True))
    text = by_place("secret", secrets(text, NAMED, (QUOTED, LINE, BARE, TYPED), False))
    return text, found


def summary(found):
    return f"{len(found)} {'key' if len(found) == 1 else 'keys'} ({', '.join(sorted(set(found)))})"


if __name__ == "__main__":
    if sys.argv[1:] == ["--version"]:
        print("Scuba Filter 0.1.3")
        sys.exit(0)
    if sys.stdin.isatty():
        sys.exit(__doc__)
    result, kinds = clean(sys.stdin.buffer.read().decode("utf-8", "surrogateescape"))
    sys.stdout.buffer.write(result.encode("utf-8", "surrogateescape"))
    if kinds:
        print("scuba-filter: removed", summary(kinds), file=sys.stderr)
