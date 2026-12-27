<a href="https://scubalabs.pages.dev/"><img src="docs/header.png" width="1280" alt="Scuba Filter: Mask matching API keys."></a>

# Scuba Filter

Scuba Filter masks recognized API keys, tokens and private keys in successful Claude Code tool results. Here’s what the model can see when Claude Code reads a `.env` file:

```text
GITHUB_TOKEN=[Scuba Filter: GitHub token removed]
```

**Failed calls can still expose the key.** So can files attached with `@` and live Monitor messages. [Compare what Claude Code sent](#what-claude-reads) with and without the plugin.

The Claude Code plugin and the command-line filter use just two Python files. Neither needs a model, a network connection or another package.

## Quick start

### Claude Code

You need Claude Code 2.1.295 or newer, and Python 3.9 or newer under the name `python3`.

```bash
claude plugin marketplace add scubamount/scuba-filter
claude plugin install scuba-filter@scuba-filter
```

Try it with a made-up key:

```bash
echo "GITHUB_TOKEN=ghp_$(openssl rand -hex 18)" > try.env
claude "Show me try.env"
```

To update it:

```bash
claude plugin marketplace update scuba-filter
claude plugin update scuba-filter@scuba-filter
```

To take it out again:

```bash
claude plugin uninstall scuba-filter@scuba-filter
claude plugin marketplace remove scuba-filter
```

### Command line

The command line filter replaces recognized secrets with placeholders.

```bash
git clone https://github.com/scubamount/scuba-filter
cd scuba-filter
echo "GITHUB_TOKEN=ghp_$(openssl rand -hex 18)" | python3 scuba_filter.py
```

```text
GITHUB_TOKEN=[Scuba Filter: GitHub token removed]
scuba-filter: removed 1 key (GitHub token)
```

The last line goes to standard error. To count what the filter would remove from your own repository, run `git ls-files -z | xargs -0 cat | python3 scuba_filter.py > /dev/null` there, with the path of the script.

## What Claude reads

Claude Code lets a plugin replace the result of every tool call that succeeds. A plugin can not change the output of a call that fails, or text that comes in without a tool result.

This table comes from the real Claude Code 2.1.348 on macOS, and 2.1.346, 2.1.347 and 2.1.358 gave the same. A small server on the same computer stood in for the model and kept what Claude Code sent. "Key" means that the key was in there and in the transcript.

| What Claude reads | Without Scuba Filter | With Scuba Filter | With attachments off too |
|---|---|---|---|
| Read, a text file | key | no key | no key |
| Read, a text of 60,000 characters | key | no key | no key |
| Read, a notebook | key | no key | no key |
| Read, a notebook of 60,000 characters | key | no key | no key |
| Grep | key | no key | no key |
| Bash | key | no key | no key |
| Bash, more than 30,000 characters | key | no key | no key |
| A tool of an MCP server | key | no key | no key |
| A subagent that runs Bash | key | no key | no key |
| A file that you mention with `@` | key | key | no key, and no text |
| A note about a file that changed after Claude edited it | key | key | no key |
| Bash, a command that fails | key | key | key |
| A line that the Monitor tool reports | key | key | key |

For the last column, set `CLAUDE_CODE_DISABLE_ATTACHMENTS=1` in your shell or in your user settings. It also [turns off](https://code.claude.com/docs/en/agent-sdk/modifying-system-prompts#turn-off-the-context-your-agent-replaces) the list of skills and the reminders about the task list.

`python3 tests/live.py` makes this table with your own Claude Code in less than a minute. It needs no account. The [documentation](https://code.claude.com/docs/en/hooks#posttooluse) names one exception: in a Cowork cloud session some tools keep their result, such as `AskUserQuestion`.

## What it removes

**Known by its shape**

- Private keys: PEM, OpenSSH, PGP, age, and the base64 form in a kubeconfig file
- JSON web tokens
- Keys of Anthropic, OpenAI and others that start with `sk-`, AWS, Google, GitHub, GitLab, Hugging Face, Groq, xAI, Perplexity, Replicate, NVIDIA, Slack, Discord webhooks, Azure shared links, Telegram, Stripe, SendGrid, npm, PyPI, RubyGems, Docker, Cloudflare, Vercel, DigitalOcean, Heroku, Supabase, Databricks, Vault, Tailscale, 1Password, Grafana, Sentry, New Relic, Linear, Notion, Figma, Postman, Atlassian and Shopify

**Known by its place**

- The password in a URL
- `NAME=value` where the name ends in `TOKEN`, `SECRET`, `PASSWORD`, `API_KEY` or the like: every value of 8 characters or more
- Any other value behind such a name, in JSON, YAML, code, headers and commands: when it has 8 characters or more and looks random

A value looks random when it switches often between small letters, capitals, digits and other signs. Examples and references stay, such as `$GITHUB_TOKEN`, `your-key-here` and `sk-...`.

The next two tables come from `python3 tests/count.py`. It makes up every key while it runs. The ordinary text is made up too, except the source code in the last row. "Any sign" means the letters, the digits and all 32 signs of a US keyboard.

| Made-up keys | Tried | Removed |
|---|---:|---:|
| Private keys: 6 kinds in 6 places | 720 | 720 |
| Keys with a known start: 75 formats in 10 places | 7,500 | 7,496 |
| JSON web tokens in 10 places | 600 | 600 |
| Passwords with any sign in URLs | 600 | 600 |
| Values behind 15 names such as API_KEY | 3,000 | 2,994 |
| Passwords of 16 characters with any sign in 7 kinds of files | 1,400 | 1,362 |
| Values of 900 characters in 5 places | 500 | 500 |
| Values behind a name with a type, in 6 languages | 1,200 | 1,199 |
| Passwords of 9 characters in YAML | 200 | 169 |
| Passwords with any sign in the middle of a line, without quotes | 200 | 50 |
| Passwords made of words, such as maple-harbor-42 | 200 | 0 |
| A GitHub token cut in two by a line break | 200 | 0 |
| A GitHub token in base64 | 200 | 0 |
| A random key of an unknown kind, without a name | 200 | 0 |

| Ordinary text | Lines | Changed |
|---|---:|---:|
| Lock files | 1,283 | 0 |
| Hashes, IDs and public keys | 3,200 | 0 |
| Logs | 1,600 | 0 |
| Examples and references | 31 | 0 |
| Code and settings | 244 | 0 |
| Source code: the standard library of Python 3.15.3 | 1,087,491 | 2 |

A missed key in the first nine rows looks like words to the filter, or a part of it looks like code, such as `{token}`. The two changes in the library are a password in an example URL and the text `method=c14n` behind the word "basic".

## How it works

Claude Code starts `hook.py` before and after each tool call.

- **Before a call** it looks for a placeholder in the input of every tool that can write or run something, MCP tools included. It stops such a call, because the placeholder could end up in place of your real key. It never approves a call. When Python is missing or the filter fails, Claude Code stops the call too.
- **Before a Read** it also looks into the file. Claude Code counts a long text with its model before a plugin can change it. So when a text of more than 10,000 bytes has a key in it, the filter names the parts that Claude should read instead. No part begins or ends inside a key. For a long notebook or a very long line it points to a command such as `jq`.
- **After a call** it cleans every text in the result and hands it back in the same form. When it finds nothing, it says nothing.
- **After a failed call** it tells you and Claude which kind of key came through.

One run takes about 30 ms on an Apple M4 Pro, most of it the start of Python. So a tool call takes about 60 ms longer. For 1 MB of text one run takes 0.1 seconds.

All rules are in `scuba_filter.py`. To add a kind of key, add a line to `KEYS` and a format to `tests/count.py`.

## Limits

- **A failed call.** The key reaches Claude and the transcript. The plugin tells you, so that you can replace the key.
- **Text that no tool returned.** The filter does not see what you type or paste, and the output of your own `!` commands. The last four lines of the first table show more cases, and how to close two of them.
- **A web page.** Claude Code gives the page to a second model before a plugin sees it. The filter cleans the answer of that model.
- **Keys it can not know.** A key that is cut in two, encoded, in a picture, or of an unknown kind without a telling name gets through. Behind such a name, a value can stay when it has a space or fewer than 8 characters, when it looks like words, or when it has a sign such as `(` or `,` and stands in the middle of a line without quotes. An agent that wants the key can print it backwards.
- **A filter that fails.** When it fails or runs out of time after a call, Claude reads the result as it is, with a note.
- **Copies on your disk.** Claude Code saves a command output of more than about 30,000 characters in a file below `~/.claude/projects`. That file keeps the key. The documentation of Claude Code says that telemetry gets the original text too.
- **A second plugin that changes the same result.** Claude Code uses the answer that comes last. When that is the other plugin, Claude reads the key.
- **False alarms.** An ID behind a name such as `idempotency_key` or `DeclarationKey` goes too, and so does a path or a word behind `TOKEN=`.

The best key is one the agent never sees. Keep keys out of its folder. A [deny rule](https://code.claude.com/docs/en/permissions) such as `Read(./.env)` keeps most tools away from a file.

## Tests

```bash
python3 -m unittest discover tests
```

GitHub runs them on Linux, macOS and Windows with Python 3.9 and 3.15.

## Licence

[Apache-2.0](LICENSE). Scuba Filter is not affiliated with Anthropic or any other company named here. The names only say what it works with.

Part of [Scuba Labs](https://scubalabs.pages.dev/).
