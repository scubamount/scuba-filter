<a href="https://scubalabs.pages.dev/"><img src="docs/header.png" width="1280" alt="Scuba Filter: Mask matching API keys. An orange glass funnel."></a>
# Scuba Filter

Scuba Filter masks recognized API keys, tokens and private keys in Claude Code tool results, including failed commands. It also checks text files you attach with `@`, changed-file notices and Monitor task notifications. Here’s what the model sees in place of a key:

```text
GITHUB_TOKEN=[Scuba Filter: GitHub token removed]
```

The file itself stays unchanged. The plugin and the command-line filter use the same rules. Neither needs a model or a network connection to check text.

**Check that the plugin’s [mod](https://code.claude.com/docs/en/plugins/mods/overview) is active.** It handles attachments, failed calls and notifications. Some managed sessions skip attachment hooks. [See what we tested](#what-claude-reads) and the [limits](#limits).

## Quick start

### Claude Code

Use Claude Code with mod support (tested on 2.1.348), `sh` and Python 3.9+ as `python3`. On Windows you need Git Bash with `sh` on PATH. On macOS and Linux, if [Blood 0.0.23](https://github.com/anomalyco/blood) and Clang are on PATH, the first session builds the faster hook locally. Otherwise the plugin uses Python. It downloads no compiler.

```bash
claude plugin marketplace add scubamount/scuba-filter
claude plugin install scuba-filter@scuba-filter
```

Start a new session after installing. Try it with a made-up key:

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

The last line goes to standard error. To count what the filter would remove from tracked files in your working tree, run `git grep --no-color -ah '' -- . | python3 scuba_filter.py > /dev/null` at the repository root, with the path of the script.

## Changes in 0.1.3

- With the mod active, Claude Code now gets placeholders in attached text files, changed-file notices, failed commands and Monitor notifications. Restart after updating. Old transcripts do not change.
- The repository command above now counts files separately even when they lack a final newline or a file is named `-`.
- Check the command-line version with `python3 scuba_filter.py --version`.

## What Claude reads

We ran Claude Code 2.1.348 on macOS against a local server that stood in for the model. We looked for one made-up GitHub token in every request and saved conversation. Without the plugin, the token went through in all 13 tests. Version 0.1.1 hid it in 9. The 0.1.2 test build hid it in 12 but missed Monitor. This checkout (0.1.3) hid it in all 13 with the module active. The ordinary text still arrived. This tests one token and one client, not every way a secret can escape.

The focused check covers five cases:

- Reading a text file with `Read`.
- Attaching the same file with `@`.
- Receiving a notice about changes to a file after an edit.
- Running a Bash command that printed the key to both standard output and standard error, then exited with code 3. The model still saw the failure, exit code and ordinary text from both streams.
- Receiving a Monitor update. The model got the ordinary lines and a placeholder. The saved queue entries contained the placeholder too.

Run `python3 tests/live.py --redaction` from this checkout to check those cases with your installed `claude`. It needs no account and does not turn off attachments.

### Original results with Scuba Filter 0.1.1

These are the [original measurements](https://github.com/scubamount/scuba-filter/blob/dffe4507ece5aa6cf20982aab14525e5879b3344/README.md#what-claude-reads). Claude Code 2.1.348 on macOS gave the same results as 2.1.346, 2.1.347 and 2.1.358. “Key” means that the key reached both the local server and the transcript.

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

`python3 tests/live.py` runs the wider comparison with the plugin in your checkout. The [documentation](https://code.claude.com/docs/en/hooks#posttooluse) names one exception: in a Cowork cloud session some tools keep their result, such as `AskUserQuestion`.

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

Claude Code starts the [Blood hook](blood/README.md) before and after each tool call, or `hook.py` if no executable is available.

- **Before a call** it looks for a placeholder in the input of every tool that can write or run something, MCP tools included. It stops such a call, because the placeholder could end up in place of your real key. It never approves a call. If the filter fails to start or check the input, Claude Code stops the call too.
- **Before a Read** it also looks into the file. Claude Code counts a long text with its model before a plugin can change it. So when a text of more than 10,000 bytes has a key in it, the filter names the parts that Claude should read instead. No part begins or ends inside a key. For a long notebook or a very long line it points to a command such as `jq`.
- **After a successful call** it cleans the text in the result and hands it back in the same form.
- **After a failed call** it reports the kinds of keys it detected. The warning alone cannot change the error text.

The [hooks module](hooks/register.js) passes attached files and changed-file notices to the filter on standard input at `prompt.attachment`. At `session.append` it checks failed results without losing the error flag or tool ID. It checks task notifications twice: when Claude Code records them in the queue and when it delivers them to the model. A normal command hook cannot replace these messages.

All rules are in `scuba_filter.py`. To add a kind of key, add a line to `KEYS` and a format to `tests/count.py`.

## Limits

- **Hooks that do not run.** Without the module, failed calls, attached files, changed-file notices and Monitor notifications can expose keys. Claude Code’s [built-in guard](https://code.claude.com/docs/en/plugins/mods/admin#hooks-the-guard-passes-over) can skip attachment hooks in managed sessions. Check the plugin details in `/plugin` before relying on it.
- **Other text.** The filter doesn’t cover what you type or paste, your `!` commands or raw Monitor output files. A key in a filename can reach Claude in the opening Git status before a tool runs. A terminal or SDK stream can show text before the session hook changes it.
- **A web page.** Claude Code gives the page to a second model before a plugin sees it. The filter cleans the answer of that model.
- **Keys it can not know.** A key that is cut in two, encoded, in a picture, or of an unknown kind without a telling name gets through. Behind such a name, a value can stay when it has a space or fewer than 8 characters, when it looks like words, or when it has a sign such as `(` or `,` and stands in the middle of a line without quotes. An agent that wants the key can print it backwards.
- **Filter errors.** If the filter fails or its output is truncated, the module substitutes a warning for the text it could not check. If Claude Code skips the hook itself, the original text can still get through. A failed command hook after a successful tool call leaves the result unchanged, with a note.
- **Copies on your disk.** Claude Code saves a command output of more than about 30,000 characters in a file below `~/.claude/projects`. That file keeps the key. The documentation of Claude Code says that telemetry gets the original text too.
- **A second plugin that changes the same result.** Claude Code uses the answer that comes last. When that is the other plugin, Claude reads the key.
- **False alarms.** An ID behind a name such as `idempotency_key` or `DeclarationKey` goes too, and so does a path or a word behind `TOKEN=`.

The best key is one the agent never sees. Keep keys out of its folder. A [deny rule](https://code.claude.com/docs/en/permissions) such as `Read(./.env)` keeps most tools away from a file.

## Tests

```bash
python3 -m unittest discover tests
```

GitHub runs the Python tests on Linux, macOS and Windows with Python 3.9 and 3.15. Run `claude plugin test .` for module error handling and `python3 tests/live.py --redaction` for the end-to-end check.

## Licence

[Apache-2.0](LICENSE). Scuba Filter is not affiliated with Anthropic or any other company named here. The names only say what it works with.

Part of [Scuba Labs](https://scubalabs.pages.dev/).

The code is open under the Apache License 2.0. The Scuba Labs name, signs, pictures, films and design are not part of that license.
