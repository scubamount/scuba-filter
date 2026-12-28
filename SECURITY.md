# Security

## What it reads

- The plugin reads the input and the result of each tool call. Claude Code hands them over.
- Before Claude reads a file with the Read tool, the plugin opens that file and looks for keys in it.
- The hooks module reads text in `@` file attachments, changed-file notices, failed tool results and task notifications. It passes that text to the filter on standard input, not in command arguments.

## What it writes

- The answer to Claude Code, or the text on standard output.
- Python may store its compiled form of `scuba_filter.py` in `__pycache__` next to it.

With Blood 0.0.23 and Clang on PATH, the session start hook builds `blood/scuba-filter-hook` in the plugin directory. Otherwise the plugin uses `python3`. Scuba Filter keeps no log and makes no network requests. When it reports a key, it names the kind and never the key.

## What it does not protect from

- A key in an unfiltered result, a typed or pasted message or a form the filter does not know. A terminal, SDK stream or local output file, including Monitor's, may contain the original text. See [Limits](README.md#limits).
- Attachments, failed calls and task notifications when the module is inactive. Claude Code’s [built-in guard](https://code.claude.com/docs/en/plugins/mods/admin#hooks-the-guard-passes-over) can skip attachment hooks in a managed session.
- A key on a web page. Claude Code gives the page to a second model before a plugin sees it.
- An agent that goes after the key, for example because a web page told it to. One command can print a key backwards or send it away without showing it. Use the permissions and the sandbox of your agent for that.
- A change to the plugin itself. An agent that may edit your settings can turn it off.

A key that was in a conversation is no longer secret. Make a new one and revoke the old one.

Versions through 0.1.1 did not mask keys in attached files, changed-file notices or failed commands. Updating the plugin does not change old requests or transcripts.

With version 0.1.0, Claude Code counted a long file with its model before the plugin saw it. If you used that version on a long file with a key in it, replace the key to be safe.

## Report a weakness

Use [Report a vulnerability](https://github.com/scubamount/scuba-filter/security/advisories/new) on GitHub. Use made-up keys in your example, never a real one.
