# Security

## What it reads

- The plugin reads the input and the result of each tool call. Claude Code hands them over.
- The command line filter reads standard input.

## What it writes

- The answer to Claude Code, or the text on standard output.
- Python may store its compiled form of `scuba_filter.py` in `__pycache__` next to it.

It opens no file of yours, keeps no log and starts no other program. Nothing leaves the computer: there is no network code. When it reports a key, it names the kind and never the key.

## What it does not protect from

- A key in the output of a failed call, in a result on which the filter failed, in text that no tool returned, or of a form that the filter does not know. See [Limits](README.md#limits).
- An agent that goes after the key, for example because a web page told it to. One command can print a key backwards or send it away without showing it. Use the permissions and the sandbox of your agent for that.
- A change to the plugin itself. An agent that may edit your settings can turn it off.

A key that was in a conversation is no longer secret. Make a new one and revoke the old one.

## Report a weakness

Use [Report a vulnerability](https://github.com/scubamount/scuba-filter/security/advisories/new) on GitHub. Use made-up keys in your example, never a real one.
