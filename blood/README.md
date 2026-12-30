# Scuba Filter in Blood

`hook.py` starts Python for every tool call. This folder holds the three hook events in one executable. It reads the same JSON on standard input. It writes no files. The comparison below lists the cases where the programs differ.

`hooks/build.sh` builds the executable on session start if Blood 0.0.28 and Clang are on PATH and the plugin has no executable yet. It checks a made-up password before publishing the build. `hooks/run.sh` prefers the executable and uses Python when it is absent. The module sends UTF-8 text on standard input with `--text`. Both programs use the same rules.

## Build and run

You need [Blood](https://github.com/anomalyco/blood) 0.0.28 and Clang. The finished program needs neither, and no Python. From this folder:

```sh
make build
printf '%s' '{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_response":{"stdout":"DB_PASSWORD=sunflower"}}' | ./scuba-filter-hook
```

```text
{"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": {"stdout": "DB_PASSWORD=[Scuba Filter: secret removed]"}, "additionalContext": "Scuba Filter removed 1 key (secret) from this result to keep this conversation free of keys. The real values are unchanged in their file or service."}}
```

## What is in Blood

| File | What it does |
|---|---|
| `main.blood` | The three events, and the answer |
| `read.blood` | The check before a Read: lines, parts, notebooks, paths |
| `clean.blood` | `clean()`: keys by shape, passwords in URLs, values behind a name |
| `regex.blood` | The part of Python's regular expressions that the rules use |
| `json.blood`, `text.blood` | JSON and text as Python reads and writes them, with broken UTF-8 and lone surrogates |
| `platform.c` | The home folder of a user, for a path such as `~name/file` |
| `rules.blood` | Written by `rules.py`, see below |

`rules.py` takes the patterns from `scuba_filter.py` and the tool lists from `hook.py`. After a change, run `make rules` and `make compare`. `make check` fails when `rules.blood` is old. Use CPython 3.15.3 for these checks. Its Unicode 17 tables define letters and digits here.

The filter looks at three bytes at a time. A bit names each possible rule. This lets the filter find starts for all the rules in one scan. It checks the full patterns in Python's order. It scans again when a replacement changes the text. The 64 bits hold up to 61 key rules, plus URLs and two ways to match names.

**Not in Blood:** the command line filter `python3 scuba_filter.py < input > output`, `tests/count.py` and `tests/live.py`.

## The same result

```sh
make compare
python3 compare.py --library --seed 7 --texts 30000 --files 60
```

`compare.py` compares standard output, standard error and the exit code byte by byte. It uses the repository's tests and generated examples for every rule. It also tries broken JSON, other encodings, invalid UTF-8, empty input, inputs of several megabytes and keys split by a partial `Read`.

The library run matched on 2,366 events. They included more than 90,000 texts and 2,064 files from Python's standard library. Three further cases matched at the 200-character limit, on case folding and on keys across 300 lines.

To replay saved events, use `python3 compare.py --recorded event1.json event2.json`. Each file holds one complete event. Only replay trusted events. A `Read` event can open the file it names.

Separate probes found these differences:

- **Deeply nested results.** In one case Python hit its recursion limit at 985 nested lists around a token. Blood removed the token. The Python limit depends on the rule. At 995 nested lists around a string, both hooks returned 2.
- **Deeply nested tool inputs.** Python serializes the input again. Blood searches the parsed values instead. At 105,000 nested lists Python returned 2 and Blood returned 0. At 130,720 both returned 2. Python's limit depends on stack space.
- **Broken standard streams.** With standard input closed, both returned 2. Blood reported `OSError` instead of `AttributeError`. With a directory as input, Python failed to start (1) and Blood reported `OSError` (2). With standard output closed, Python returned 0 and Blood returned 2. With the reader gone, Python returned 120 and SIGPIPE stopped Blood.

Only macOS on Apple silicon was tested. Linux and Windows were not. Other versions of Python have other limits for nested values and other tables of letters.

## Time

`python3 compare.py --time --json` prints the raw pairs. Each run starts a fresh process and ends when it exits. Both programs read the same event from a file on standard input. Standard output goes to the null device. The warm-up compares both answers first. Then seven pairs alternate which program starts first. The table below predates the shell launcher. The comparison now includes it.

Medians in milliseconds on an Apple M4 Pro, macOS 27.3. Load at the start: 8.67, 8.42, 7.45. Python 3.15.3 and Blood 0.0.23. Blood was faster in all 70 pairs.

| Call | Python | Blood | Speedup |
|---|---:|---:|---:|
| before Bash | 31.62 | 3.67 | 8.6x |
| before Bash, stopped | 30.58 | 3.85 | 8.0x |
| before Read, 8 KB of source | 41.75 | 3.65 | 11.4x |
| before Read, 96 KB with a key | 58.98 | 5.27 | 11.2x |
| after Bash, 1 KB, no key | 30.12 | 3.73 | 8.1x |
| after Bash, 1 KB, one key | 31.24 | 3.98 | 7.8x |
| after Bash, 30 KB of source | 44.83 | 4.60 | 9.7x |
| after Bash, 1 MB log | 104.48 | 7.58 | 13.8x |
| after Bash, 1 MB of source | 418.37 | 11.95 | 35.0x |
| after a failed call | 31.71 | 4.03 | 7.9x |

A separate run included the plugin launcher on a busy Mac (load 90.7). Before Bash, the old Python hook took 68.4 ms and the shell launching Blood took 17.3 ms. These are medians of seven alternating pairs after a warm-up, with the same small event sent through a pipe. They do not include the first session's build.

## Check the installed behavior

From the repository root run `python3 tests/live.py --redaction`. This starts real Claude Code sessions against a local test server. It checks the requests and transcripts, including the Monitor queue. It does not check the screen, telemetry or raw output files. For a manual rebuild after changing the source run `make -C blood build`.
