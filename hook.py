"""Hook for Claude Code: removes keys from the result of a tool call before Claude reads it.

Claude Code starts this program before and after each tool call, writes the event as JSON to standard input and reads
the answer from standard output. The fields are described at https://code.claude.com/docs/en/hooks
"""
import itertools
import json
import os
import re
import sys

from scuba_filter import clean, summary

PLACEHOLDER = re.compile(r"\[Scuba Filter: [\w ]{1,40} removed\]")
EDITORS = ("Edit", "Write", "NotebookEdit")
# These tools only read or talk. Any other tool, one of an MCP server too, could write a placeholder where a key belongs.
READERS = ("Agent", "AskUserQuestion", "ExitPlanMode", "Glob", "Grep", "LSP", "PushNotification", "Read", "ReportFindings", "SendMessage",
           "StructuredOutput", "SubagentHandback", "TaskCreate", "TaskUpdate", "TodoWrite", "WebFetch", "WebSearch")
PICTURES = (".gif", ".jpeg", ".jpg", ".pdf", ".png", ".webp")  # Read does not show these as text

# Claude Code sends a long text of the Read tool to its model to count it, before a hook can clean it. So a key may only be in a short one.
# The count starts at 12,500 bytes or later. A lower limit in this setting makes it start earlier, at half a byte for each token or later.
TOKENS = re.match(r"\s*\+?0*([1-9]\d{0,12})", os.environ.get("CLAUDE_CODE_FILE_READ_MAX_OUTPUT_TOKENS", ""))
SHORT = min(10_000, int(TOKENS[1]) * 2 // 5) if TOKENS else 10_000
MOST = 10_000_000  # no search for keys in a longer text
AROUND = 300  # lines before and after a part, to see a key that lies across its edge


def walk(value, found):
    """Cleans every string and keeps the form. Claude Code ignores a new result that has another form than the old one."""
    if isinstance(value, str):
        text, kinds = clean(value)
        found += kinds
        return text
    if isinstance(value, list):
        return [walk(item, found) for item in value]
    if isinstance(value, dict):
        return {name: walk(item, found) for name, item in value.items()}
    return value


def read_lines(path, first, count):
    """The lines that Read would show, with AROUND more on both sides, and the place of the first one in this list."""
    with open(path, "rb") as file:
        encoding = "utf-16" if file.read(2) in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
    lines, size, number, start = [], 0, 0, max(0, first - 1 - AROUND)
    with open(path, encoding=encoding, errors="replace", newline="\n") as file:
        while size <= MOST and not (count and number >= first - 1 + count + AROUND):
            line = file.readline(MOST)
            if not line:
                break
            if number >= start:
                lines.append(line)
                size += len(line)
            number += line.endswith("\n")
    return lines, first - 1 - start


def read_cells(path):
    """The cells of a notebook as Read counts them: no forms for a browser, and no outputs of more than 10,000 characters."""
    def text(value):
        return "".join(line if line.endswith("\n") else line + "\n" for line in value) if isinstance(value, list) else value or ""
    with open(path, encoding="utf-8", errors="replace") as file:
        notebook = json.load(file)
    cells = []
    for cell in notebook["cells"]:
        outputs = [text(value) for output in cell.get("outputs", []) for value in (
            output.get("text"), output.get("evalue"), output.get("traceback"), *map(output.get("data", {}).get, ("text/plain", "image/png", "image/jpeg")))]
        cells.append([text(cell["source"]), outputs if sum(map(len, outputs)) < 12_000 else [], "-" * 100])  # Read adds about 100 characters
    return cells


def length(lines):
    return sum(len(line.encode()) for line in lines)


def cuts(lines, edge):
    """True when a key, or its name and its value, lie on both sides of this edge. A filter that sees one side would not know it."""
    left, right = "".join(lines[max(0, edge - AROUND):edge]), "".join(lines[edge:edge + AROUND])
    return clean(left + right)[0] != clean(left)[0] + clean(right)[0]


def parts(lines, begin, end):
    """Divides the lines into at most ten parts: short ones, and long ones without a key. The last value says whether that worked for the part."""
    cleaned = clean("".join(lines), keep_lines=True)[0].split("\n")
    held = [line.rstrip("\n") != other for line, other in zip(lines, cleaned)]
    while cuts(lines, begin):
        begin -= 1
    found = []
    while begin < end and len(found) < 10:
        stop, size, key = begin, 0, False
        while stop < end:
            size, key = size + length(lines[stop:stop + 1]), key or held[stop]
            if key and size > SHORT:
                break
            stop += 1
        stop = next(edge for edge in itertools.chain(range(stop, begin, -1), range(stop + 1, len(lines) + 1)) if not cuts(lines, edge))
        found.append((begin, stop, length(lines[begin:stop]) <= SHORT or not any(held[begin:stop])))
        begin = stop
    return found


def before_read(event):
    """Stops the Read of a long text with a key in it, and names the parts to read instead."""
    path = os.path.join(event["cwd"], os.path.expanduser(event["tool_input"]["file_path"]))
    if path.lower().endswith(PICTURES) or not os.path.isfile(path):
        return None
    notebook, kinds, found = path.lower().endswith(".ipynb"), [], []
    if notebook:  # Read counts all of it, whatever part it shows
        cells = read_cells(path)
        if length([json.dumps(cells, ensure_ascii=False)]) > SHORT:
            walk(cells, kinds)
    else:
        first, count = event["tool_input"].get("offset") or 1, event["tool_input"].get("limit")
        lines, begin = read_lines(path, first, count)
        if length(lines) > MOST:
            return "The text is too long to look for keys in it. Read a smaller part, or print pieces with a command such as jq, grep or sed."
        end = min(len(lines), begin + count) if count else len(lines)
        if length(lines[begin:end]) > SHORT:
            kinds = clean("".join(lines[begin:end]))[1]
        if kinds or cuts(lines, begin) or cuts(lines, end):
            found = parts(lines, begin, end)
    if not kinds and not found:
        return None
    reason = (f"The text has {summary(kinds)} in it and is too long to be cleaned in one piece." if kinds else
              "The part begins or ends inside a key, so Scuba Filter would not know the key.")
    shown = "; ".join(f"offset {first + a - begin}, limit {b - a}" for a, b, fits in found if fits)
    if shown:
        reason += f" Read these parts instead: {shown}."
    if notebook or found[-1][1] < end or not all(fits for _, _, fits in found):
        reason += (f" {'For the rest, a' if shown else 'A'} command such as jq, grep or sed can print pieces of this file, and Scuba Filter "
                   "removes the keys from what it prints.")
    return reason


def before(event):
    """Stops a call that could write a placeholder where a key belongs, and the Read of a long text with a key in it."""
    reason = None
    if event["tool_name"] == "Read":
        reason = before_read(event)
    elif event["tool_name"] not in READERS and PLACEHOLDER.search(json.dumps(event["tool_input"], ensure_ascii=False)):
        reason = ("It holds a placeholder, and writing that would destroy a key. The key is still in its file. "
                  "A command such as cp or sed can copy it, and Edit can change the other lines.")
    if reason:
        return {"permissionDecision": "deny", "permissionDecisionReason": f"Scuba Filter stopped this call. {reason}"}


def after(event):
    found = []
    result = walk(event.get("tool_response"), found)
    if found:
        answer = {"updatedToolOutput": result}
        if event["tool_name"] not in EDITORS:  # Claude does not see the text of the file in their results
            answer["additionalContext"] = (f"Scuba Filter removed {summary(found)} from this result to keep this conversation free of keys. "
                                           "The real values are unchanged in their file or service.")
        return answer


def after_failure(event):
    """Claude Code has no field that changes the output of a failed call, so say what happened."""
    found = []
    walk(event.get("error"), found)
    if found:
        return {"additionalContext": (f"This failed call printed {summary(found)}. Claude Code lets no hook change the output of a failed call, "
                                      "so Scuba Filter removed nothing. What was printed is now in this conversation and in its transcript. "
                                      "It should be revoked and replaced.")}


if __name__ == "__main__":
    try:
        event = json.loads(sys.stdin.buffer.read())
        name = event["hook_event_name"]
        answer = {"PreToolUse": before, "PostToolUse": after, "PostToolUseFailure": after_failure}[name](event)
        if answer:
            output = {"hookSpecificOutput": {"hookEventName": name, **answer}}
            if name == "PostToolUseFailure":
                output["systemMessage"] = answer["additionalContext"]  # the same words for the person
            print(json.dumps(output))
    except Exception as error:
        # Exit code 2 stops a call that has not started, and tells Claude about one that has. The text of the error could hold a key.
        print(f"Scuba Filter failed ({type(error).__name__}), so this call is not checked for keys.", file=sys.stderr)
        sys.exit(2)
