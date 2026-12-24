"""Hook for Claude Code: removes keys from the result of a tool call before Claude reads it.

Claude Code starts this program before and after each tool call, writes the event as JSON to standard input and reads
the answer from standard output. The fields are described at https://code.claude.com/docs/en/hooks
"""
import json
import re
import sys

from scuba_filter import clean, summary

PLACEHOLDER = re.compile(r"\[Scuba Filter: [\w ]{1,40} removed\]")
EDITORS = ("Edit", "Write", "NotebookEdit")
# These tools only read or talk. Any other tool, one of an MCP server too, could write a placeholder where a key belongs.
READERS = ("Agent", "AskUserQuestion", "ExitPlanMode", "Glob", "Grep", "LSP", "PushNotification", "Read", "ReportFindings", "SendMessage",
           "StructuredOutput", "SubagentHandback", "TaskCreate", "TaskUpdate", "TodoWrite", "WebFetch", "WebSearch")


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


def before(event):
    """Stops a call that could write a placeholder where a key belongs."""
    if event["tool_name"] not in READERS and PLACEHOLDER.search(json.dumps(event["tool_input"], ensure_ascii=False)):
        return {"permissionDecision": "deny", "permissionDecisionReason": (
            "Scuba Filter stopped this call: it holds a placeholder, and writing that would destroy a key. The key is still in its file. "
            "A command such as cp or sed can copy it, and Edit can change the other lines.")}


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
