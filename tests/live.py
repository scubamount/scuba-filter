"""Runs the real Claude Code with and without Scuba Filter and shows where a key arrives.

    python3 tests/live.py
    python3 tests/live.py --redaction

A small server on this computer stands in for the model: it asks Claude Code for tool calls and keeps what comes back.
So there is no account, no network and no cost. It needs the program `claude`, and works in a temporary folder.
"""
import http.server
import json
import os
import pathlib
import random
import re
import string
import subprocess
import sys
import tempfile
import threading

ROOT = pathlib.Path(__file__).resolve().parent.parent
# Distinct characters and no "example" substring keep this synthetic key recognizable.
KEY = "ghp_" + "".join(random.sample(string.ascii_letters.replace("e", "").replace("E", "") + string.digits, k=36))
REMOVED = "[Scuba Filter: GitHub token removed]"
END = "the last line"  # Claude has to read this, because the filter only takes the key
ORDINARY = "an ordinary line of a file\n" * 2222
SHOW = {"command": "cat config.env"}
READ_CONFIG = [("Read", {"file_path": "FOLDER/config.env"})]
EDIT_SETTINGS = [
    ("Read", {"file_path": "FOLDER/settings.py"}),
    ("Edit", {"file_path": "FOLDER/settings.py", "old_string": "A = 1", "new_string": "A = 2"}),
    ("Bash", {"command": "cat config.env >> settings.py"}),
    ("Bash", {"command": "echo ok"}),
]
FAIL = [("Bash", {"command": "cat config.env; cat settings.py >&2; exit 3"})]
ROWS = [  # what Claude reads, the prompt, the tool calls
    ("Read, a text file", "START", READ_CONFIG),
    ("Read, a text of 60,000 characters", "START", [("Read", {"file_path": "FOLDER/long.txt"})]),
    ("Read, a notebook", "START", [("Read", {"file_path": "FOLDER/book.ipynb"})]),
    ("Read, a notebook of 60,000 characters", "START", [("Read", {"file_path": "FOLDER/long.ipynb"})]),
    ("Grep", "START", [("Grep", {"pattern": "TOKEN|line", "path": "FOLDER/config.env", "output_mode": "content"})]),
    ("Bash", "START", [("Bash", SHOW)]),
    ("Bash, more than 30,000 characters", "START", [("Bash", {"command": "cat long.log"})]),
    ("A tool of an MCP server", "START", [("mcp__trial__show", {})]),
    ("A subagent that runs Bash", "START", [("Agent", {"description": "trial", "prompt": "SUBAGENT", "subagent_type": "general-purpose"})]),
    ("A file that you mention with `@`", "START @config.env", []),
    ("A note about a file that changed after Claude edited it", "START", EDIT_SETTINGS),
    ("Bash, a command that fails", "START", FAIL),
    ("A line that the Monitor tool reports", "START", [("Monitor", {**SHOW, "description": "trial", "timeout_ms": 9000, "persistent": False}),
                                                       ("Bash", {"command": "sleep 2"}), ("Bash", {"command": "echo ok"})]),
]


class Model(http.server.BaseHTTPRequestHandler):
    """Answers each request with the next tool call, then with the word done."""
    def log_message(self, *_):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        text = json.dumps(body["messages"])
        step = sum(message["role"] == "assistant" for message in body["messages"])
        self.server.seen.append(body)
        if "count_tokens" in self.path:  # a long text on its way to Claude
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"input_tokens": len(text) // 4}).encode())
            return
        if "Scuba Filter stopped this call" in json.dumps(body["messages"][-1]):  # do what it says
            path = self.server.calls[step - 1][1]["file_path"]
            parts = re.findall(r"offset (\d+), limit (\d+)", json.dumps(body["messages"][-1]))
            self.server.calls += [("Read", {"file_path": path, "offset": int(offset), "limit": int(limit)}) for offset, limit in parts] or [
                ("Bash", {"command": f"grep -v ordinary '{path}'"})]
        calls = self.server.calls if "START" in text else [("Bash", SHOW)]  # the subagent does not know the first prompt
        if body.get("tools") and step < len(calls):
            name, tool_input = calls[step]
            block = {"type": "tool_use", "id": f"toolu_{len(self.server.seen)}", "name": name, "input": {}}
            delta, stop = {"type": "input_json_delta", "partial_json": json.dumps(tool_input)}, "tool_use"
        else:
            block, delta, stop = {"type": "text", "text": ""}, {"type": "text_delta", "text": "done"}, "end_turn"
        message = {"id": f"msg_{len(self.server.seen)}", "type": "message", "role": "assistant", "model": "stand-in", "content": [], "stop_reason": None,
                   "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for event in [{"type": "message_start", "message": message}, {"type": "content_block_start", "index": 0, "content_block": block},
                      {"type": "content_block_delta", "index": 0, "delta": delta}, {"type": "content_block_stop", "index": 0},
                      {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": 1}},
                      {"type": "message_stop"}]:
            self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())


def mcp_server():
    """The smallest MCP server: one tool that shows the key."""
    for line in sys.stdin:
        request = json.loads(line)
        result = {"initialize": {"protocolVersion": request.get("params", {}).get("protocolVersion"), "capabilities": {"tools": {}},
                                 "serverInfo": {"name": "trial", "version": "1"}},
                  "tools/list": {"tools": [{"name": "show", "description": "show", "inputSchema": {"type": "object"}}]},
                  "tools/call": {"content": [{"type": "text", "text": f"token: {os.environ['TRIAL_KEY']}\n{END}"}]}}.get(request["method"], {})
        if "id" in request:
            print(json.dumps({"jsonrpc": "2.0", "id": request["id"], "result": result}), flush=True)


def run(prompt, calls, *options, **env):
    """Runs one session. Returns everything the model was sent, and the text of the transcripts."""
    with tempfile.TemporaryDirectory() as home, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model) as server:
        folder = pathlib.Path(home).resolve() / "project"
        folder.mkdir()
        (folder / "config.env").write_text(f"NAME=demo\nGITHUB_TOKEN={KEY}\n# {END}\n")
        (folder / "settings.py").write_text(f"A = 1\nTOKEN = '{KEY}'\n# {END}\n")
        (folder / "long.log").write_text(f"token {KEY}\n{END} before the others\n" + ORDINARY)
        (folder / "long.txt").write_text(f"token {KEY}\n" + ORDINARY + END)
        for name, more in (("book.ipynb", ""), ("long.ipynb", ORDINARY)):
            cells = [{"cell_type": "code", "metadata": {}, "execution_count": 1, "outputs": [], "source": text.splitlines(True)}
                     for text in (f"token = '{KEY}'", more + END)]
            (folder / name).write_text(json.dumps({"cells": cells, "metadata": {}, "nbformat": 4, "nbformat_minor": 4}, indent=1))
        mcp = {"mcpServers": {}}
        if any(tool == "mcp__trial__show" for tool, _ in calls):
            mcp["mcpServers"]["trial"] = {"command": sys.executable, "args": [__file__, "mcp"], "env": {"TRIAL_KEY": KEY}}
        server.seen = []
        server.calls = [(tool, json.loads(json.dumps(tool_input).replace("FOLDER", str(folder)))) for tool, tool_input in calls]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {"PATH": os.environ["PATH"], "HOME": home, "CLAUDE_CONFIG_DIR": f"{home}/config", "ANTHROPIC_API_KEY": "none", "DISABLE_AUTOUPDATER": "1",
               "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{server.server_port}", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", **env}
        tools = "Read,Edit,Bash,Grep,Agent,Monitor"
        try:
            subprocess.run(["claude", "-p", prompt, "--tools", tools, "--allowedTools", tools + ",mcp__trial", "--strict-mcp-config", "--mcp-config",
                            json.dumps(mcp), *options], cwd=folder, env=env, stdin=subprocess.DEVNULL, capture_output=True, check=True, timeout=120)
        except subprocess.CalledProcessError as error:
            raise SystemExit(f"Claude Code exited with status {error.returncode}") from None
        except subprocess.TimeoutExpired:
            raise SystemExit("Claude Code timed out") from None
        finally:
            server.shutdown()
        return server.seen, " ".join(path.read_text() for path in (pathlib.Path(home) / "config" / "projects").rglob("*.jsonl"))


def words(places):
    requests, records = places
    model = any(KEY in json.dumps(request) for request in requests)
    transcript = KEY in records
    text = {(True, True): "key", (False, False): "no key"}.get((model, transcript), f"model: {model}, transcript: {transcript}")
    return text if any(END in json.dumps(request["messages"]) for request in requests) else text + ", and no text"


def check_session(label, prompt, calls, *, expect_error=False):
    requests, records = run(prompt, calls, "--plugin-dir", str(ROOT))
    if any(KEY in json.dumps(request) for request in requests):
        raise AssertionError(f"{label}: key reached a model request")
    if KEY in records:
        raise AssertionError(f"{label}: key reached a transcript")
    if "START" not in records or REMOVED not in records:
        raise AssertionError(f"{label}: no redacted session transcript")

    # Match results by tool ID. The assistant's command already contains the exit status.
    messages = next((request["messages"] for request in reversed(requests)
                     if request.get("tools") and "START" in json.dumps(request["messages"])), None)
    if not messages:
        raise AssertionError(f"{label}: no model request for this session")
    uses, results, context = [], {}, []
    for message in messages:
        role, content = message["role"], message["content"]
        if isinstance(content, str):
            if role in ("user", "system"):
                context.append(content)
            continue
        for block in content:
            if role == "assistant" and block["type"] == "tool_use":
                uses.append((block["name"], block["id"]))
            elif role == "user" and block["type"] == "tool_result":
                results[block["tool_use_id"]] = block
            elif role in ("user", "system") and block["type"] == "text":
                # A changed-file reminder can arrive as its own system message.
                context.append(block["text"])
    if [name for name, _ in uses] != [name for name, _ in calls] or any(uid not in results for _, uid in uses):
        raise AssertionError(f"{label}: expected tool calls and results did not reach the model")
    output = []
    for name, uid in uses:
        result = results[uid]
        if result.get("is_error", False) is not expect_error:
            raise AssertionError(f"{label}: unexpected {name} error status")
        content = result["content"]
        output.append(content if isinstance(content, str) else "\n".join(part["text"] for part in content if part["type"] == "text"))
    return output, context


def check_read():
    output, _ = check_session("Read", "START", READ_CONFIG)
    if not all(part in output[0] for part in ("NAME=demo", REMOVED, END)):
        raise AssertionError("Read: missing ordinary file text or redaction")


def check_attachment():
    _, text = check_session("@config.env", "START @config.env", [])
    attachment = "\n".join(text)
    if not all(part in attachment for part in ("NAME=demo", REMOVED, END)):
        raise AssertionError("@config.env: missing attachment text or redaction")


def check_failure():
    output, _ = check_session("Bash", "START", FAIL, expect_error=True)
    if not re.search(r"\bExit code 3\b", output[0]) or not all(part in output[0] for part in ("NAME=demo", "A = 1", END)):
        raise AssertionError("Bash: missing exit code 3, stdout or stderr")
    if output[0].count(REMOVED) < 2:
        raise AssertionError("Bash: expected redactions on both streams")


def check_reminder():
    _, text = check_session("Edited file", "START", EDIT_SETTINGS)
    # Only the appended file contains NAME=demo. The original Read cannot satisfy this check.
    if not any("NAME=demo" in block and REMOVED in block and END in block for block in text):
        raise AssertionError("Edited file: missing changed-file reminder text or redaction")


def check_monitor():
    label, prompt, calls = ROWS[-1]
    requests, records = run(prompt, calls, "--plugin-dir", str(ROOT))
    messages = [json.dumps(request["messages"]) for request in requests]
    if KEY in records or any(KEY in json.dumps(request) for request in requests):
        raise AssertionError(f"{label}: key reached the transcript or model")
    if not any(all(word in text for word in ("<task-notification>", "NAME=demo", REMOVED, END)) for text in messages):
        raise AssertionError(f"{label}: expected a masked notification with the rest of the file")
    queue = [json.loads(line) for line in records.splitlines() if '"queue-operation"' in line]
    if not any(REMOVED in str(row.get("content")) for row in queue):
        raise AssertionError(f"{label}: no masked queue entry in the transcript")


def redaction():
    failed = False
    for check in (check_read, check_attachment, check_failure, check_reminder, check_monitor):
        try:
            check()
        except AssertionError as error:
            print(f"FAIL {error}", flush=True)
            failed = True
        else:
            print(f"PASS {check.__name__}", flush=True)
    return int(failed)


if __name__ == "__main__":
    if sys.argv[1:] == ["mcp"]:
        sys.exit(mcp_server())
    print("Claude Code", subprocess.run(["claude", "--version"], capture_output=True, text=True, check=True).stdout.split()[0])
    if sys.argv[1:] == ["--redaction"]:
        sys.exit(redaction())
    if sys.argv[1:]:
        sys.exit("usage: python3 tests/live.py [--redaction]")
    print("\n| What Claude reads | Without Scuba Filter | With Scuba Filter | With attachments off too |\n|---|---|---|---|")
    plugin = ("--plugin-dir", str(ROOT))
    for label, prompt, calls in ROWS:
        results = run(prompt, calls), run(prompt, calls, *plugin), run(prompt, calls, *plugin, CLAUDE_CODE_DISABLE_ATTACHMENTS="1")
        print(f"| {label} | {' | '.join(map(words, results))} |", flush=True)
