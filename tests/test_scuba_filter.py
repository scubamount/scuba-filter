"""python3 -m unittest discover tests"""
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from count import JWT, KNOWN, LONG, ORDINARY, PLACES, ROOT, TYPED, filled, in_files, in_urls, make, private_keys, removed  # noqa: E402
from scuba_filter import KEYS, clean  # noqa: E402

GONE = "[Scuba Filter: secret removed]"
HOOKS = json.loads((ROOT / "hooks" / "hooks.json").read_text())["hooks"]


def hook(event, **env):
    """Runs the hook as Claude Code does: the command from hooks.json, the event on standard input."""
    [group] = HOOKS.get(event["hook_event_name"], HOOKS["PostToolUse"])
    [handler] = group["hooks"]
    args = [arg.replace("${CLAUDE_PLUGIN_ROOT}", str(ROOT)) for arg in handler["args"]]
    done = subprocess.run([sys.executable, *args], input=json.dumps(event).encode(), capture_output=True, env={**os.environ, **env})
    return done.returncode, done.stdout.decode(), done.stderr.decode()


class Rules(unittest.TestCase):
    def test_every_format_in_every_place(self):
        cases = [*filled([key for key in KNOWN if not key.startswith("ASIA")] + [JWT], PLACES, 3), *in_urls(20), *private_keys()]
        self.assertEqual([text for text, key in cases if not removed(text, key)], [])

    def test_every_rule_is_used(self):
        texts = [make(key) for key in [*KNOWN * 3, JWT]] + [text for text, _ in private_keys()]
        self.assertEqual({kind for text in texts for kind in clean(text)[1]}, {kind for kind, _, _ in KEYS})

    def test_the_kind_is_right(self):
        for key, kind in {"sk-ant-api03-<s93>AA": "Anthropic key", "sk-proj-<w80>": "API key", "ghp_<w36>": "GitHub token"}.items():
            self.assertEqual(clean(f"x {make(key)}, y"), (f"x [Scuba Filter: {kind} removed], y", [kind]))

    def test_two_forms_of_a_key(self):
        for key in ("24136617d8361e222334386885055442", "k3v9-x2m7-qwer-8n4b-zt5c"):  # one long piece, or many short ones
            self.assertEqual(clean("sk-" + key)[1], ["API key"])

    def test_a_key_after_a_color_code(self):
        for code in ("m", "0m", "32m", "38;5;208m", "K"):
            self.assertEqual(clean(f"\x1b[{code}{make('ghp_<w36>')}")[1], ["GitHub token"], code)

    def test_keys_that_only_have_a_name(self):
        for place, value in {
            # NAME=value: 8 characters or more
            "OPENAI_API_KEY='{}'": "sunflower", 'TOKEN="{}"': "two sunflowers", "SECRET_KEY_BASE={}": "sunflower", "API_KEY_2={}": "sunflower", "PRIVATE_KEY={}": "sunflower",
            "MYSQL_PASSWD={}": "sunflower", "SSH_PASSPHRASE={}": "sunflower", "SMTP_PASS={}": "sunflowe", "DB_PASSWORD={}": "it's-sunflower-time",
            '"Env": ["POSTGRES_PASSWORD={}", "A=1"]': "sunflower",
            # other files: 8 characters or more that look random
            "aws_secret_access_key = {}": "<h40>", "//registry.example.com/:_authToken={}": "<h36>", "//registry.example.com/:_auth={}": "<h60>",
            '"auth": "{}"': "<h60>", "    token: {}": "<h60>", "api_key: {}": "<h32>", "api_key_2: {}": "<h32>", "app_key: {}": "base64:<h43>=",
            "passphrase: {}": "<h32>", "<password>{}</password>": "<h32>", '{{\\"refresh_token\\":\\"{}\\"}}': "<h43>",
            # code, headers and commands
            '$env:TOKEN = "{}"': "<h32>", 'token := "{}"': "<h32>", ':token => "{}"': "<h32>", "apikey={}&page=2": "<h32>",
            "> Authorization: Basic {}": "<h60>", "> Authorization: {}": "<h40>", "sent Bearer {}": "<h40>", "serve --api-key {} --port 80": "<h32>",
            'environ["API_KEY"] = "{}"': "<h32>", "environ.setdefault('API_KEY', '{}')": "<h32>", "api_key=SecretStr('{}'),": "<h32>", "connect(token=b'{}')": "<h32>",
            'if (token === "{}") {{': "<h32>",
            # the output of grep with colors, and JSON inside JSON inside JSON
            "\x1b[35mapp.env\x1b[m\x1b[36m:\x1b[m\x1b[1;31mAPI_KEY\x1b[m={}": "<h32>", "\x1b[1;31mapi_key\x1b[m: {}": "<h32>",
            '{{"a": "{{\\"b\\": \\"{{\\\\\\"token\\\\\\": \\\\\\"{}\\\\\\"}}\\"}}"}}': "<h32>",
            # the name and the value apart
            "- name: API_KEY\n  value: {}": "<h32>", '{{"name":"API_KEY","value":"{}"}}': "<h32>", '<add key="ApiKey" value="{}" />': "<h32>",
        }.items():
            with self.subTest(place):
                self.assertEqual(clean(place.format(make(value)))[0], place.format(GONE))

    def test_a_password_with_signs(self):
        closed = ("  password: {}", "     3\t  password: {}", "password: {}  # change me", "password: {}\r\nuser: app\r\n", "password: '{}'", '"password": "{}",',
                  '{{"user":"app","password":"{}","port":1}}', '"SecretString": "{{\\"password\\":\\"{}\\"}}"', '"config.yaml": "db:\\n  password: {}\\n  user: app\\n"',
                  "spring.datasource.password={}", "DB_PASSWORD={}", 'export DB_PASSWORD="{}"', '            "DB_PASSWORD={}",', '["A=1","DB_PASSWORD={}","B=2"]',
                  "docker run -e DB_PASSWORD={} image", "<password>{}</password>", "define('DB_PASSWORD', '{}');", "tool --password '{}' --verbose", "The password `{}` works.")
        for place in closed:
            with self.subTest(place):
                self.assertEqual(clean(place.format("Xk9(mP2,vL5|nQ8?"))[0], place.format(GONE))
        for place in (*closed, "Server=db;Password={};Encrypt=true", "tool --password {} --verbose"):
            with self.subTest(place):
                self.assertEqual(clean(place.format("Xk9#mP2&vL5@nQ8!"))[0], place.format(GONE))
        for password in ("Xk9#mP2&vL5@nQ8!", "p4ss", "zette", "%40b1c"):
            self.assertEqual(clean(f"postgres://app:{password}@db.example.com/shop")[0], "postgres://app:[Scuba Filter: password removed]@db.example.com/shop")

    def test_a_password_with_quotes_in_it(self):
        self.assertEqual(clean("DB_PASSWORD=u`)W99t#N<#R")[0], f"DB_PASSWORD={GONE}")  # u` is no opening quote
        self.assertEqual(clean('password: "Xk9(mP2,vL5|nQ8?')[0], f'password: "{GONE}')  # a line that is cut off
        for text in ("password: 'Xk9''#mP2$vL5@'", "password: Xk9\"#mP2'vL5@", "tool --password 'Xk9'\\''#mP2$vL5@' --verbose", "create user app password 'Xk9''#mP2$vL5@';",
                     'DB_PASSWORD=Xk9"#mP2\\vL5@', '{"password": "Xk9\\"#mP2\\\\vL5@"}',
                     '"x": "{\\"password\\": \\"Xk9\\\\\\"#mP2\\\\\\\\vL5@\\"}"', '            "DB_PASSWORD=Xk9\\"#mP2\\\\vL5@",'):
            with self.subTest(text):
                self.assertEqual(clean(text)[0], re.sub("Xk9.*vL5@", GONE, text))

    def test_what_looks_random(self):
        for value in ("a1b2c3d4", "abcd1234efgh", "qwkdhrvn3tzplmcx8gjbfyk", "XXTUQAETTKI2RJGV", "q7XxXx2Lm9Kp4Rt8"):
            self.assertEqual(clean(f"token: {value}")[0], f"token: {GONE}")

    def test_a_name_in_a_value(self):
        value = "k3v9x2m7qwer"
        for text in ("DB_PASSWORD=MY_TOKEN=sunflower", f'DB_PASSWORD="my secret: {value}"', f"password: secret={value}"):
            self.assertEqual(clean(text)[1], ["secret"])

    def test_most_passwords_with_any_sign(self):
        cases = in_files(100)
        self.assertGreater(sum(removed(text, key) for text, key in cases), 0.95 * len(cases))

    def test_long_values_and_typed_names(self):
        for text, key in [*filled(["<p900>", "<p9000>"], LONG, 3), *filled(["<h40>"], TYPED, 3)]:
            self.assertTrue(removed(text, key), text[:60])
        for end in ("xxxx", "Key", "Sha256"):  # by chance, so this is no example and no name in code
            self.assertEqual(clean(f"token: {'k3v9' * 30}{end}")[0], f"token: {GONE}")

    def test_ordinary_text_stays(self):
        for name, templates in ORDINARY.items():
            for template in templates:
                line = make(template)
                with self.subTest(name):
                    self.assertEqual(clean(line), (line, []))

    def test_twice_is_the_same_as_once(self):
        text = "\n".join(text for text, _ in [*filled(KNOWN, PLACES, 1), *private_keys()])
        self.assertEqual(clean(clean(text)[0]), (clean(text)[0], []))

    def test_no_input_makes_it_slow(self):
        begin = "-----BEGIN " + "PRIVATE KEY-----"
        for piece in ["a", "A1", " ", "\n", "sk-", "-eyJ", "0meyJ", "token=", "token ", "TOKEN=", "://a:", "_key: ", begin, begin + "A" * 39 + "\n", "keya", "AA:",
                      "TOKEN=\n", "TOKEN=$(", "token=a(", 'token="', "token:'", 'token=\\"', "token: x = ", "token=1.1", "token=''", "a&token=", "token=[", "token=a,",
                      "token\x1b[m", "token=\x1b[1;31m", "\x1b[", 'token\\\\\\"', 'token=\\\\\\"', "sig=", "sig=%2B"]:
            start = time.perf_counter()
            clean(piece * (200_000 // len(piece)))
            self.assertLess(time.perf_counter() - start, 5, piece)

    def test_command_line_keeps_every_other_byte(self):
        key = make("ghp_<w36>").encode()
        done = subprocess.run([sys.executable, str(ROOT / "scuba_filter.py")], input=b"\xff\r\n" + key + b"\r\n\x00\xe4", capture_output=True, check=True)
        self.assertEqual(done.stdout, b"\xff\r\n[Scuba Filter: GitHub token removed]\r\n\x00\xe4")
        self.assertEqual(done.stderr.decode().strip(), "scuba-filter: removed 1 key (GitHub token)")


class Hook(unittest.TestCase):
    def setUp(self):
        self.key = make("ghp_<w36>")

    def after(self, tool, response):
        return hook({"hook_event_name": "PostToolUse", "tool_name": tool, "tool_input": {}, "tool_response": response})

    def test_the_result_keeps_its_form(self):
        code, out, _ = self.after("Bash", {"stdout": f"a {self.key}", "stderr": "", "interrupted": False, "isImage": False, "n": [1, None, {"b": self.key}]})
        answer = json.loads(out)["hookSpecificOutput"]
        gone = "[Scuba Filter: GitHub token removed]"
        self.assertEqual(answer["updatedToolOutput"], {"stdout": f"a {gone}", "stderr": "", "interrupted": False, "isImage": False, "n": [1, None, {"b": gone}]})
        self.assertIn("2 keys (GitHub token)", answer["additionalContext"])
        self.assertEqual((code, self.key in out), (0, False))

    def test_text_and_blocks_of_an_mcp_tool(self):
        for response in (self.key, [{"type": "text", "text": self.key}]):
            self.assertNotIn(self.key, self.after("mcp__a__b", response)[1])

    def test_nothing_to_say(self):
        self.assertEqual(self.after("Bash", {"stdout": "hello", "stderr": ""}), (0, "", ""))
        self.assertEqual(hook({"hook_event_name": "PostToolUse", "tool_name": "mcp__a__b"}), (0, "", ""))

    def test_no_note_when_claude_does_not_see_the_text(self):
        answer = json.loads(self.after("Edit", {"filePath": "/a", "originalFile": self.key})[1])["hookSpecificOutput"]
        self.assertEqual(sorted(answer), ["hookEventName", "updatedToolOutput"])

    def test_a_failed_call_is_reported_without_the_key(self):
        code, out, _ = hook({"hook_event_name": "PostToolUseFailure", "tool_name": "Bash", "tool_input": {}, "error": f"Exit code 1\n{self.key}"})
        answer = json.loads(out)
        self.assertIn("1 key (GitHub token)", answer["hookSpecificOutput"]["additionalContext"])
        self.assertEqual(answer["systemMessage"], answer["hookSpecificOutput"]["additionalContext"])
        self.assertEqual((code, self.key in out), (0, False))

    def test_a_placeholder_is_not_written(self):
        event = {"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "/a/.env", "content": "A=1"}}
        self.assertEqual(hook(event), (0, "", ""))
        line = f"TOKEN={clean(self.key)[0]}"
        for tool, tool_input in {"Write": {"file_path": "/a/.env", "content": line}, "Edit": {"file_path": "/a/.env", "old_string": "A=1", "new_string": line},
                                 "Bash": {"command": f"echo '{line}' > .env"}, "Monitor": {"command": f"echo '{line}' > .env"},
                                 "mcp__files__write_file": {"path": "/a/.env", "content": line}, "a tool of next year": {"lines": [line]}}.items():
            with self.subTest(tool):
                answer = json.loads(hook({**event, "tool_name": tool, "tool_input": tool_input})[1] or "{}")
                self.assertEqual(answer.get("hookSpecificOutput", {}).get("permissionDecision"), "deny")
        for tool in ("Agent", "Grep", "SubagentHandback"):  # to talk about it is fine
            self.assertEqual(hook({**event, "tool_name": tool, "tool_input": {"prompt": line}}), (0, "", ""))

    def test_a_failure_is_loud_and_does_not_show_the_key(self):
        code, out, err = hook({"hook_event_name": self.key})
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Scuba Filter failed (KeyError)", err)
        self.assertNotIn(self.key, err)

    def test_a_hook_that_can_not_start_stops_the_call(self):
        self.assertEqual({handler["onFailure"] for groups in HOOKS.values() for group in groups for handler in group["hooks"]}, {"block"})

    def test_files_of_the_project_are_not_imported(self):
        with tempfile.TemporaryDirectory() as folder:
            pathlib.Path(folder, "json.py").write_text("raise SystemExit(1)")
            event = {"hook_event_name": "PostToolUse", "tool_name": "Bash", "tool_response": self.key}
            self.assertIn("GitHub token removed", hook(event, PYTHONPATH=folder)[1])


if __name__ == "__main__":
    unittest.main()
