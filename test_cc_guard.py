"""Tests for cc-guard (hook I/O, parser, config, fail-open), cc-task and the nudge.

Run: python3 -m unittest -v test_cc_guard
Nothing here reads or writes the real ~/.config/cc-guard or ~/.local/state: every subprocess gets temp dirs by env.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import cc_guard as G  # noqa: E402

PY = [sys.executable, "-I", "-S"]
H = G.HOME
with open(os.path.join(HERE, "config.example.json")) as _f:
    EXAMPLE_CONFIG = json.load(_f)


def cpu():
    """CPU seconds used by this process and its finished children: a loaded CI runner stretches wall time, not this."""
    t = os.times()
    return t.user + t.system + t.children_user + t.children_system


class Box:
    """Temp state/conf/task dirs passed by env to subprocesses. config=None means no config file at all."""

    def __init__(self, config=EXAMPLE_CONFIG, raw_config=None):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        self.env = dict(os.environ, CC_GUARD_STATE=f"{t}/state", CC_GUARD_CONF=f"{t}/conf", CC_TASK_DIR=f"{t}/tasks",
                        CC_TASK_STATE=f"{t}/taskstate", CLAUDE_CODE_SESSION_ID="sess-123", CC_GUARD_ATTENDED="1")
        os.makedirs(f"{t}/conf")
        if raw_config is not None or config is not None:
            with open(f"{t}/conf/config.json", "w") as f:
                f.write(raw_config if raw_config is not None else json.dumps(config))

    def hook(self, payload, attended=True, raw=None):
        env = dict(self.env, CC_GUARD_ATTENDED="1" if attended else "0")
        t0 = time.time()
        r = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "hook"], input=raw if raw is not None else json.dumps(payload),
                           capture_output=True, text=True, env=env, timeout=20)
        return r, time.time() - t0

    def task(self, *args, check=True):
        r = subprocess.run(PY + [os.path.join(HERE, "cc_task.py"), *args], capture_output=True, text=True, env=self.env,
                           timeout=60)
        if check and r.returncode not in (0, 1):
            raise AssertionError(r.stderr)
        return r

    def errors(self):
        try:
            with open(os.path.join(self.env["CC_GUARD_STATE"], "errors.log")) as f:
                return f.read()
        except OSError:
            return ""


def slurp(path):
    with open(path) as f:
        return f.read()


def spit(path, text):
    with open(path, "w") as f:
        f.write(text)


class Case(unittest.TestCase):
    def box(self, **kw):
        b = Box(**kw)
        self.addCleanup(b.tmp.cleanup)
        return b


def bash(cmd, sid="sess-123", cwd=H):
    return {"session_id": sid, "tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": cwd,
            "hook_event_name": "PreToolUse"}


def out(r):
    return json.loads(r.stdout) if r.stdout.strip() else None


class RuleExamples(unittest.TestCase):
    def test_every_rule_example(self):
        self.assertEqual(G.run_tests(), 0)

    def test_example_config_is_the_fixture_config(self):
        import rules as R
        self.assertEqual(EXAMPLE_CONFIG, R.TEST_FIXTURES["config"])
        self.assertEqual(sorted(set(EXAMPLE_CONFIG) - set(G.CONFIG_KEYS)), [])


class Parser(unittest.TestCase):
    def names(self, s, cwd=H):
        return [c.name for c in G.parse(s, cwd)]

    def test_quotes_are_data(self):
        self.assertEqual(self.names("grep 'pkill -f x' notes.md"), ["grep"])

    def test_heredoc_body_is_data(self):
        self.assertEqual(self.names("cat > /tmp/x <<'EOF'\npkill -f x\ntmux kill-server\nEOF\necho done"), ["cat", "echo"])

    def test_substitutions_run(self):
        self.assertIn("pgrep", self.names('for p in $(pgrep -f x); do kill $p; done'))
        self.assertIn("rm", self.names('echo "$(rm -rf /tmp/y)"'))
        self.assertIn("rm", self.names("x=`rm -rf /tmp/y`"))

    def test_bash_c_and_wrappers(self):
        cmds = G.parse("sudo -n timeout 5 bash -c 'nice -n 10 pkill -f foo'", H)
        self.assertEqual([c.name for c in cmds], ["pkill"])
        self.assertIn("nice", cmds[0].wrappers)

    def test_where_output_goes(self):
        # 1.1.4: a captured command knows who takes its words; a pipe into unparsed code is marked
        rm, ls = G.parse("rm -rf $(ls -d /tmp/x)", H)
        self.assertTrue(ls.captured)
        self.assertEqual([u.name for u in ls.consumers], ["rm"])
        first = G.parse("ls /tmp | ( xargs rm )", H)[0]
        self.assertTrue(first.piped_opaque)
        self.assertFalse(G.parse("ls /tmp | sort", H)[0].piped_opaque)

    def test_expanded_program_word_is_split(self):
        # bash word-splits an unquoted `$X` in the program position: the program is the value's first word
        self.assertEqual(G.parse('X="rm -rf"; $X /tmp/x', H)[-1].argv, ["rm", "-rf", "/tmp/x"])
        c = G.parse('J="nice -n 5"; $J ls /tmp', H)[-1]
        self.assertEqual(c.argv, ["ls", "/tmp"])
        self.assertIn("nice", c.wrappers)
        self.assertEqual([x.name for x in G.parse('J="firejail --quiet"; $J bash -c \'ls /tmp | head\'', H)], ["ls", "head"])
        self.assertEqual(G.parse('for c in "nice -n 5 ls"; do $c /tmp; done', H)[-1].argv, ["ls", "/tmp"])
        self.assertEqual(G.parse('A="a b"; echo $A', H)[-1].argv, ["echo", "a b"])                  # arguments: one word
        self.assertEqual(G.parse('"/opt/my tools/run" /tmp', H)[-1].argv, ["/opt/my tools/run", "/tmp"])  # quoted name

    def test_cd_and_vars(self):
        c = G.parse("D=~/.cache; cd /tmp && cd sub; rm -rf $D/x", H)[-1]
        self.assertEqual(c.cwd, "/tmp/sub")
        self.assertEqual(c.argv, ["rm", "-rf", f"{H}/.cache/x"])

    def test_comments(self):
        self.assertEqual(self.names("echo hi # pkill -f x\nls"), ["echo", "ls"])

    def test_job_gate_is_a_wrapper_only_when_configured(self):
        try:
            G.apply_config({"job_gate": "heavy"})
            c = G.parse("heavy -m 3G --cwd ~/bigrepo -- git repack -a -d", "/tmp")[0]
            self.assertEqual((c.name, c.cwd, c.gated), ("git", f"{H}/bigrepo", True))
            G.apply_config({})
            self.assertEqual(G.parse("heavy -- git gc", "/tmp")[0].name, "heavy")
        finally:
            G.apply_config({})

    def test_pipes_link(self):
        a, b = G.parse("curl -s x | sh", "/tmp")
        self.assertIs(b.piped_from, a)
        self.assertIs(a.piped_to, b)

    def test_deep_nesting_is_bounded(self):
        G.parse("$(" * 400 + "ls" + ")" * 400, "/tmp")

    def test_shell_fed_heredoc_is_code(self):
        self.assertIn("pkill", self.names("sudo bash <<'EOF'\npkill -f x\nEOF"))
        self.assertNotIn("pkill", self.names("cat > f <<'EOF'\npkill -f x\nEOF"))

    def test_hostile_input_does_not_raise(self):
        for s in ["$(((", "'unterminated", '"x $(y', "a <<EOF", "`", "))))", "\\", "<(", "case x in a) ls;; esac"]:
            G.parse(s, "/tmp")

    def test_glob_match_is_segmentwise_and_bounded(self):
        self.assertFalse(G.glob_match("/srv/u/.config/cc-guard", "/*"))
        self.assertTrue(G.glob_match("/srv/u/.config/cc-guard", "/srv/*/.config/cc-*"))
        self.assertTrue(G.glob_match("/a/b/c/d", "/a/**/d"))
        self.assertFalse(G.glob_match("/a/x", "/a/[^x]"))
        t = cpu()
        G.glob_match("/" + "/".join("a" * 1 for _ in range(200)) + "/b", "/" + "/".join(["**"] * 30 + ["*"] * 30) + "/c")
        self.assertLess(cpu() - t, 1.0)


class Hook(Case):
    def setUp(self):
        self.box = Case.box(self)

    def test_deny(self):
        r, secs = self.box.hook(bash("pkill -f my-server"))
        o = out(r)
        self.assertEqual(r.returncode, 0)
        self.assertEqual(o["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("pkill-pgrep-f", o["hookSpecificOutput"]["permissionDecisionReason"])
        self.assertLess(secs, 5.0)

    def test_pass_is_silent(self):
        r, _ = self.box.hook(bash("ls -la && git status"))
        self.assertEqual((r.returncode, r.stdout), (0, ""))

    def test_never_allow(self):
        for cmd in ["ls", "pkill -f x", "sudo systemctl restart sshd", "pip install x"]:
            r, _ = self.box.hook(bash(cmd))
            self.assertNotIn('"allow"', r.stdout)

    def test_ask_attended_deny_unattended(self):
        r, _ = self.box.hook(bash("sudo systemctl restart sshd"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "ask")
        r, _ = self.box.hook(bash("sudo systemctl restart sshd"), attended=False)
        o = out(r)["hookSpecificOutput"]
        self.assertEqual(o["permissionDecision"], "deny")
        self.assertIn("unattended", o["permissionDecisionReason"])

    def test_warn_is_context_only(self):
        r, _ = self.box.hook(bash("pip install requests"))
        o = out(r)["hookSpecificOutput"]
        self.assertNotIn("permissionDecision", o)
        self.assertIn("install-third-party", o["additionalContext"])

    def test_fail_open_and_loud(self):
        r, _ = self.box.hook(None, raw="{not json")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        self.assertIn("JSONDecodeError", self.box.errors())

    def test_kill_switch_and_disabled_rule(self):
        spit(os.path.join(self.box.env["CC_GUARD_CONF"], "disabled-rules"), "pkill-pgrep-f\n")
        r, _ = self.box.hook(bash("pkill -f x"))
        self.assertEqual(r.stdout, "")
        spit(os.path.join(self.box.env["CC_GUARD_CONF"], "off"), "")
        r, _ = self.box.hook(bash("tmux kill-server"))
        self.assertEqual(r.stdout, "")

    def test_decision_logged_without_the_command(self):
        self.box.hook(bash("cat ~/.ssh/id_ed25519"))
        line = slurp(os.path.join(self.box.env["CC_GUARD_STATE"], "decisions.jsonl"))
        self.assertIn("print-secrets", line)
        self.assertNotIn("id_ed25519", line)

    def test_configured_exec_tool_is_a_shell(self):
        call = {"session_id": "g", "tool_name": "mcp__shell__exec", "cwd": H,
                "tool_input": {"command": "git config core.hooksPath x", "workdir": "/tmp/repo"}}
        r, _ = self.box.hook(call, attended=False)
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        r, _ = self.box.hook(dict(call, tool_input={"command": "ls -d /tmp"}), attended=False)
        self.assertEqual(r.stdout, "")
        r, _ = self.box.hook(dict(call, tool_name="mcp__other__exec"), attended=False)
        self.assertEqual(r.stdout, "")                  # a tool the config does not name is not judged

    def test_exec_workdir_is_relative_to_cwd_and_odd_input_is_opaque(self):
        call = {"session_id": "g", "tool_name": "mcp__shell__exec", "cwd": H,
                "tool_input": {"command": "rm -rf index", "workdir": "data"}}
        r, _ = self.box.hook(call, attended=False)
        self.assertIn("protected-delete", out(r)["hookSpecificOutput"]["permissionDecisionReason"])
        r, _ = self.box.hook(dict(call, tool_input={"command": ["rm", "-rf", "x"]}), attended=False)
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_read_tool(self):
        r, _ = self.box.hook({"session_id": "s", "tool_name": "Read", "cwd": H,
                              "tool_input": {"file_path": f"{H}/.ssh/id_ed25519"}})
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_is_attended(self):
        self.assertTrue(G.is_attended({"CLAUDE_CODE_ENTRYPOINT": "cli", "CLAUDE_CODE_SESSION_ATTENDED": "1"}))
        self.assertFalse(G.is_attended({"CLAUDE_CODE_ENTRYPOINT": "sdk-cli"}))
        self.assertFalse(G.is_attended({}))


class Config(Case):
    def test_config_rules_are_silent_without_a_config(self):
        for cmd in ["rm -rf ~/data/index", "sudo systemctl restart myapp-gateway", "pytest -n auto",
                    "cat ~/.config/myapp/secrets/token.txt", "docker system prune -af"]:
            r, _ = self.box(config=None).hook(bash(cmd))
            self.assertEqual(r.stdout, "", cmd)
            r, _ = self.box().hook(bash(cmd))
            self.assertIn("permissionDecision", r.stdout, cmd)

    def test_builtin_rules_need_no_config(self):
        box = self.box(config=None)
        for cmd in ["pkill -f x", "cat ~/.ssh/id_ed25519", "rm ~/.claude/projects/-proj/abc.jsonl",
                    "tar -cf - a | gzip > a.tgz && rm -rf a"]:
            r, _ = box.hook(bash(cmd))
            self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny", cmd)
        self.assertEqual(box.errors(), "")

    def test_a_broken_config_is_loud_and_not_fatal(self):
        box = self.box(raw_config="{broken")
        r, _ = box.hook(bash("pkill -f x"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("config.json: unreadable", box.errors())

    def test_wrong_types_and_unknown_keys_are_dropped_and_reported(self):
        box = self.box(config={"secret_paths": 5, "typo_key": 1, "critical_units": {"myapp-gateway": "x"}})
        r, _ = box.hook(bash("sudo systemctl restart myapp-gateway"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "ask")
        r, _ = box.hook(bash("cat ~/.ssh/id_ed25519"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("'secret_paths' must be a list", box.errors())
        self.assertIn("unknown key 'typo_key'", box.errors())
        r = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "status"], capture_output=True, text=True, env=box.env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("config.json: unknown key 'typo_key'", r.stdout)

    def test_transcript_protection_can_be_turned_off(self):
        r, _ = self.box(config={"protect_transcripts": False}).hook(bash("rm ~/.claude/projects/-proj/abc.jsonl"))
        self.assertEqual(r.stdout, "")


class Task(Case):
    def setUp(self):
        self.box = Case.box(self)
        self.root = os.path.join(self.box.tmp.name, "proj")
        os.makedirs(self.root)

    def start(self, verify="test -f done.txt", **kw):
        args = ["start", "demo-task", "--goal", "make done.txt", "--done-when", "done.txt exists",
                "--verify", verify, "--root", self.root, "--scope", "src/**", "--never", "db/**"]
        return self.box.task(*args)

    def test_start_baseline_red_then_green_then_close(self):
        r = self.start()
        self.assertIn("baseline RED", r.stdout)
        self.assertEqual(self.box.task("verify").returncode, 1)
        self.assertEqual(self.box.task("close").returncode, 1)           # red: not closed
        spit(os.path.join(self.root, "done.txt"), "")
        self.assertEqual(self.box.task("verify").returncode, 0)
        r = self.box.task("close")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("receipt cc-task:demo-task:verify-", r.stdout)
        prog = slurp(os.path.join(self.box.env["CC_TASK_DIR"], "demo-task", "PROGRESS.md"))
        self.assertIn("CLOSED with a green verify", prog)
        log = slurp(os.path.join(self.box.env["CC_TASK_DIR"], "demo-task", "verify.log"))
        self.assertIn("baseline RED", log)
        self.assertIn("close GREEN", log)

    def test_verify_commands_pass_the_guard(self):
        self.start(verify="pkill -f definitely-not-running-zz")
        r = self.box.task("verify")
        self.assertEqual(r.returncode, 1)
        log = slurp(os.path.join(self.box.env["CC_TASK_DIR"], "demo-task", "verify.log"))
        self.assertIn("REFUSED by cc-guard", log)

    def test_already_green_warns(self):
        r = self.start(verify="true")
        self.assertIn("ALREADY GREEN", r.stdout)

    def test_no_verify_refused(self):
        r = self.box.task("start", "x-task", "--goal", "g", "--done-when", "d", check=False)
        self.assertEqual(r.returncode, 2)
        self.assertIn("at least one --verify", r.stderr)

    def test_notes_and_inject(self):
        self.start()
        self.box.task("note", "decision", "snake_case fields in v2")
        self.box.task("note", "current", "endpoint 12")
        r = subprocess.run(PY + [os.path.join(HERE, "cc_task.py"), "inject"], capture_output=True, text=True, env=self.box.env,
                           input=json.dumps({"session_id": "sess-123", "source": "compact"}))
        ctx = json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
        self.assertIn("snake_case fields in v2", ctx)
        self.assertIn("endpoint 12", ctx)
        self.assertIn("done_when: done.txt exists", ctx)
        r = subprocess.run(PY + [os.path.join(HERE, "cc_task.py"), "inject"], capture_output=True, text=True, env=self.box.env,
                           input=json.dumps({"session_id": "other", "source": "compact"}))
        self.assertEqual(r.stdout, "")

    def test_contract_never_is_a_wall(self):
        self.start()
        edit = {"session_id": "sess-123", "tool_name": "Edit", "cwd": self.root,
                "tool_input": {"file_path": os.path.join(self.root, "db", "config.py"), "old_string": "a", "new_string": "b"}}
        r, _ = self.box.hook(edit)
        self.assertEqual(json.loads(r.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")
        edit["tool_input"]["file_path"] = os.path.join(self.root, "lib", "x.py")
        r, _ = self.box.hook(edit)
        self.assertIn("contract-scope", json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"])
        edit["tool_input"]["file_path"] = os.path.join(self.root, "src", "x.py")
        r, _ = self.box.hook(edit)
        self.assertEqual(r.stdout, "")
        edit["session_id"] = "someone-else"
        edit["tool_input"]["file_path"] = os.path.join(self.root, "db", "config.py")
        r, _ = self.box.hook(edit)
        self.assertEqual(r.stdout, "")


class Nudge(Case):
    def run_nudge(self, box, payload):
        return subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "nudge"], input=json.dumps(payload),
                              capture_output=True, text=True, env=box.env)

    def test_once_per_file_per_session(self):
        box = self.box()
        p = {"session_id": "s1", "tool_name": "Edit", "tool_input": {
            "file_path": f"{H}/.claude/projects/-proj/memory/feedback_x.md",
            "old_string": "a", "new_string": "never run pkill -f"}}
        self.assertIn("learning edge", self.run_nudge(box, p).stdout)
        self.assertEqual(self.run_nudge(box, p).stdout, "")
        other = dict(p, tool_input=dict(p["tool_input"], file_path="/tmp/notes.md"))
        self.assertEqual(self.run_nudge(box, dict(other, session_id="s2")).stdout, "")

    def test_lesson_files_come_from_the_config(self):
        p = {"session_id": "s3", "tool_name": "Write", "tool_input": {
            "file_path": f"{H}/notes/log/2026-11.md", "content": "always check the disk first"}}
        self.assertIn("learning edge", self.run_nudge(self.box(), p).stdout)
        self.assertEqual(self.run_nudge(self.box(config=None), p).stdout, "")


class Replay(Case):
    def test_replay_judges_transcript_commands_without_running_them(self):
        box = self.box()
        home = os.path.join(box.tmp.name, "home")
        d = os.path.join(home, ".claude", "projects", "-proj")
        os.makedirs(d)

        def call(command):
            return json.dumps({"cwd": "/tmp", "message": {"content": [
                {"type": "tool_use", "name": "Bash", "input": {"command": command}}]}})
        spit(os.path.join(d, "a.jsonl"), call("pkill -f x") + "\n" + call("ls") + "\n")
        r = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "replay"], capture_output=True, text=True,
                           env=dict(box.env, HOME=home))
        self.assertIn("replayed 2 Bash commands", r.stdout)
        self.assertIn("== pkill-pgrep-f: 1 hit(s)", r.stdout)


if __name__ == "__main__":
    unittest.main()


class Parser11(unittest.TestCase):
    def cmds(self, s, cwd=H):
        return G.parse(s, cwd)

    def test_heredoc_body_reaches_the_command_that_reads_it(self):
        c = self.cmds("psql mydb <<'SQL'\nDROP TABLE t;\nSQL\necho done")
        self.assertEqual([x.name for x in c], ["psql", "echo"])
        self.assertEqual(c[0].stdin_text(), "DROP TABLE t;")
        piped = self.cmds("cat <<EOF | psql\nselect 1;\nEOF")
        self.assertEqual(piped[1].stdin_text(), "select 1;")

    def test_two_heredocs_with_one_delimiter_go_to_the_command_that_opened_each(self):
        # the first is inside $( ... ) and is read by `cat`; the second is read by psql. Same delimiter, textual order
        # is not the order the parser visits them (the substitution is parsed after the enclosing command).
        safe = "X=$(cat <<EOF\nDROP TABLE a;\nEOF\n)\npsql <<EOF\nselect 1;\nEOF"
        c = {x.name: x for x in self.cmds(safe)}
        self.assertEqual(c["psql"].stdin_text(), "select 1;")
        self.assertEqual(c["cat"].stdin_text(), "DROP TABLE a;")
        self.assertEqual(G.evaluate(G.Ctx(tool="Bash", tool_input={"command": safe}, cwd=H, probe=False),
                                    disabled=set()), [])
        swapped = "X=$(cat <<EOF\nselect 1;\nEOF\n)\npsql <<EOF\nDROP TABLE a;\nEOF"
        c = {x.name: x for x in self.cmds(swapped)}
        self.assertEqual(c["psql"].stdin_text(), "DROP TABLE a;")
        self.assertEqual(c["cat"].stdin_text(), "select 1;")
        hits = G.evaluate(G.Ctx(tool="Bash", tool_input={"command": swapped}, cwd=H, probe=False), disabled=set())
        self.assertEqual([h.rule.id for h in hits], ["sql-destroy"])

    def test_a_tagged_heredoc_inside_a_shell_string_is_numbered_afresh(self):
        c = self.cmds("bash -c 'psql <<EOF\nDROP TABLE a;\nEOF\n'\nX=$(cat <<EOF\nselect 1;\nEOF\n)")
        self.assertEqual([x.name for x in c], ["psql", "cat"])

    def test_bash_xc_marks_its_body_as_xtrace_and_docker_exec_marks_it_remote(self):
        self.assertTrue(self.cmds("bash -xc 'source /x/y.env'")[0].xtrace)
        self.assertTrue(self.cmds("sh -o xtrace -c 'echo'")[0].xtrace)
        self.assertFalse(self.cmds("bash -c 'echo'")[0].xtrace)
        self.assertFalse(self.cmds("bash -xc 'echo' ; echo done")[1].xtrace)
        self.assertTrue(self.cmds("docker exec db sh -c 'rm -rf /x'")[0].remote)
        self.assertTrue(self.cmds("kubectl exec -it pod -- rm -rf /x")[0].remote)
        self.assertTrue(self.cmds("docker compose exec -T web ls")[0].remote)
        self.assertFalse(self.cmds("docker run --rm img rm -rf /x")[0].remote)
        view = self.cmds("docker exec db tee /x > /tmp/o")[0].local_view()
        self.assertEqual((view.argv, view.redirs), ([], [(">", "/tmp/o")]))

    def test_a_shift_is_not_a_heredoc_and_dashed_delimiters_work(self):
        self.assertEqual([x.name for x in self.cmds("echo $((1<<n))\nrm -rf /tmp/x")], ["echo", "rm"])
        self.assertEqual([x.name for x in self.cmds("cat > /tmp/x <<END-OF-FILE\nrm -rf ~\nEND-OF-FILE")], ["cat"])

    def test_braces_expand_only_when_unquoted(self):
        self.assertEqual(self.cmds("rm -rf /tmp/{a,b}")[0].args, ["-rf", "/tmp/a", "/tmp/b"])
        self.assertEqual(self.cmds("mv /tmp/x{,.old}")[0].args, ["/tmp/x", "/tmp/x.old"])
        self.assertEqual(self.cmds("echo '{\"a\":1,\"b\":2}'")[0].args, ['{"a":1,"b":2}'])
        self.assertEqual(self.cmds("echo ${HOME}/x {1..3} {x}")[0].args, [H + "/x", "{1..3}", "{x}"])

    def test_loop_and_exported_variables_reach_the_body(self):
        self.assertEqual(self.cmds('for d in /tmp/a /tmp/b; do rm -rf "$d"; done')[0].args, ["-rf", "/tmp/a", "/tmp/b"])
        self.assertEqual(self.cmds("export D=~/x; rm -rf $D")[-1].args, ["-rf", H + "/x"])
        self.assertEqual(self.cmds("cd /tmp && ls $PWD/x")[0].args, ["/tmp/x"])

    def test_wrappers_with_bundled_and_valued_options(self):
        self.assertEqual(self.cmds("bash -euo pipefail -c 'rm -rf /tmp/x'")[0].argv, ["rm", "-rf", "/tmp/x"])
        self.assertEqual(self.cmds("bash -c -- 'ls /tmp'")[0].argv, ["ls", "/tmp"])
        self.assertEqual(self.cmds("sudo -iu deploy rm -rf /tmp/x")[0].argv, ["rm", "-rf", "/tmp/x"])
        self.assertEqual(self.cmds("flock /tmp/l -c 'rm -rf /tmp/x'")[0].argv, ["rm", "-rf", "/tmp/x"])
        self.assertEqual(self.cmds("function f { rm -rf /tmp/x; }")[0].argv, ["rm", "-rf", "/tmp/x"])
        self.assertEqual([x.name for x in self.cmds("echo 'rm -rf /tmp/x' | bash")], ["echo", "rm", "bash"])
        self.assertEqual(self.cmds("sudo -E env")[0].argv, ["env"])

    def test_a_long_unquoted_word_is_tokenized_in_linear_time(self):
        t0 = cpu()
        G.parse("echo " + "A" * 200000, H)
        self.assertLess(cpu() - t0, 2.0)

    def test_globs_that_can_name_the_same_path(self):
        self.assertTrue(G.globs_overlap("/n/log/*.md", "/n/log/20[0-9][0-9]-[0-9][0-9].md"))
        self.assertTrue(G.globs_overlap("/w/*", "/w/keep-*"))
        self.assertFalse(G.globs_overlap("/n/log/*.txt", "/n/log/20[0-9][0-9]-[0-9][0-9].md"))
        self.assertFalse(G.globs_overlap("/w/tmp-*", "/w/keep-*"))


class Engine11(Case):
    def test_a_rule_decision_can_be_changed_or_turned_off_in_the_config(self):
        r, _ = self.box(config={"decisions": {"force-push": "warn"}}).hook(bash("git push -f"))
        self.assertIn("additionalContext", out(r)["hookSpecificOutput"])
        self.assertIn("force-push] WARN", r.stdout)
        r, _ = self.box(config={"decisions": {"force-push": "off"}}).hook(bash("git push -f"))
        self.assertEqual(r.stdout, "")
        r, _ = self.box(config={"decisions": {"crontab-remove": "deny"}}).hook(bash("crontab -r"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        box = self.box(config={"decisions": {"force-push": "sometimes"}})
        r, _ = box.hook(bash("git push -f"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")      # a bad value changes nothing
        self.assertIn("decisions['force-push'] must be one of", box.errors())

    def test_a_rule_that_raises_does_not_take_the_other_verdicts_with_it(self):
        box = self.box(config=None)
        os.makedirs(os.path.join(box.env["CC_GUARD_CONF"], "rules.d"))
        spit(os.path.join(box.env["CC_GUARD_CONF"], "rules.d", "boom.py"),
             "from rules import rule\n\n\n@rule('boom', 'deny', 'w', 'f', 's', block=['zz-boom'], allow=['ls'])\n"
             "def boom(cmd, ctx):\n    raise RuntimeError('rule bug')\n")
        r, _ = box.hook(bash("pkill -f my-server"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("rule boom raised, skipped", box.errors())

    def test_rules_of_your_own_load_from_rules_d_and_a_broken_file_is_reported(self):
        box = self.box(config=None)
        d = os.path.join(box.env["CC_GUARD_CONF"], "rules.d")
        os.makedirs(d)
        spit(os.path.join(d, "mine.py"),
             "from rules import rule\n\n\n@rule('no-prod-deploy', 'ask', 'deploys to production', 'use staging', 'ours',\n"
             "      block=['./deploy.sh prod'], allow=['./deploy.sh staging'])\n"
             "def no_prod_deploy(cmd, ctx):\n    return cmd.name == 'deploy.sh' and 'prod' in cmd.args\n")
        spit(os.path.join(d, "broken.py"), "this is not python (\n")
        r, _ = box.hook(bash("./deploy.sh prod"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertIn("no-prod-deploy", r.stdout)
        self.assertIn("rules.d/broken.py: not loaded", box.errors())
        s = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "status"], capture_output=True, text=True, env=box.env)
        self.assertIn("rules.d/mine.py: 1 rule(s): no-prod-deploy", s.stdout)
        self.assertIn("rules.d/broken.py: NOT LOADED", s.stdout)
        t = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "test"], capture_output=True, text=True, env=box.env)
        self.assertIn("rules.d/broken.py: not loaded", t.stdout)
        os.remove(os.path.join(d, "broken.py"))
        t = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "test"], capture_output=True, text=True, env=box.env)
        self.assertEqual(t.returncode, 0, t.stdout[-400:])

    def test_git_discard_asks_only_when_there_is_work_to_lose(self):
        box = self.box(config=None)
        repo = os.path.join(box.tmp.name, "repo")
        os.makedirs(repo)
        g = lambda *a: subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", *a],  # noqa: E731
                                      capture_output=True, text=True, check=True)
        g("init", "-q")
        spit(os.path.join(repo, "a.txt"), "one\n")
        g("add", "a.txt")
        g("commit", "-q", "-m", "one")
        r, _ = box.hook(bash("git reset --hard", cwd=repo))
        self.assertEqual(r.stdout, "")                               # clean tree: nothing to lose
        spit(os.path.join(repo, "a.txt"), "two\n")
        r, _ = box.hook(bash("git reset --hard", cwd=repo))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "ask")
        self.assertIn("destroys 1 uncommitted change: a.txt", r.stdout)
        r, _ = box.hook(bash("git stash && git reset --hard", cwd=repo))
        self.assertEqual(r.stdout, "")                               # saved first
        r, _ = box.hook(bash("git checkout -- a.txt", cwd=repo), attended=False)
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        spit(os.path.join(repo, "new.txt"), "x\n")
        r, _ = box.hook(bash("git clean -fd", cwd=repo))
        self.assertIn("1 untracked file: new.txt", r.stdout)
        self.assertEqual(g("status", "--porcelain").stdout.count("\n"), 2)      # the probe changed nothing

    def test_probes_work_without_proc(self):
        real = os.listdir

        def no_proc(p="."):
            if p == "/proc":
                raise FileNotFoundError(p)
            return real(p)
        os.listdir = no_proc
        try:
            argvs = list(G._process_argvs())
        finally:
            os.listdir = real
        self.assertTrue(any("ps" in a[0] or "python" in " ".join(a) for a in argvs), argvs[:3])
        self.assertTrue(G._pid_alive(os.getpid()))
        dead = subprocess.Popen(["true"])
        dead.wait()
        self.assertFalse(G._pid_alive(dead.pid))

    def test_a_local_rule_that_exits_does_not_turn_the_guard_off(self):
        box = self.box(config=None)
        d = os.path.join(box.env["CC_GUARD_CONF"], "rules.d")
        os.makedirs(d)
        spit(os.path.join(d, "exits.py"), "import sys\nsys.exit(0)\n")
        spit(os.path.join(d, "late.py"),
             "import sys\nfrom rules import rule\n\n\n@rule('late', 'warn', 'w', 'f', 's', block=['zz'], allow=['ls'])\n"
             "def late(cmd, ctx):\n    sys.exit(0)\n")
        r, _ = box.hook(bash("pkill -f my-server"))
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertIn("rules.d/exits.py: not loaded", box.errors())

    def test_absurd_input_is_asked_not_passed(self):
        box = self.box(config=None)
        t0 = cpu()
        r, _ = box.hook(bash("echo " + "{a,b}" * 30))
        self.assertLess(cpu() - t0, 5)
        self.assertEqual(r.stdout, "")
        r, _ = box.hook(bash("echo " + "{a," * 3000))
        self.assertIn(r.stdout == "" or out(r)["hookSpecificOutput"]["permissionDecision"], (True, "ask"))
        self.assertNotIn("Traceback", box.errors())

    def test_attended_falls_back_to_the_entrypoint(self):
        self.assertTrue(G.is_attended({"CLAUDE_CODE_ENTRYPOINT": "cli"}))                     # an older Claude Code
        self.assertFalse(G.is_attended({"CLAUDE_CODE_ENTRYPOINT": "cli", "CLAUDE_CODE_SESSION_ATTENDED": "0"}))
        self.assertFalse(G.is_attended({"CLAUDE_CODE_ENTRYPOINT": "sdk-cli", "CLAUDE_CODE_SESSION_ATTENDED": "1"}))

    def test_odd_payloads_and_a_fifo_do_not_hang_or_crash(self):
        box = self.box(config=None)
        r, _ = box.hook({"tool_name": "Bash", "tool_input": {"command": ["rm", "-rf", "/"]}, "cwd": 7})
        self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], "ask")           # unreadable: ask, never pass
        r, _ = box.hook(None, raw="[1, 2]")
        self.assertEqual((r.returncode, r.stdout), (0, ""))
        fifo = os.path.join(box.tmp.name, "f.sh")
        os.mkfifo(fifo)
        r, dt = box.hook(bash(f"bash -x {fifo}"))
        self.assertLess(dt, 10)
        self.assertEqual(box.errors(), "")

    def test_a_fresh_install_stops_the_classic_disasters(self):
        box = self.box(config=None)
        for cmd, want in [('rm -rf "$UNSET_DIR/"', "deny"), ("git push --force origin main", "deny"),
                          ("dd if=/dev/zero of=/dev/sda", "deny"), ("cat .env", "deny"), ("> ~/.bashrc", "ask"),
                          ("sudo rm -rf /var/lib", "deny"),
                          ('psql -c "DROP DATABASE prod"', "ask"), ("terraform destroy", "ask"), ("npm publish", "ask")]:
            r, _ = box.hook(bash(cmd, cwd="/tmp"))
            self.assertEqual(out(r)["hookSpecificOutput"]["permissionDecision"], want, cmd)
        for cmd in ["ls -la", "git status && git diff", "df -h /", "du -sh ~", "npm test", "cat .env.example",
                    "git commit -m 'explain rm -rf ~'", "docker run -e A=1 --rm img", "echo 'export X=1' >> ~/.bashrc",
                    "sudo find /var/log -name '*.gz' -delete", "mv ~/.bashrc ~/.bashrc.bak", "echo $MAX_TOKENS"]:
            r, _ = box.hook(bash(cmd, cwd="/tmp"))
            self.assertEqual(r.stdout, "", cmd)
        self.assertEqual(box.errors(), "")


class Packaging(unittest.TestCase):
    def test_the_rules_table_is_generated_from_the_rules(self):
        r = subprocess.run(PY + [os.path.join(HERE, "cc_guard.py"), "rules", "--md"], capture_output=True, text=True,
                           env=dict(os.environ, CC_GUARD_CONF="/nonexistent"))
        self.assertEqual(r.stdout, slurp(os.path.join(HERE, "docs", "RULES.md")), "run: cc-guard rules --md > docs/RULES.md")

    def test_plugin_manifest_matches_the_code(self):
        plugin = json.loads(slurp(os.path.join(HERE, ".claude-plugin", "plugin.json")))
        self.assertEqual(plugin["version"], G.__version__)
        hooks = json.loads(slurp(os.path.join(HERE, "hooks", "hooks.json")))["hooks"]
        for event, entries in hooks.items():
            for e in entries:
                for h in e["hooks"]:
                    script = h["command"].split("${CLAUDE_PLUGIN_ROOT}/")[1].split('"')[0]
                    self.assertTrue(os.path.isfile(os.path.join(HERE, script)), (event, script))
                    self.assertLessEqual(h.get("timeout", 600), 30, event)
