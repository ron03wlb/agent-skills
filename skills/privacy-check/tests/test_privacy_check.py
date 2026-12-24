"""Tests for privacy_check.py. All people, hosts and keys here are invented.

Samples that a rule would match are assembled at run time, so this public
repository passes its own check without allowlist entries.
"""

import base64
import io
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
import zipfile

SCRIPT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "privacy_check.py"
)

NAME = " ".join(["Jane", "Doe"])
CJK_NAME = "".join(["測", "試", "人"])
EMAIL = "@".join(["jane", "example.com"])
NOREPLY = "1+jane@users.noreply.github.com"
HOME = "/".join(["", "Users", "jane"])
HOST = ".".join(["janes-laptop", "local"])
WORDS = "# comment\n\n%s\n%s\nwhole:acme\n" % (NAME, CJK_NAME)

RULE_CASES = {
    "EMAIL": (
        [EMAIL, "mailto:" + EMAIL, EMAIL.replace("@", "\uff20")],
        [NOREPLY, "noreply@example.com", "git@github.com:a/b.git", "icon@2x.png"],
    ),
    "HOME-PATH": (
        [
            HOME + "/notes",
            "file://" + HOME,
            "/".join(["", "home", "jane", "x"]),
            "\\".join(["C:", "Users", "jane"]),
            "\\\\".join(["C:", "Users", "jane"]),
            "-".join(["", "Users", "jane", "project"]),
        ],
        ["/Users/<name>/x", "/home/$USER", "/home/runner/work", "example.com/home/top"],
    ),
    "LOCAL-HOST": (
        [HOST, "http://%s:8080/" % HOST, HOST.upper()],
        ["settings.local.json", ".env.local", "~/.local/bin", "threading.local()"],
    ),
    "KEY-AWS": (["AKIA" + "A1" * 8], ["AKIA" + "A1" * 3]),
    "KEY-GITHUB": (["ghp_" + "a1" * 18, "github_pat_" + "a1" * 20], ["ghp_short"]),
    "KEY-GITLAB": (["glpat-" + "a1" * 10], ["glpat-short"]),
    "KEY-ANTHROPIC": (["sk-ant-" + "a1" * 15], ["sk-ant-short"]),
    "KEY-OPENAI": (["sk-proj-" + "a1" * 15], ["sk-fading-circle-container-wide"]),
    "KEY-GOOGLE": (["AIza" + "a" * 35], ["AIza" + "a" * 10]),
    "KEY-SLACK": (
        ["xoxb-" + "1234567890-a", "hooks.slack.com/" + "services/T0/B0/x1"],
        ["xoxb-1", "hooks.slack.com/docs"],
    ),
    "KEY-STRIPE": (["sk_live_" + "a1" * 10], ["sk_live_x"]),
    "KEY-NPM": (["npm_" + "a1" * 18], ["npm_config_cache"]),
    "KEY-HUGGINGFACE": (["hf_" + "a1" * 17], ["hf_hub_download"]),
    "KEY-JWT": ([".".join(["eyJ" + "a" * 12] * 2 + ["b" * 12])], ["eyJ.eyJ.x"]),
    "KEY-PRIVATE": (
        ["-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN " + "RSA PRIVATE KEY-----"],
        ["-----BEGIN PUBLIC KEY-----"],
    ),
}


class Case(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = os.path.realpath(temporary.name)
        self.home = os.path.join(self.root, "home")
        self.work = os.path.join(self.root, "work")
        os.makedirs(self.home)
        os.makedirs(self.work)
        self.words = self.write("../words.txt", WORDS)

    def write(self, name, content):
        path = os.path.normpath(os.path.join(self.work, name))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = content if isinstance(content, bytes) else content.encode("utf-8")
        with open(path, "wb") as handle:
            handle.write(data)
        return path

    def run_check(self, *arguments, stdin=b"", words=True, env=None, cwd=None):
        environment = {
            key: value
            for key, value in os.environ.items()
            if not key.startswith(("PRIVACY_CHECK", "GIT_"))
        }
        environment.update(HOME=self.home, GIT_CONFIG_NOSYSTEM="1", **(env or {}))
        if words:
            arguments += ("--words", self.words)
        result = subprocess.run(
            [sys.executable, "-I", SCRIPT, *arguments],
            input=stdin,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            cwd=cwd or self.work,
            env=environment,
        )
        self.output = result.stdout.decode("utf-8")
        for private in (NAME, CJK_NAME, EMAIL, HOME, HOST, "acme", self.root):
            self.assertNotIn(private.lower(), self.output.lower())
        self.assertNotIn("Traceback", self.output)
        return result.returncode

    def check_text(self, text, **options):
        return self.run_check("-", stdin=text.encode("utf-8"), **options)

    def zip_of(self, entries, **options):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", **options) as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        return buffer.getvalue()


class GeneralRules(Case):
    def test_every_rule_hits_and_misses(self):
        for rule, (bad, good) in RULE_CASES.items():
            for sample in bad:
                with self.subTest(rule=rule, bad=sample):
                    self.assertEqual(self.check_text("one\nsee %s now" % sample), 1)
                    self.assertIn("HIT (stdin):2 %s\n" % rule, self.output)
                    self.assertNotIn(sample, self.output)
            for sample in good:
                with self.subTest(rule=rule, good=sample):
                    self.assertEqual(self.check_text("see %s now" % sample), 0)

    def test_hidden_forms(self):
        forms = [
            urllib.parse.quote(HOME, safe=""),
            urllib.parse.quote(urllib.parse.quote(HOME, safe=""), safe=""),
            HOME.replace("/", "\\/"),
            HOME.replace("/", "&#47;"),
            "\\n" + "/".join(["", "home", "jane"]),
        ]
        for form in forms:
            with self.subTest(form=form):
                self.assertEqual(self.check_text(form), 1)
                self.assertIn("HOME-PATH", self.output)


class WordList(Case):
    def test_forms_that_match(self):
        fullwidth = "".join(chr(ord(c) + 0xFEE0) if c != " " else c for c in NAME)
        forms = [
            NAME.upper(),
            NAME.replace(" ", ""),
            NAME.replace(" ", "_"),
            NAME.replace(" ", "\n    "),
            NAME.replace(" ", "+"),
            NAME.replace(" ", "</b> <i>"),
            fullwidth,
            NAME[:2] + "\u200b" + NAME[2:],
            CJK_NAME,
            " ".join(CJK_NAME),
            "<b>%s</b>%s" % (CJK_NAME[0], CJK_NAME[1:]),
            urllib.parse.quote(CJK_NAME),
            CJK_NAME.encode("unicode_escape").decode("ascii"),
            "".join("&#%d;" % ord(c) for c in CJK_NAME),
            "at ACME, Inc",
        ]
        for form in forms:
            with self.subTest(form=form):
                self.assertEqual(self.check_text("x\n" + form), 1)
                self.assertIn("HIT (stdin):2 WORD\n", self.output)

    def test_unrelated_text_passes(self):
        self.assertEqual(self.check_text("Janet did it. acmeology 測試"), 0)
        self.assertIn("RESULT: PASS\n", self.output)

    def test_missing_or_empty_list_fails(self):
        empty = self.write("../empty.txt", "# only a comment\n\n")
        short = self.write("../short.txt", "a\n")
        big5 = self.write("../big5.txt", CJK_NAME.encode("big5"))
        self.assertEqual(self.check_text("fine", words=False), 2)
        self.assertIn("does not exist", self.output)
        for path in (empty, short, big5):
            code = self.run_check("-", "--words", path, words=False)
            self.assertEqual(code, 2, path)
        for value in ("", "  \n"):
            env = {"PRIVACY_CHECK_WORDS": value}
            self.assertEqual(self.check_text("fine", words=False, env=env), 2)
            self.assertIn("empty", self.output)

    def test_list_sources(self):
        default = "../home/.config/privacy-check/words.txt"
        self.write(default, WORDS)
        self.assertEqual(self.check_text(NAME, words=False), 1)
        self.write(default, "unrelated")
        self.assertEqual(self.check_text(NAME, words=False), 0)
        for env in (
            {"PRIVACY_CHECK_WORDS": WORDS},
            {"PRIVACY_CHECK_WORDS_FILE": self.words},
        ):
            self.assertEqual(self.check_text(NAME, words=False, env=env), 1)

    def test_list_inside_a_repository_is_refused(self):
        os.mkdir(os.path.join(self.work, ".git"))
        inside = self.write("private/words.txt", WORDS)
        link = os.path.join(self.root, "link.txt")
        os.symlink(inside, link)
        for path in (inside, link):
            self.assertEqual(self.run_check("-", "--words", path, words=False), 2)
            self.assertIn("inside a git repository", self.output)

    def test_general_only_is_labelled(self):
        self.assertEqual(self.run_check("-", "--general-only", words=False), 0)
        self.assertIn("WORD LIST NOT CHECKED", self.output)
        self.assertIn("PASS (general rules only)", self.output)
        code = self.run_check("-", "--general-only", words=False, stdin=EMAIL.encode())
        self.assertEqual(code, 1)


class Inputs(Case):
    def test_folder_with_line_numbers(self):
        self.write("site/index.html", "<p>\n<a href='mailto:%s'>x</a>" % EMAIL)
        self.write("site/data.json", '{"a": 1,\n\n"b": "%s"}' % CJK_NAME)
        self.write("site/ok.md", "fine")
        self.assertEqual(self.run_check("site"), 1)
        self.assertIn("HIT site/index.html:2 EMAIL\n", self.output)
        self.assertIn("HIT site/data.json:3 WORD\n", self.output)
        self.assertIn("hits: 2,", self.output)

    def test_file_names_are_checked_and_redacted(self):
        self.write("site/%s.md" % NAME, "fine")
        self.write("site/%s/a.md" % EMAIL, "fine")
        self.write("site/%s" % CJK_NAME, b"\x00")
        self.assertEqual(self.run_check("site"), 1)
        self.assertIn("HIT site/[redacted]#", self.output)
        self.assertIn(":name WORD", self.output)
        self.assertIn("UNCHECKED site/[redacted]#", self.output)

    def test_control_characters_cannot_forge_output(self):
        self.write("site/a\nRESULT: PASS", EMAIL)
        self.assertEqual(self.run_check("site"), 1)
        self.assertNotIn("\nRESULT: PASS", self.output)

    def test_binary_is_not_a_pass(self):
        for data in (b"\x89PNG\r\n\x1a\n\x00", b"%PDF-1.7\n", "é".encode("latin-1")):
            self.write("site/file.bin", data)
            self.assertEqual(self.run_check("site"), 2)
            self.assertIn("UNCHECKED site/file.bin", self.output)
            self.assertIn("INCOMPLETE", self.output)

    def test_utf16_is_read(self):
        self.write("a.txt", NAME.encode("utf-16"))
        self.assertEqual(self.run_check("a.txt"), 1)

    def test_zip(self):
        inner = self.zip_of({"deep.txt": "x\n" + NAME})
        outer = {"doc/a.md": EMAIL, "in.zip": inner, "i.png": b"\x89PNG\x00"}
        self.write("p.zip", self.zip_of(outer, compression=zipfile.ZIP_DEFLATED))
        self.assertEqual(self.run_check("p.zip"), 1)
        self.assertIn("HIT p.zip!doc/a.md:1 EMAIL\n", self.output)
        self.assertIn("HIT p.zip!in.zip!deep.txt:2 WORD\n", self.output)
        self.assertIn("UNCHECKED p.zip!i.png", self.output)
        self.write("p.zip", self.zip_of({"a.md": "fine"}))
        self.assertEqual(self.run_check("p.zip"), 0)

    def test_zip_names_and_comments(self):
        self.write("p.zip", self.zip_of({NAME + ".md": "fine"}))
        self.assertEqual(self.run_check("p.zip"), 1)
        path = os.path.join(self.work, "c.zip")
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("a.md", "fine")
            archive.comment = EMAIL.encode()
        self.assertEqual(self.run_check("c.zip"), 1)

    def test_damaged_and_encrypted_zip_are_not_a_pass(self):
        good = self.zip_of({"a.md": "fine"})
        self.write("cut.zip", good[:-10])
        self.assertEqual(self.run_check("cut.zip"), 2)
        encrypted = bytearray(good)
        encrypted[6] |= 1  # local header flag
        encrypted[good.index(b"PK\x01\x02") + 8] |= 1  # central directory flag
        self.write("locked.zip", bytes(encrypted))
        self.assertEqual(self.run_check("locked.zip"), 2)
        self.assertIn("UNCHECKED locked.zip!a.md", self.output)

    def test_embedded_data(self):
        text = base64.b64encode(("hello " + NAME).encode()).decode()
        self.assertEqual(self.check_text("\ndata:text/plain;base64," + text), 1)
        self.assertIn("HIT (stdin):2 WORD", self.output)
        image = base64.b64encode(b"\x89PNG\x00" * 6).decode()
        self.assertEqual(self.check_text("data:image/png;base64," + image), 2)

    def test_symlinks(self):
        self.write("site/ok.md", "fine")
        os.symlink(HOME + "/secret", os.path.join(self.work, "site/link"))
        self.assertEqual(self.run_check("site"), 1)
        self.assertIn("HIT site/link:1 HOME-PATH", self.output)

    def test_nothing_checked_is_not_a_pass(self):
        os.mkdir(os.path.join(self.work, "empty"))
        for arguments in ((), ("empty",), ("no-such-file",), ("--bad", NAME)):
            self.assertEqual(self.run_check(*arguments), 2, arguments)


class Allowlist(Case):
    def allow(self, text):
        self.write(".privacy-check-allow", text)

    def test_exception_is_limited_to_path_and_value(self):
        self.allow("# sample data\nEMAIL | docs/* | *@example.com | invented address\n")
        other = "@".join(["jane", "example.org"])
        self.write("docs/a.md", EMAIL)
        self.assertEqual(self.run_check("docs"), 0)
        self.assertIn("allowlisted matches: 1", self.output)
        self.write("docs/a.md", other)
        self.assertEqual(self.run_check("docs"), 1)
        self.write("src/a.md", EMAIL)
        self.assertEqual(self.run_check("src"), 1)

    def test_binary_exception(self):
        self.allow("UNCHECKED | docs/logo.png | * | viewed by hand\n")
        self.write("docs/logo.png", b"\x89PNG\x00")
        self.assertEqual(self.run_check("docs"), 0)
        self.write("docs/other.png", b"\x89PNG\x00")
        self.assertEqual(self.run_check("docs"), 2)

    def test_bad_entries_fail(self):
        for line in (
            "EMAIL | docs/* | *@example.com",
            "EMAIL | docs/* | *@example.com | ",
            "NOPE | docs/* | * | reason",
            "EMAIL | * | * | reason",
            "WORD | docs/* | value | reason",
        ):
            with self.subTest(line=line):
                self.allow(line)
                self.assertEqual(self.check_text("fine"), 2)


class Git(Case):
    def setUp(self):
        super().setUp()
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("base")

    def git(self, *arguments, env=None):
        environment = dict(
            os.environ,
            HOME=self.home,
            GIT_CONFIG_NOSYSTEM="1",
            GIT_AUTHOR_NAME="Tester",
            GIT_COMMITTER_NAME="Tester",
            GIT_AUTHOR_EMAIL=NOREPLY,
            GIT_COMMITTER_EMAIL=NOREPLY,
        )
        environment.update(env or {})
        output = subprocess.check_output(
            ("git",) + arguments, cwd=self.work, env=environment
        )
        return output.decode("utf-8").strip()

    def commit(self, message, **env):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", message, env=env)
        return self.git("rev-parse", "HEAD")

    def check_range(self):
        return self.run_check("--git", self.base + "..HEAD")

    def test_clean_commit(self):
        self.write("a.md", "fine")
        self.commit("fine\n\nCo-Authored-By: Bot <noreply@example.com>")
        self.assertEqual(self.check_range(), 0)
        self.assertIn("commits checked: 1", self.output)

    def test_identities(self):
        for key, value, role, rule in (
            ("GIT_AUTHOR_EMAIL", EMAIL, "author", "GIT-IDENTITY"),
            ("GIT_COMMITTER_EMAIL", EMAIL, "committer", "GIT-IDENTITY"),
            ("GIT_AUTHOR_EMAIL", "jane@localhost", "author", "GIT-IDENTITY"),
            ("GIT_AUTHOR_NAME", NAME, "author", "WORD"),
            ("GIT_COMMITTER_NAME", CJK_NAME, "committer", "WORD"),
        ):
            with self.subTest(key=key, rule=rule):
                self.git("reset", "-q", "--hard", self.base)
                sha = self.commit("fine", **{key: value})
                self.assertEqual(self.check_range(), 1)
                line = "HIT commit:%s %s:1 %s\n" % (sha[:12], role, rule)
                self.assertIn(line, self.output)
                self.assertIn("hits: 1,", self.output)

    def test_message(self):
        sha = self.commit("fine\n\nask " + EMAIL)
        self.assertEqual(self.check_range(), 1)
        self.assertIn("HIT commit:%s message:3 EMAIL" % sha[:12], self.output)

    def test_file_deleted_later_is_still_found(self):
        self.write("a.md", NAME)
        self.commit("add")
        os.remove(os.path.join(self.work, "a.md"))
        self.commit("remove")
        self.assertEqual(self.check_range(), 1)
        self.assertRegex(self.output, r"HIT blob:[0-9a-f]{12} a\.md:1 WORD")

    def test_commits_outside_the_range_are_ignored(self):
        self.base = self.commit("ask " + EMAIL)
        self.commit("fine")
        self.assertEqual(self.check_range(), 0)

    def test_branch_name(self):
        self.assertEqual(self.run_check("--branch", "feat/login"), 0)
        self.assertEqual(self.run_check("--branch", NAME.replace(" ", "-")), 1)
        self.assertIn("HIT (branch name):name WORD", self.output)

    def test_unreadable_range_and_shallow_clone_fail(self):
        self.assertEqual(self.run_check("--git", "nope..HEAD"), 2)
        self.assertEqual(self.run_check("--git", "--all"), 2)
        self.commit("second")
        clone = os.path.join(self.root, "clone")
        self.git("clone", "-q", "--depth", "1", "file://" + self.work, clone)
        self.assertEqual(self.run_check("--git", "HEAD", cwd=clone), 2)
        self.assertIn("shallow", self.output)


if __name__ == "__main__":
    unittest.main()
