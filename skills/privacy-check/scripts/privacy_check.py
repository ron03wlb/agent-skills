#!/usr/bin/env python3
"""Block personal data from being published.

Checks files, folders, zip archives, stdin and git commits against a private
word list plus general rules. Output names the place and the rule, never the
matched text.

Exit codes: 0 = clean, 1 = something matched, 2 = could not check everything.
"""

import argparse
import base64
import binascii
import bisect
import fnmatch
import html
import io
import os
import re
import stat
import subprocess
import sys
import unicodedata
import urllib.parse
import zipfile
from collections import namedtuple

EXIT_CLEAN, EXIT_HIT, EXIT_CANNOT_CHECK = 0, 1, 2

DEFAULT_WORDS = "~/.config/privacy-check/words.txt"
DEFAULT_ALLOW = ".privacy-check-allow"
ENV_WORDS = "PRIVACY_CHECK_WORDS"
ENV_WORDS_FILE = "PRIVACY_CHECK_WORDS_FILE"

MAX_BYTES = 50 * 1024 * 1024
MAX_ZIP_TOTAL = 200 * 1024 * 1024
MAX_ZIP_ENTRIES = 20000
MAX_NESTING = 4


class CannotCheck(Exception):
    """A problem that prevents a trustworthy result. Messages carry no input text."""


# --- Rules -------------------------------------------------------------------

INVISIBLE = dict.fromkeys(
    [0xAD, 0xFEFF]
    + list(range(0x200B, 0x2010))
    + list(range(0x202A, 0x202F))
    + list(range(0x2060, 0x2065))
)

EMAIL_DOMAIN = re.compile(
    r"@((?:[A-Za-z0-9-]{1,63}\.)+(?:xn--[A-Za-z0-9-]{1,59}|[A-Za-z]{2,24}))"
)
EMAIL_LOCAL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}\Z")
RETINA_IMAGE = re.compile(r"@[1-9]x\.(?:png|jpe?g|gif|webp|svg|avif)\Z", re.I)
SSH_REMOTE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com"}

# Account names that belong to a system or a CI image, not to a person.
SYSTEM_HOMES = {"shared", "runner", "linuxbrew"}
HOME_PATHS = [
    re.compile(r"[\\/]Users(?:/|\\{1,4})(\w[\w.-]*)"),
    re.compile(r"(?<![\w.])/home/(\w[\w.-]*)"),
    # Folder names that agents derive from a path, slashes turned into dashes
    re.compile(r"(?<![A-Za-z0-9])-Users-(\w[\w.]*)"),
]

LOCAL_HOST = re.compile(
    r"(?<![\w.-])(?:[\w-]{1,63}\.)+local(?![\w-]|\.\w|\()", re.I
)

KEY_RULES = [
    ("KEY-AWS", r"(?<![A-Za-z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
    ("KEY-GITHUB", r"(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})"),
    ("KEY-GITLAB", r"glpat-[A-Za-z0-9_-]{20,}"),
    ("KEY-ANTHROPIC", r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}"),
    (
        "KEY-OPENAI",
        r"(?<![A-Za-z0-9_-])sk-(?!ant-)(?=[A-Za-z_-]{0,200}[0-9])[A-Za-z0-9_-]{20,}",
    ),
    ("KEY-GOOGLE", r"AIza[A-Za-z0-9_-]{35}"),
    (
        "KEY-SLACK",
        r"(?:xox[abeoprs]-[A-Za-z0-9-]{10,}"
        r"|hooks\.slack\.com/services/[A-Za-z0-9]+/[A-Za-z0-9]+/[A-Za-z0-9]+)",
    ),
    ("KEY-STRIPE", r"(?<![A-Za-z0-9])[rs]k_(?:live|test)_[A-Za-z0-9]{16,}"),
    ("KEY-NPM", r"npm_[A-Za-z0-9]{36}"),
    ("KEY-HUGGINGFACE", r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}"),
    (
        "KEY-JWT",
        r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}"
        r"\.[A-Za-z0-9_-]{10,}",
    ),
    ("KEY-PRIVATE", r"-----BEGIN (?:[A-Z0-9]+ ){0,3}PRIVATE KEY(?: BLOCK)?-----"),
]
KEY_RULES = [(rule, re.compile(pattern)) for rule, pattern in KEY_RULES]

RULE_IDS = {"WORD", "EMAIL", "HOME-PATH", "LOCAL-HOST", "GIT-IDENTITY", "UNCHECKED"} | {
    rule for rule, _ in KEY_RULES
}


def is_noreply(address):
    local, _, domain = address.lower().rpartition("@")
    return domain == "users.noreply.github.com" or local in {
        "noreply",
        "no-reply",
        "donotreply",
        "do-not-reply",
    }


def general_matches(text):
    """Yield (rule, offset, matched text) for every general rule."""
    for match in EMAIL_DOMAIN.finditer(text):
        at = match.start()
        local = EMAIL_LOCAL.search(text[max(0, at - 64) : at])
        if not local or RETINA_IMAGE.match(match.group()):
            continue
        address = local.group() + match.group()
        is_ssh_remote = (
            local.group() == "git" and match.group(1).lower() in SSH_REMOTE_HOSTS
        )
        if not is_noreply(address) and not is_ssh_remote:
            yield "EMAIL", at, address
    for pattern in HOME_PATHS:
        for match in pattern.finditer(text):
            if match.group(1).lower() not in SYSTEM_HOMES:
                yield "HOME-PATH", match.start(), match.group()
    for match in LOCAL_HOST.finditer(text):
        yield "LOCAL-HOST", match.start(), match.group()
    for rule, pattern in KEY_RULES:
        for match in pattern.finditer(text):
            yield rule, match.start(), match.group()


# --- Text normalisation ------------------------------------------------------


def normalise(text):
    """Fold full-width forms and drop invisible characters."""
    return unicodedata.normalize("NFKC", text).translate(INVISIBLE)


def fold(text):
    return unicodedata.normalize("NFKC", normalise(text).casefold())


def _bytes_to_text(data):
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def _decode_once(line):
    """Undo one layer of URL, HTML-entity and string-literal escaping."""
    line = re.sub(
        r"(?:%[0-9A-Fa-f]{2})+",
        lambda m: _bytes_to_text(urllib.parse.unquote_to_bytes(m.group())),
        line,
    )
    line = re.sub(
        r"(?:\\x[0-9A-Fa-f]{2})+",
        lambda m: _bytes_to_text(bytes.fromhex(m.group().replace("\\x", ""))),
        line,
    )
    line = re.sub(
        r"(?:\\u[0-9A-Fa-f]{4})+",
        lambda m: bytes.fromhex(m.group().replace("\\u", "")).decode(
            "utf-16-be", "replace"
        ),
        line,
    )
    line = re.sub(
        r"\\u\{([0-9A-Fa-f]{1,6})\}",
        lambda m: chr(min(int(m.group(1), 16), 0x10FFFF)),
        line,
    )
    line = re.sub(r"\\[nrt]", " ", line).replace("\\/", "/")
    line = html.unescape(line)
    # A decoded line break must not shift the line numbers.
    return re.sub(r"[\r\n]", " ", line)


def variants(text):
    """Yield the text as written, decoded, and without markup.

    Every variant keeps the line count of the original.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    seen = set()
    layers = [lines]
    for _ in range(3):
        decoded = [
            _decode_once(line) if ("%" in line or "\\" in line or "&" in line) else line
            for line in layers[-1]
        ]
        if decoded == layers[-1]:
            break
        layers.append(decoded)
    for layer in layers:
        joined = "\n".join(normalise(line).replace("\n", " ") for line in layer)
        without_tags = re.sub(
            r"<[^<>]*>", lambda m: "\n" * m.group().count("\n"), joined
        )
        for variant in (joined, without_tags):
            if variant not in seen:
                seen.add(variant)
                yield variant


# --- Word list ---------------------------------------------------------------


def _inside_repository(path):
    """True if the path, or what it links to, sits in a git work tree."""
    for candidate in {os.path.abspath(path), os.path.realpath(path)}:
        folder = os.path.dirname(candidate)
        while True:
            if os.path.exists(os.path.join(folder, ".git")):
                return True
            parent = os.path.dirname(folder)
            if parent == folder:
                break
            folder = parent
    return False


def _term_pattern(term):
    parts = []
    for word in term.split():
        piece = ""
        for index, char in enumerate(word):
            # Chinese and similar names are often spaced out or wrapped.
            if index and ord(char) > 127 and ord(word[index - 1]) > 127:
                piece += r"\s{0,8}"
            piece += re.escape(char)
        parts.append(piece)
    return r"[\W_]{0,40}".join(parts)


def compile_words(text):
    patterns = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip().lstrip("\ufeff")
        if not line or line.startswith("#"):
            continue
        whole = line.lower().startswith("whole:")
        term = fold(line[len("whole:") :] if whole else line).strip()
        if len(re.sub(r"[\W_]", "", term)) < 2:
            raise CannotCheck("word list line %d is too short to match safely" % number)
        pattern = _term_pattern(term)
        if whole:
            pattern = r"(?<![a-z0-9])(?:%s)(?![a-z0-9])" % pattern
        patterns.append(pattern)
    if not patterns:
        raise CannotCheck("the word list is empty")
    return re.compile("|".join(patterns))


def load_words(path_option):
    path = path_option
    if path is None and ENV_WORDS in os.environ:
        return compile_words(os.environ[ENV_WORDS])
    if path is None:
        path = os.environ.get(ENV_WORDS_FILE) or DEFAULT_WORDS
    path = os.path.expanduser(path)
    if not os.path.isfile(path):
        raise CannotCheck("the word list file does not exist")
    if _inside_repository(path):
        raise CannotCheck("the word list file is inside a git repository; move it out")
    try:
        with open(path, encoding="utf-8-sig") as handle:
            return compile_words(handle.read())
    except UnicodeDecodeError:
        raise CannotCheck("the word list file is not UTF-8") from None
    except OSError:
        raise CannotCheck("the word list file cannot be read") from None


# --- Allowlist ---------------------------------------------------------------

Allow = namedtuple("Allow", "rule path value")


def load_allowlist(path_option):
    path = path_option or DEFAULT_ALLOW
    if path_option is None and not os.path.lexists(path):
        return []
    try:
        with open(path, encoding="utf-8-sig") as handle:
            lines = handle.read().splitlines()
    except (OSError, UnicodeDecodeError):
        raise CannotCheck("the allowlist cannot be read") from None
    entries = []
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        fields = [field.strip() for field in line.split("|", 3)]
        where = "allowlist line %d: " % number
        if len(fields) != 4 or not all(fields):
            raise CannotCheck(where + "need RULE | path | value | reason")
        rule, path_glob, value_glob, _reason = fields
        if rule not in RULE_IDS:
            raise CannotCheck(where + "unknown rule")
        if rule in {"WORD", "UNCHECKED"} and value_glob != "*":
            raise CannotCheck(where + "value must be * for this rule")
        if not path_glob.strip("*") and not value_glob.strip("*"):
            raise CannotCheck(where + "path and value cannot both be *")
        entries.append(Allow(rule, path_glob, value_glob.lower()))
    return entries


# --- Scanner -----------------------------------------------------------------


class Scanner:
    def __init__(self, words, allowlist):
        self.words = words
        self.allowlist = allowlist
        self.hits = []
        self.unchecked = []
        self.checked = 0
        self.allowed = 0
        self.items = 0
        self._prefix = ""
        self._reported = set()

    # Reporting

    def _is_allowed(self, rule, path, value=""):
        return any(
            entry.rule == rule
            and fnmatch.fnmatchcase(path, entry.path)
            and fnmatch.fnmatchcase(value.lower(), entry.value)
            for entry in self.allowlist
        )

    def _hit(self, label, line, rule):
        key = (label, line, rule)
        if key not in self._reported:
            self._reported.add(key)
            self.hits.append(key)

    def _skip(self, path, label, reason):
        if self._is_allowed("UNCHECKED", path):
            self.allowed += 1
        elif (label, reason) not in self._reported:
            self._reported.add((label, reason))
            self.unchecked.append((label, reason))

    # Matching

    def _matches(self, text, path):
        """Yield (rule, line) for each match that is not allowlisted."""
        for variant in variants(text):
            breaks = [m.start() for m in re.finditer("\n", variant)]
            for rule, offset, value in general_matches(variant):
                if self._is_allowed(rule, path, value):
                    self.allowed += 1
                else:
                    yield rule, bisect.bisect_left(breaks, offset) + 1
            if self.words:
                folded = "\n".join(fold(line) for line in variant.split("\n"))
                breaks = [m.start() for m in re.finditer("\n", folded)]
                for match in self.words.finditer(folded):
                    if self._is_allowed("WORD", path):
                        self.allowed += 1
                    else:
                        yield "WORD", bisect.bisect_left(breaks, match.start()) + 1

    def _name(self, path):
        """Check a file name; return (printable name, rules it broke)."""
        self.items += 1
        rules = sorted({rule for rule, _ in self._matches(path, path)})
        if rules:
            parts = [
                "[redacted]" if any(self._matches(part, path)) else part
                for part in path.split("/")
            ]
            path = "/".join(parts)
            if any(self._matches(path, path)):
                path = "[redacted]"
            path += "#%d" % self.items
        # Escape control characters so a name cannot forge log lines.
        printable = "".join(
            c if c.isprintable() else "\\x%02x" % ord(c) for c in path
        )
        return printable.encode("utf-8", "backslashreplace").decode("utf-8"), rules

    # Input

    def scan_text(self, text, path, label, fixed_line=None):
        self.checked += 1
        for rule, line in self._matches(text, path):
            self._hit(label, fixed_line or line, rule)

    def scan_named(self, data, path, prefix="", depth=0):
        """Check one item: its name and its bytes (None = unreadable)."""
        if depth == 0:
            self._prefix = prefix
        name, rules = self._name(path)
        label = self._prefix + name
        for rule in rules:
            self._hit(label, "name", rule)
        if data is None:
            self._skip(path, label, "cannot be read")
        else:
            self.scan_bytes(data, path, label, depth)

    def scan_bytes(self, data, path, label, depth=0, fixed_line=None):
        if len(data) > MAX_BYTES:
            return self._skip(path, label, "too large")
        if zipfile.is_zipfile(io.BytesIO(data)):
            if not data.startswith(b"PK"):
                self._skip(path, label, "zip with other data in front")
            return self._scan_zip(data, path, label, depth)
        if data.startswith(b"PK\x03\x04"):
            return self._skip(path, label, "damaged zip")
        text = decode_text(data)
        if text is None:
            return self._skip(path, label, "binary or not UTF-8/UTF-16 text")
        if text.startswith("version https://git-lfs.github.com/spec/"):
            self._skip(path, label, "Git LFS pointer; the real file was not read")
        self.scan_text(text, path, label, fixed_line)
        self._scan_data_uris(text, path, label, depth, fixed_line)

    def _scan_data_uris(self, text, path, label, depth, fixed_line):
        pattern = r"data:[\w.+/;=-]{0,200};base64,([A-Za-z0-9+/_%=-]{16,})"
        for match in re.finditer(pattern, text):
            line = fixed_line or text.count("\n", 0, match.start()) + 1
            try:
                payload = urllib.parse.unquote_to_bytes(match.group(1)).rstrip(b"=")
                payload = payload.replace(b"-", b"+").replace(b"_", b"/")
                data = base64.b64decode(payload + b"=" * (-len(payload) % 4))
            except (binascii.Error, ValueError):
                data = None
            if data is None or depth >= MAX_NESTING or decode_text(data) is None:
                self._skip(path, "%s:%d" % (label, line), "embedded binary data")
            else:
                self.scan_bytes(data, path, label, depth + 1, line)

    def _scan_zip(self, data, path, label, depth):
        if depth >= MAX_NESTING:
            return self._skip(path, label, "zip nested too deeply")
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                entries = archive.infolist()
                if (
                    len(entries) > MAX_ZIP_ENTRIES
                    or sum(entry.file_size for entry in entries) > MAX_ZIP_TOTAL
                ):
                    return self._skip(path, label, "zip too large")
                self._scan_comment(archive.comment, path, label)
                for entry in entries:
                    name = zip_entry_name(entry)
                    content = b""
                    if not entry.is_dir():
                        content = self._read_entry(archive, entry)
                    self.scan_named(content, path + "!" + name, depth=depth + 1)
                    self._scan_comment(entry.comment, path + "!" + name, label)
        except (zipfile.BadZipFile, ValueError, NotImplementedError, OSError):
            self._skip(path, label, "damaged zip")

    def _scan_comment(self, comment, path, label):
        if comment:
            self.scan_bytes(comment, path, label + "!(zip comment)", MAX_NESTING)

    @staticmethod
    def _read_entry(archive, entry):
        if entry.file_size > MAX_BYTES:
            return None
        try:
            with archive.open(entry) as handle:
                data = handle.read(MAX_BYTES + 1)
            return data if len(data) <= MAX_BYTES else None
        except Exception:  # encrypted, unsupported compression, bad checksum
            return None

    def scan_path(self, argument):
        if not os.path.lexists(argument):
            raise CannotCheck("a path given on the command line does not exist")
        if os.path.isdir(argument):
            base = display_path(argument, is_folder=True)
            self._scan_folder(argument, base)
        else:
            self.scan_named(read_file(argument), display_path(argument))

    def _scan_folder(self, root, base):
        def failed(_error):
            self._skip(base or ".", base or ".", "a folder cannot be read")

        real_root = os.path.realpath(root)
        for folder, subfolders, files in os.walk(root, onerror=failed):
            # .git is not published as files; --git checks what a push sends.
            subfolders[:] = sorted(name for name in subfolders if name != ".git")
            links = [n for n in subfolders if os.path.islink(os.path.join(folder, n))]
            if not files and not subfolders:
                self._scan_entry_name(root, base, folder)
            for name in sorted(files + links):
                if name == ".git":
                    continue
                full = os.path.join(folder, name)
                path = join_name(base, os.path.relpath(full, root))
                if os.path.islink(full):
                    # Git publishes the link target itself as text.
                    target = os.readlink(full)
                    self.scan_named(os.fsencode(target), path)
                    real = os.path.realpath(full)
                    if not os.path.exists(real):
                        continue
                    if os.path.isdir(real):
                        if os.path.commonpath([real, real_root]) != real_root:
                            self._skip(path, self._name(path)[0], "link to a folder")
                        continue
                self.scan_named(read_file(full), path)

    def _scan_entry_name(self, root, base, folder):
        relative = os.path.relpath(folder, root)
        if relative != ".":
            label, rules = self._name(join_name(base, relative))
            for rule in rules:
                self._hit(label, "name", rule)

    # Git

    def scan_git(self, revision_range):
        if revision_range.startswith("-"):
            raise CannotCheck("the git range is not valid")
        if git("rev-parse", "--is-shallow-repository").strip() != b"false":
            raise CannotCheck("the git history is shallow; fetch it in full")
        commits = git("rev-list", revision_range, "--").decode("ascii").split()
        for commit in commits:
            self._scan_commit(commit)
        self._scan_blobs(revision_range)
        return len(commits)

    def _scan_commit(self, commit):
        name = "commit:" + commit[:12]
        header, _, message = git("cat-file", "commit", commit).partition(b"\n\n")
        fields = []
        for line in header.split(b"\n"):
            if line.startswith(b" ") and fields:
                fields[-1][1] += b"\n" + line[1:]
            else:
                key, _, value = line.partition(b" ")
                fields.append([key.decode("ascii", "replace"), value])
        for key, value in fields:
            if key in {"author", "committer"}:
                self._scan_identity(value, name, "%s %s" % (name, key))
            elif key == "mergetag":
                self._scan_field(value, name, name + " mergetag")
        self._scan_field(message, name, name + " message")

    def _scan_field(self, data, path, label):
        text = decode_text(data)
        if text is None:
            self._skip(path, label, "not UTF-8 text")
        else:
            self.scan_text(text, path, label)

    def _scan_identity(self, data, path, label):
        text = decode_text(data)
        if text is None:
            return self._skip(path, label, "not UTF-8 text")
        self.checked += 1
        for rule, line in self._matches(text, path):
            if rule != "EMAIL":  # GIT-IDENTITY below is the stricter form
                self._hit(label, line, rule)
        match = re.search(r"<([^<>]*)>", text)
        address = match.group(1) if match else ""
        if not is_noreply(address):
            if self._is_allowed("GIT-IDENTITY", path, address):
                self.allowed += 1
            else:
                self._hit(label, 1, "GIT-IDENTITY")

    def _scan_blobs(self, revision_range):
        """Check every file version the range adds, including ones deleted later."""
        listing = git("rev-list", "--objects", revision_range, "--")
        paths = {}
        for line in listing.split(b"\n"):
            sha, _, path = line.partition(b" ")
            if path:
                paths[sha] = os.fsdecode(path)
        if not paths:
            return
        sizes = git(
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
            stdin=b"\n".join(paths) + b"\n",
        )
        for line in sizes.splitlines():
            sha, kind, size = line.split(b" ")
            if kind == b"blob":
                name = sha.decode("ascii")
                small = int(size) <= MAX_BYTES
                data = git("cat-file", "blob", name) if small else None
                self.scan_named(data, paths[sha], "blob:%s " % name[:12])

    def scan_branch(self, branch):
        self.checked += 1
        for rule, _ in self._matches(branch, "branch"):
            self._hit("(branch name)", "name", rule)


def git(*arguments, stdin=None):
    environment = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", LC_ALL="C")
    try:
        result = subprocess.run(
            ("git",) + arguments,
            input=stdin,
            stdin=subprocess.DEVNULL if stdin is None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=environment,
        )
    except OSError:
        raise CannotCheck("git cannot be run") from None
    if result.returncode:
        raise CannotCheck("git could not read the requested range")
    return result.stdout


def decode_text(data):
    """Return the text, or None when the bytes are not text we can read."""
    if data.startswith((b"%PDF", b"{\\rtf")):
        return None
    if data.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif data.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    elif b"\x00" in data:
        return None
    else:
        encoding = "utf-8-sig"
    try:
        return data.decode(encoding)
    except UnicodeDecodeError:
        return None


def zip_entry_name(entry):
    if entry.flag_bits & 0x800:
        return entry.filename
    # Some tools write UTF-8 names without setting the flag for it.
    try:
        return entry.filename.encode("cp437").decode("utf-8")
    except UnicodeError:
        return entry.filename


def read_file(path):
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            return None
        with open(path, "rb") as handle:
            return handle.read(MAX_BYTES + 1)
    except OSError:
        return None


def display_path(argument, is_folder=False):
    """Name an argument without exposing the local folders above it."""
    relative = os.path.relpath(argument)
    if relative == ".":
        return ""
    if relative.split(os.sep)[0] == "..":
        return os.path.basename(os.path.abspath(argument)) if not is_folder else ""
    return relative.replace(os.sep, "/")


def join_name(base, relative):
    relative = relative.replace(os.sep, "/")
    return base + "/" + relative if base else relative


# --- Command line ------------------------------------------------------------


class Parser(argparse.ArgumentParser):
    def error(self, _message):
        # The default message repeats the arguments, which may be private.
        self.print_usage(sys.stderr)
        raise CannotCheck("the command line is not valid; see --help")


def build_parser():
    parser = Parser(
        prog="privacy_check.py",
        allow_abbrev=False,
        description="Block personal data from being published. "
        "Exit 0 = clean, 1 = matched, 2 = could not check everything.",
    )
    parser.add_argument(
        "paths", nargs="*", help="files, folders or zip archives; - reads stdin"
    )
    parser.add_argument(
        "--git",
        metavar="RANGE",
        help="check the commits and file versions in a range, e.g. origin/main..HEAD",
    )
    parser.add_argument(
        "--branch",
        action="append",
        default=[],
        metavar="NAME",
        help="check a branch name (repeatable)",
    )
    parser.add_argument(
        "--words",
        metavar="FILE",
        help="word list file; otherwise $%s (the words), $%s (a file), then %s"
        % (ENV_WORDS, ENV_WORDS_FILE, DEFAULT_WORDS),
    )
    parser.add_argument(
        "--allow",
        metavar="FILE",
        help="allowlist file (default: %s in the current folder)" % DEFAULT_ALLOW,
    )
    parser.add_argument(
        "--general-only",
        action="store_true",
        help="skip the word list and say so in the result",
    )
    return parser


def run(argv):
    options = build_parser().parse_args(argv)
    if not (options.paths or options.git is not None or options.branch):
        raise CannotCheck("nothing to check; see --help")
    words = None if options.general_only else load_words(options.words)
    scanner = Scanner(words, load_allowlist(options.allow))

    for path in options.paths:
        before = scanner.items
        if path == "-":
            data = sys.stdin.buffer.read(MAX_BYTES + 1)
            scanner.scan_named(data, "(stdin)")
        else:
            scanner.scan_path(path)
        if scanner.items == before:
            raise CannotCheck("a folder given on the command line has no files")
    commits = None
    if options.git is not None:
        commits = scanner.scan_git(options.git)
    for branch in options.branch:
        scanner.scan_branch(branch)

    for label, line, rule in scanner.hits:
        print("HIT %s:%s %s" % (label, line, rule))
    for label, reason in scanner.unchecked:
        print("UNCHECKED %s (%s)" % (label, reason))
    if options.general_only:
        print("WORD LIST NOT CHECKED: only the general rules ran")
    if commits is not None:
        print("commits checked: %d" % commits)
    print(
        "texts checked: %d, hits: %d, unchecked: %d, allowlisted matches: %d"
        % (
            scanner.checked,
            len(scanner.hits),
            len(scanner.unchecked),
            scanner.allowed,
        )
    )
    if scanner.hits:
        print("RESULT: BLOCKED - do not publish")
        return EXIT_HIT
    if scanner.unchecked:
        print("RESULT: INCOMPLETE - do not publish until every item is checked")
        return EXIT_CANNOT_CHECK
    suffix = " (general rules only)" if options.general_only else ""
    print("RESULT: PASS" + suffix)
    return EXIT_CLEAN


def main(argv=None):
    try:
        return run(sys.argv[1:] if argv is None else argv)
    except CannotCheck as problem:
        print("RESULT: CANNOT CHECK - %s" % problem)
    except KeyboardInterrupt:
        print("RESULT: CANNOT CHECK - interrupted")
    except Exception as problem:  # a traceback could print private text
        print("RESULT: CANNOT CHECK - internal error %s" % type(problem).__name__)
    return EXIT_CANNOT_CHECK


if __name__ == "__main__":
    sys.exit(main())
