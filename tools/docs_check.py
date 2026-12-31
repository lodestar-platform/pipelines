#!/usr/bin/env python3
# lodestar-copy 1.0.0 sha256=5d004edafc17a26bcf6add3e008f45376efea9595d62c299f985cce996a2fd14
"""Checks the Markdown pages of a repository, without a network. It runs nothing from a page.

Usage: python3 -I tools/docs_check.py [--root DIR] [--config FILE]

Only tracked files are read. FILE is tools/docs-check.json of DIR when it is not given; without that file the rules
links and anchors are on. The rules: section 10 of NAMING.md.

  rules      the ids that are on: links, anchors, line-links, titles, index, head, places, commands, paths, options,
             variables, shell
  exclude    [{"pattern", "reason"}]: pages that are not checked
  allow      [{"rule", "path", "text", "reason"}]: one finding that stays
  reference  the pages beside the categories of docs/operations/

A code example is judged only when the answer is certain; the last line counts what was not judged. A command, path,
option or variable that is missing here is not judged when the text above it names another repository.
Exit codes: 0 in order, 1 findings (`path:line rule-id text`), 2 misuse, or a page or setting that cannot be read
"""

import argparse
import fnmatch
import html
import json
import posixpath
import re
import shlex
import subprocess
import sys
import unicodedata
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

RULES = ("links", "anchors", "line-links", "titles", "index", "head", "places")
RULES += ("commands", "paths", "options", "variables", "shell")
ORGANIZATION = "lodestar-platform"
REPOSITORIES = r"(?:orrery|infra|deploy|charts|pipelines|fullstack_template|template|website|\.github)"
ELSEWHERE = re.compile(
    # a bare word after "in" may be anything: it names a repository in backticks or as a link
    rf"\b(?:in|from|of)\s+(?:(?:the|a|an|your|its|our)\s+)?\*{{0,2}}(?=\[|`)\[?`?(?P<name>{REPOSITORIES})"
    r"(?:`(?!\w)|(?=\]))"
    rf"|(?<![\w/-])(?P<owner>{REPOSITORIES})[`\]*]*(?:'s\b|\s+(?:repository|repo|checkout|clone)\b)"
    r"|\b(?P<organization>this organization's)\s+(?:repository|repo|checkout|clone)\b"
    r"|\b(?:another|other|the project's|your project's|the service's|the new)\s+(?:repository|repo|folder|checkout)\b"
    r"|\b(?:the|your) (?:project|service)'s own\b"
    rf"|\((?P<aside>{REPOSITORIES})(?:\s+repository)?[,:]",
    re.I,
)
OPERATIONS = "docs/operations"
CATEGORIES = ("setup", "deploy", "operate", "debug", "teardown", "troubleshooting")
PROCEDURES = ("setup", "deploy", "operate", "teardown")
HEAD = ["When", "Before you start", "How long", "Who"]
LIMIT = 800
BYTES, LINE = 1 << 20, 20_000  # a larger page or a longer line is not read
# Names that tools read by themselves: a repository need not mention them.
TOOL_NAMES = re.compile(
    r"(HOME|PATH|TMPDIR|LANG|LC_\w+|CI|TERM|NO_COLOR|KUBECONFIG|GH_\w+|GITHUB_\w+|GIT_\w+|TF_\w+|HELM_\w+|DOCKER_\w+"
    r"|CLOUDSDK_\w+|UV_\w+|PIP_\w+|NODE_\w+|NPM_\w+|PYTHON\w+|PYTEST_\w+|BATS_\w+|MAKE\w*)$"
)
SHELLS = ("bash", "sh", "shell", "zsh", "")
TOP = "$(git rev-parse --show-toplevel)"
PLACEHOLDER = re.compile(r"(?<!<)<[\w.-](?:[\w .-]*[\w.-])?>")  # <name>, never a redirection


class Unreadable(Exception):
    pass


class Page:
    """One Markdown file, split into its text (with and without code spans), its code spans and its fenced blocks."""

    def __init__(self, path, text):
        self.path = path
        self.lines = text.split("\n")
        self.prose = {}  # line number -> text outside blocks and comments
        self.blocks = []  # (first line, language, lines)
        self.headings = []  # (line, level, raw text)
        self._split()
        self.bare = dict(self.prose)  # the same without code spans
        self.spans = []  # (line, code)
        self._spans()
        self._headings()

    def _split(self):
        fence = comment = False
        indented, in_list, blank = False, False, True
        last_end = max((n for n, x in enumerate(self.lines, 1) if "-->" in x), default=0)
        front = bool(self.lines) and self.lines[0] == "---" and "---" in self.lines[1:]
        self.titled = front and any(x.startswith("title:") for x in self.lines[1 : self.lines[1:].index("---") + 1])
        for number, line in enumerate(self.lines, 1):
            if front:
                front = number == 1 or line != "---"
                continue
            quoted = re.match(r"(?: {0,3}> ?)*", line).end()
            if fence and line[:quoted].count(">") < fence[2][1]:
                fence = False  # the quote that held it has ended
            if fence:
                mark, indent, body = fence
                text = line[re.match(rf"(?: {{0,3}}> ?){{{body[1]}}}", line).end() :] if body[1] else line
                end = re.match(r"\s*(`{3,}|~{3,})\s*$", text)
                if end and end[1].startswith(mark):
                    fence = False
                else:
                    body[0].append(text[indent:] if not text[:indent].strip() else text.lstrip())
                continue
            text = line[quoted:]
            if comment:
                if "-->" not in text:
                    continue
                comment, text = False, text.split("-->", 1)[1]
            opening = re.match(r"(\s*)(?:(?:[-*+]|\d+[.)])\s+)?(`{3,}(?=[^`]*$)|~{3,})\s*([^\s`{]*)", text)
            if opening and (in_list or len(opening[1]) < 4 or opening[0].lstrip()[0] not in "`~"):
                in_list = opening[0].lstrip()[0] not in "`~" or (in_list and opening[1] != "")
                body = ([], line[:quoted].count(">"))
                fence = (opening[2], len(opening[1]), body)
                self.blocks.append((number, opening[3].lower(), body[0]))
                blank = False
                continue
            deep = text.startswith(("    ", "\t"))
            if not (deep and not in_list and (indented or blank)):  # indented code holds no comment
                text = re.sub(r"(`+)(?:(?!\1).)*\1|<!--.*?--!?>", lambda m: m[0] if m[1] else "", text, flags=re.S)
                opened = re.sub(r"(`+).*?\1", lambda m: " " * len(m[0]), text).rfind("<!--")
                if opened >= 0 and last_end > number:
                    comment, text = True, text[:opened]
            if not text.strip():
                blank = True
                self.prose[number] = ""
                continue
            indented = deep and not in_list and (indented or blank)
            if not deep:
                marker = bool(re.match(r"\s{0,3}(?:[-*+]|\d+[.)])\s", text))
                in_list = marker or (in_list and (not blank or text.startswith("  ")))
            blank = False
            if not indented:
                self.prose[number] = text

    def paragraphs(self):
        """Lists of (line, text) that belong together."""
        block, last = [], 0
        for number, text in self.prose.items():
            alone = re.match(r"\s*(#{1,6}\s|\|)", text)
            starts = alone or re.match(r"\s*([-*+]|\d+[.)])\s", text)
            if block and (number != last + 1 or not text.strip() or starts or block[0][1].lstrip().startswith("#")):
                yield block
                block = []
            if text.strip():
                block.append((number, text))
            last = number
        if block:
            yield block

    def _spans(self):
        for block in self.paragraphs():
            joined = "\n".join(text for _, text in block)

            def take(match, first=block[0][0], joined=joined):
                code = match[2].replace("\n", " ")
                self.spans.append((first + joined[: match.start()].count("\n"), code.strip()))
                return "\n" * match[0].count("\n") or " "

            bare = re.sub(r"(?<![`\\])(`+)(?!`)(.+?)(?<!`)\1(?!`)", take, joined, flags=re.S)
            for (number, _), text in zip(block, bare.split("\n"), strict=False):
                self.bare[number] = text
            for number, _ in block[len(bare.split("\n")) :]:
                self.bare[number] = ""

    def _headings(self):
        previous = None
        for number, text in self.prose.items():
            found = re.match(r" {0,3}(#{1,6})(?:\s+(.*?))??(?:\s+#+)?\s*$", text)
            if found:
                self.headings.append((number, len(found[1]), found[2] or ""))
            elif (
                re.match(r" {0,3}(=+|-+)\s*$", text)
                and previous
                and previous[0] == number - 1
                and not re.match(r"\s*([-*+]\s|[>|<]|#{1,6}(\s|$)|\d+[.)]\s)", previous[1])
            ):
                self.headings.append((previous[0], 1 if "=" in text else 2, previous[1].strip()))
            for level, words in re.findall(r"<h([1-6])\b[^>]*>(.*?)(?:</h\1>|$)", self.bare.get(number, "")):
                self.headings.append((number, int(level), words))
            previous = (number, text) if text.strip() else None
        self.headings.sort(key=lambda heading: heading[0])

    def anchors(self):
        seen, found = {}, set()
        for _, _, raw in self.headings:
            parts = re.split(r"(`+)(.+?)\1", raw)
            words = ""
            for index in range(0, len(parts), 3):
                text = re.sub(r"!\[[^\]]*\]\([^)]*\)", "", parts[index])
                text = re.sub(r"\[([^\]]*)\](\([^)]*\)|\[[^\]]*\])", r"\1", text)
                text = re.sub(r"<[A-Za-z/!][^>]*>", "", text)
                text = re.sub(r"(?<![^\W_])(_+)(?=\S)(.+?)(?<=\S)\1(?![^\W_])", r"\2", text)
                words += html.unescape(text) + (parts[index + 2] if index + 2 < len(parts) else "")
            base = slug = "".join(
                c for c in words.strip().lower() if c in "- " or unicodedata.category(c)[0] in "LMN" or c == "_"
            ).replace(" ", "-")
            while slug in seen:
                seen[base] += 1
                slug = f"{base}-{seen[base]}"
            seen[slug] = 0
            found.add(slug)
        for text in self.bare.values():
            found.update(re.findall(r"<[^>]*?\s(?:id|name)\s*=\s*[\"']([^\"']+)[\"']", text))
        return found

    def links(self):
        """(line, target) of every link that is not in code."""
        for block in self.paragraphs():
            first = block[0][0]
            joined = "\n".join(self.bare[number] for number, _ in block)
            for pattern in (
                r"\]\(\s*(<[^<>\n]*>|(?:[^()\s]|\((?:[^()\s]|\([^()\s]*\))*\))*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)",
                r"(?m)^ {0,3}\[[^\]^]+\]:\s*(<[^<>\n]*>|\S+)(?:\s+(?:\"[^\"]*\"|'[^']*'|\([^()]*\)))?[ \t]*$",
            ):
                for match in re.finditer(pattern, joined):
                    target = match[1].strip("<>")
                    if target:
                        yield first + joined[: match.start(1)].count("\n"), target
            for tag in re.finditer(r"<(?:a|img|source)\b[^<>]*>", joined):
                for name, _, value in re.findall(r"\s(href|src|srcset)\s*=\s*([\"'])(.*?)\2", tag[0]):
                    several = name == "srcset" and "data:" not in value
                    for target in (
                        [each.split()[0] for each in value.split(",") if each.split()] if several else [value]
                    ):
                        if target:
                            yield first + joined[: tag.start()].count("\n"), target


class Check:
    def __init__(self, root, config):
        self.root = root.resolve()
        listed = self.git("ls-files", "-z")
        self.tracked = {name for name in listed.split("\0") if name}
        self.folders = {""}
        for name in self.tracked:
            while name := posixpath.dirname(name):
                self.folders.add(name)
        self.findings = []  # (path, line, rule, text)
        self.commands = self.paths = self.unjudged = 0
        self.cache = {}
        self.settings(config)
        address = self.git("remote", "get-url", "origin", must=False).strip()
        self.names = {self.root.name, address.rsplit("/", 1)[-1].removesuffix(".git")}
        for name, other in (("fullstack_template", "template"), ("lodestar-platform.github.io", "website")):
            if name in self.names:
                self.names.add(other)
        self.pages = {}
        for name in sorted(self.tracked):
            if name.endswith(".md") and not self.excluded(name):
                if (self.root / name).is_symlink() and self.inside(name):
                    continue  # the file it points to is checked itself
                if (self.root / name).exists() or (self.root / name).is_symlink():
                    self.pages[name] = self.page(name)

    def git(self, *args, must=True, stdin=None):
        done = subprocess.run(
            ["git", "-C", str(self.root), *args], input=stdin, capture_output=True, text=True, errors="surrogateescape"
        )
        if done.returncode and must:
            raise Unreadable(f"git {args[0]}: {done.stderr.strip()}")
        return done.stdout

    def settings(self, config):
        path = config or self.root / "tools" / "docs-check.json"
        data = {"rules": ["links", "anchors"]}
        if config or path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as error:
                raise Unreadable(f"{path}: {error}") from None
        keys = {"rules": None, "exclude": {"pattern", "reason"}, "allow": {"rule", "path", "text", "reason"}}
        keys["reference"] = None
        if not isinstance(data, dict) or set(data) - set(keys):
            raise Unreadable(f"{path}: the keys are {', '.join(keys)}")
        for key, fields in keys.items():
            value = data.get(key, [])
            right = isinstance(value, list) and all(
                isinstance(item, str)
                if fields is None
                else isinstance(item, dict) and set(item) == fields and all(isinstance(v, str) for v in item.values())
                for item in value
            )
            if not right:
                raise Unreadable(f"{path}: {key} is not a list of the right form")
        self.rules = data.get("rules", ["links", "anchors"])
        self.exclude, self.allow = data.get("exclude", []), data.get("allow", [])
        self.reference = data.get("reference", [])
        for rule in self.rules + [item["rule"] for item in self.allow]:
            if rule not in RULES:
                raise Unreadable(f"{path}: unknown rule {rule!r}")
        self.config = posixpath.relpath(path.resolve().as_posix(), self.root.as_posix())

    def excluded(self, name):
        return any(fnmatch.fnmatchcase(name, item["pattern"]) for item in self.exclude)

    def inside(self, name):
        return (self.root / name).resolve().is_relative_to(self.root)

    def text(self, name):
        if not self.inside(name):
            raise Unreadable(f"{name}: it leads out of the repository")
        try:
            return (self.root / name).read_bytes().decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise Unreadable(f"{name}: {error}") from None

    def page(self, name):
        if name not in self.cache:
            text = None
            if not self.inside(name) or not (self.root / name).is_file() or (self.root / name).stat().st_size <= BYTES:
                text = self.text(name).replace("\r\n", "\n")
            if text is None or max(map(len, text.split("\n"))) > LINE:
                why = f"not read: above {BYTES} bytes, or a line above {LINE} characters"
                self.findings.append((name, 1, "size", why))
                text = None
            self.cache[name] = Page(name, text or "")
            self.cache[name].unread = text is None
        return self.cache[name]

    def code(self, name):
        """The text of a tracked file that is not a page; empty for what cannot be read as text."""
        if name not in self.tracked or not (self.root / name).is_file() or not self.inside(name):
            return ""
        return (self.root / name).read_bytes().decode("utf-8", errors="replace")

    def add(self, rule, path, line, text):
        if rule in self.rules or rule == "settings":
            self.findings.append((path, line, rule, text))

    # links, anchors, line-links, titles

    def resolve(self, source, target):
        """(path or None when it leaves the repository, anchor)."""
        name, _, anchor = target.partition("#")
        name = urllib.parse.unquote(name.split("?", 1)[0])
        if not name:
            return source, anchor
        base = "" if name.startswith("/") else posixpath.dirname(source)
        path = posixpath.normpath(posixpath.join(base, name.lstrip("/")) or ".")
        if path == ".." or path.startswith("../"):
            return None, anchor
        return "" if path == "." else path, anchor

    def check_links(self, page):
        for line, target in page.links():
            if re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*:|//", target):
                continue
            path, anchor = self.resolve(page.path, target)
            if path is None:
                # GitHub's own pages, linked from a README
                web = r"(\.\./)+(actions|issues|pulls?|releases|security|wiki|discussions)\b"
                if not re.match(web, target):
                    self.add("links", page.path, line, f"{target}: leaves the repository")
                continue
            if re.match(r"L\d+", anchor):
                self.add("line-links", page.path, line, f"{target}: a link to a line number")
            if path not in self.tracked and path not in self.folders:
                self.add("links", page.path, line, f"{target}: no such tracked file")
            elif (self.root / path).is_symlink() and not self.inside(path):
                self.add("links", page.path, line, f"{target}: leads out of the repository")
            elif (
                "anchors" in self.rules
                and anchor
                and path.endswith(".md")
                and (self.root / path).is_file()
                and not self.page(path).unread
            ):
                wanted = urllib.parse.unquote(anchor).removeprefix("user-content-")
                if not re.match(r"L\d+", wanted) and wanted not in self.page(path).anchors():
                    self.add("anchors", page.path, line, f"{target}: no such heading")
        address = rf"https?://github\.com/{ORGANIZATION}/[\w.-]+/(?:blob|blame|tree)/[^\s)>\"'`]*#L\d+[\w-]*"
        for line, text in page.bare.items():
            for url in re.findall(address, text):
                self.add("line-links", page.path, line, f"{url}: a link to a line number")

    def check_titles(self, page):
        # a template of GitHub's, or a page that only imports another one, has no title of its own
        if re.match(r"\.github/.*(template|TEMPLATE)", page.path) or page.lines[0].startswith("@"):
            return
        levels = [(line, level) for line, level, _ in page.headings]
        if page.titled:
            levels.insert(0, (1, 1))
        if not levels or levels[0][1] != 1:
            self.add("titles", page.path, levels[0][0] if levels else 1, "the first heading is not of level 1")
        previous = levels[0][1] if levels else 1
        for line, level in levels[1:]:
            if level == 1:
                self.add("titles", page.path, line, "a second heading of level 1")
            elif level > previous + 1:
                self.add("titles", page.path, line, f"level {previous + 1} is left out")
            previous = level

    # index, head, places

    def check_operations(self):
        inner = {name: page for name, page in self.pages.items() if name.startswith(OPERATIONS + "/")}
        if not inner:
            return
        main = f"{OPERATIONS}/README.md"

        def linked(index):
            if index not in self.pages:
                return set()
            return {self.resolve(index, target)[0] for _, target in self.pages[index].links()}

        if main not in self.pages:
            self.add("index", main, 1, "the main index is missing")
        named, folders = linked(main), set()
        for name, page in inner.items():
            if len(page.lines) - 1 > LIMIT:
                self.add("places", name, LIMIT + 1, f"more than {LIMIT} lines")
            if name == main:
                continue
            parts = name[len(OPERATIONS) + 1 :].split("/")
            if main in self.pages and name not in named:
                self.add("index", name, 1, f"not named in {main}")
            if len(parts) == 1:
                if parts[0].removesuffix(".md") not in CATEGORIES and parts[0] not in self.reference:
                    self.add("places", name, 1, "neither a category nor a reference page of the settings")
                continue
            if parts[0] not in CATEGORIES or len(parts) > 2:
                self.add("places", name, 1, f"a folder that is no category ({', '.join(CATEGORIES)})")
                continue
            folders.add(parts[0])
            index = f"{OPERATIONS}/{parts[0]}/README.md"
            if name == index:
                first = page.headings[0] if page.headings else (1, 0, "")
                if first[1:] != (1, parts[0].capitalize()):
                    self.add("places", name, first[0], f"the first heading is not '# {parts[0].capitalize()}'")
                continue
            if index in self.pages and name not in linked(index):
                self.add("index", name, 1, f"not named in {index}")
            if parts[0] in PROCEDURES:
                self.check_head(page)
        for folder in sorted(folders):
            index = f"{OPERATIONS}/{folder}/README.md"
            if index not in self.pages:
                self.add("index", index, 1, "the folder has no README.md")

    def check_head(self, page):
        title = next((line for line, level, _ in page.headings if level == 1), 0)
        following = next((line for line, _, _ in page.headings if line > title), len(page.lines) + 1)
        lines = [page.prose.get(n, "") for n in range(title + 1, following)]
        lines = [line for line in lines if line.strip()]
        label = r"(?:[-*+]\s+)?\*\*(When|Before you start|How long|Who)(?::\*\*|\*\*:)"
        labels = [found[1] for found in (re.match(label, line) for line in lines) if found]
        if not lines or not re.match(label, lines[0]) or labels[:4] != HEAD:
            self.add("head", page.path, title or 1, f"under the title stand not the four lines {', '.join(HEAD)}")

    # commands, paths, options, variables, shell

    def build(self):
        """The targets of every tracked Makefile and what they read."""
        names = {n for n in self.tracked if re.search(r"(^|/)(GNUmakefile|[Mm]akefile)$|\.mk$", n)}
        self.open = False  # a target may exist that cannot be read here
        for name in list(names):
            for line in re.findall(r"(?m)^[-s]?include[ \t]+(.+)$", self.code(name)):
                for word in line.split():
                    hits = set(fnmatch.filter(self.tracked, posixpath.join(posixpath.dirname(name), word)))
                    self.open |= "$" in word or (not hits and "*" not in word)
                    names |= hits
        self.targets, self.patterns = set(), []
        for name in names:
            text = self.code(name).replace("\\\n", " ")
            values = dict(re.findall(r"(?m)^(?:export\s+)?([A-Za-z_]\w*)[ \t]*[:?+]?=[ \t]*(.*)$", text))
            self.open |= "$(eval" in text
            for head in re.findall(r"(?m)^([^\t#\n:=][^#\n:=]*)::?(?!=)", text):
                head = re.sub(r"\$[({](\w+)[)}]", lambda m, v=values: v.get(m[1], m[0]), head)
                for target in head.split():
                    target = re.sub(r"\$[({][^)}]*[)}]", "%", target)
                    if target == "%":
                        self.open |= not target.strip("%")
                    elif "%" in target:
                        self.patterns.append(re.compile(re.escape(target).replace("%", ".+")))
                    else:
                        self.targets.add(target)
        self.has_make = bool(names)
        self.reached = self.follow(names)

    def follow(self, names):
        """The text of the files and of every tracked script they name, and so on."""
        base, todo, done = {}, list(names), {}
        for name in self.tracked:
            if re.search(r"\.(sh|py|mjs|js|bash)$", name):
                base.setdefault(posixpath.basename(name), []).append(name)
        while todo:
            name = todo.pop()
            if name not in done:
                done[name] = self.code(name)
                for word in re.findall(r"[\w.-]+\.(?:sh|py|mjs|js|bash)\b", done[name]):
                    todo.extend(base.get(word, []))
        return "\n".join(done.values())

    def anywhere(self, word):
        if not hasattr(self, "rest"):
            self.rest = "\n".join(self.code(n) for n in sorted(self.tracked) if not n.endswith((".md", ".mdx")))
        return re.search(rf"(?<!\w){re.escape(word)}(?!\w)", self.rest)

    def foreign(self, page, line):
        """Is the code at this line said to run in another repository? Looked at: its paragraph, the one before a
        block, and the heading of its section."""
        texts, before = [], []
        for block in page.paragraphs():
            if block[0][0] > line:
                break
            before.append(" ".join(text for _, text in block))
        texts += before[-1:]
        row = line
        while page.lines[row - 1].lstrip().startswith("|"):
            row -= 1
        if row != line:  # a table: its head says what the rows are about
            texts.append(page.lines[row])
        texts += [raw for number, _, raw in page.headings if number <= line][-1:]
        for found in ELSEWHERE.finditer(" ".join(texts)):
            name = found["name"] or found["owner"] or found["aside"] or (found["organization"] and ".github")
            if not name or name not in self.names:
                return True
        return False

    def missing(self, rule, page, line, text):
        if self.foreign(page, line):
            self.unjudged += 1
        else:
            self.add(rule, page.path, line, text)

    def simple_commands(self, text):
        """Words of each simple command of one logical line; None when the shell words cannot be read."""
        lexer = shlex.shlex(text, posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split, lexer.commenters = True, "#"
        try:
            words = list(lexer)
        except ValueError:
            return None
        found, current = [], []
        for word in words:
            if word and set(word) <= set(";&|()"):
                found.append(current)
                current = []
            else:
                current.append(word)
        return [*found, current]

    def logical(self, page):
        """(line, command text, whether a cd left the repository, language) of everything that reads as shell."""
        for number, code in page.spans:
            yield number, code, [False], "span"
        for first, language, body in page.blocks:
            if language not in (*SHELLS, "console"):
                continue
            away = [False]
            pending, start, heredoc, quotes = "", 0, "", []
            for offset, line in enumerate(body, 1):
                if heredoc:
                    heredoc = "" if line.strip() == heredoc else heredoc
                    continue
                if language == "console":
                    if not line.startswith("$ ") and not pending:
                        continue
                    line = line.removeprefix("$ ")
                start = start or first + offset
                if line.endswith("\\"):
                    pending += line[:-1] + " "
                    continue
                heredoc, quotes = opens(line, quotes if language else [])
                yield start, pending + line, away, language
                pending, start = "", 0

    def stays_at_top(self, text, roots):
        """Does the cd of this line stay at the top of the repository? `roots` are the names the block set to it."""
        target = re.search(r"\b(?:cd|pushd)\s+(\"[^\"]*\"|\$\([^()]*\)|[^\s;&|()]+)", text)
        word = target[1].strip('"') if target else ""
        return word in (".", TOP) or (word.startswith("$") and word.removeprefix("$").strip("{}") in roots)

    def check_code(self, page):
        # the shared part of NAMING.md gives names of every repository as examples
        start, end = (
            next((n for n, x in enumerate(page.lines, 1) if x == f"<!-- naming:shared:{mark} -->"), 0)
            for mark in ("start", "end")
        )
        if page.path != "NAMING.md":
            start = end = 0
        roots = {}  # by block: the names set to the top of the repository
        for line, text, away, language in self.logical(page):
            if start < line < end:
                continue
            found = re.match(rf"\s*(?:export\s+|local\s+)?([A-Za-z_]\w*)=\"?{re.escape(TOP)}\"?\s*(?:$|[;&#])", text)
            if found:
                roots.setdefault(id(away), set()).add(found[1])
            for words in self.simple_commands(text) or []:
                assigned = []
                while words and re.match(r"[A-Za-z_]\w*=|(env|sudo|time|then|do|\$|!)$", words[0]):
                    if "=" in words[0]:
                        assigned.append(words[0].split("=", 1)[0])
                    words = words[1:]
                if not words:
                    continue
                if words[0] in ("cd", "pushd"):
                    away[0] = not self.stays_at_top(text, roots.get(id(away), ()))
                    continue
                if away[0]:
                    self.unjudged += self.left_out(words, assigned)
                    continue
                if words[0] == "make":
                    self.check_make(page, line, words[1:], assigned)
                elif words[0] in ("bash", "sh"):
                    self.check_script(page, line, words[1:])
                else:
                    self.check_script(page, line, words)
                if language:
                    self.check_paths(page, line, words)

    def left_out(self, words, assigned):
        """How much of a command would have been looked at."""
        if words[0] == "make":
            return sum(not word.startswith("-") for word in words[1:]) + len(assigned)
        script = words[1] if words[0] in ("bash", "sh") and len(words) > 1 else words[0]
        if script.removeprefix("./") in self.tracked and script.endswith(".sh"):
            return 1
        return sum("/" in word and word.removeprefix("./").split("/")[0] in self.folders for word in words)

    def check_make(self, page, line, words, assigned):
        targets, skip = [], False
        for index, word in enumerate(words):
            if word == "<":  # a placeholder such as <target>
                self.unjudged += 1
                return
            if set(word) <= set("<>") or (word.isdigit() and words[index + 1 : index + 2] in ([">"], [">&"])):
                break
            if skip:
                skip = False
            elif re.match(r"(-C|-f|--directory|--file|--makefile)", word):
                self.unjudged += 1
                return
            elif word in ("-j", "-o", "-W", "-I"):
                skip = True
            elif re.match(r"[A-Za-z_]\w*=", word):
                assigned.append(word.split("=", 1)[0])
            elif word == "--":  # what follows is often passed on by the Makefile
                self.unjudged += 1
                break
            elif not word.startswith("-"):
                if not re.fullmatch(r"[\w./-]+", word) or re.fullmatch(r"[A-Z_]+", word):
                    self.unjudged += 1  # a placeholder, or text after the command
                    break
                targets.append(word)
        known = self.has_make and bool(targets or assigned)
        for target in targets:
            if not self.has_make:
                self.unjudged += 1
                known = False
                continue
            self.commands += 1
            if target not in self.targets and not any(p.fullmatch(target) for p in self.patterns):
                known = False
                if self.open:
                    self.unjudged += 1
                else:
                    self.missing("commands", page, line, f"make {target}: no such target")
        if not known:
            self.unjudged += len(assigned)
            return
        for name in assigned:
            if TOOL_NAMES.match(name) or re.search(rf"(?<!\w){name}(?!\w)", self.reached):
                continue
            if self.anywhere(name):
                self.unjudged += 1
            else:
                self.missing("variables", page, line, f"{name}: no Makefile or script reads it")

    def check_script(self, page, line, words):
        script = words[0].removeprefix("./") if words else ""
        if not script.endswith(".sh") or script not in self.tracked:
            return
        text = None
        for word in words[1:]:
            if word == "--" or set(word) <= set("<>"):
                break
            option = word.split("=", 1)[0]
            if not re.fullmatch(r"--[A-Za-z][\w-]*", option) or option == "--help":
                continue
            text = self.follow([script]) if text is None else text
            if re.search(rf"(?<![\w-]){re.escape(option)}(?![\w-])", text):
                continue
            if re.search(r"(?m)^[^#\n]*(?<![\w(])(?!(?:main|_?\w*(?:parse|args?)\w*)\b)[\w./}\"-]+[ \t]+\"\$@\"", text):
                self.unjudged += 1  # the arguments go on to another program
            else:
                self.missing("options", page, line, f"{script} {option}: the script has no such option")

    def check_paths(self, page, line, words):
        if not hasattr(self, "tops"):
            self.tops = {name.split("/", 1)[0] for name in self.folders if name}
        output = words[0] in ("mkdir", "touch", "tee", "rm", "git")
        for index, word in enumerate(words):
            before = words[index - 1] if index else ""
            if output or before in (">", ">>", "-o", "--output") or (words[0] in ("cp", "mv") and index > 1):
                self.written.add((page.path, word.removeprefix("./").rstrip("/")))
                continue
            path = re.sub(r"(:\d+([:-]\d+)?|[.,:;]+)$", "", word).split("#", 1)[0].removeprefix("./")
            if "/" not in path or path.split("/", 1)[0] not in self.tops:
                continue
            if not re.fullmatch(r"[\w.@+/-]+", path) or re.search(r"NNN|XXX|YYYY|\.\.\.|[A-Z]{2,}[._-]?[A-Z]*/", path):
                self.unjudged += 1
                continue
            if not (path.endswith("/") or re.search(r"\.[A-Za-z]\w*$", path)):
                continue  # a branch, a resource or a folder: not certain
            self.paths += 1
            path = path.rstrip("/")
            folder = posixpath.dirname(page.path)
            places = [path]
            while folder:
                places.append(f"{folder}/{path}")
                folder = posixpath.dirname(folder)
            if not any(p in self.tracked or p in self.folders for p in places):
                self.wanted.append((path, word, page, line))

    def settle_paths(self):
        """What git ignores, or the page itself writes, is made at run time; the rest may be a placeholder or be
        meant from a folder further down."""
        asked = "".join(f"{path}\0{path}/\0" for path, *_ in self.wanted)
        ignored = set(self.git("check-ignore", "--no-index", "--stdin", "-z", must=False, stdin=asked).split("\0"))
        known = self.tracked | self.folders
        for path, word, page, line in self.wanted:
            if path in ignored or path + "/" in ignored:
                continue
            stem = posixpath.basename(path).split(".")[0]
            if (
                (page.path, path) in self.written
                or re.search(r"(^|/)your[-_]", path)
                or re.fullmatch(r"[A-Z_]+", stem)
                or any(name.endswith("/" + path) for name in known)
            ):
                self.unjudged += 1
            else:
                self.missing("paths", page, line, f"{word}: no such path")

    def check_shell(self):
        blocks = [
            (page, first, "\n".join(body) + "\n")
            for page in self.pages.values()
            for first, language, body in page.blocks
            if language in ("bash", "sh")
        ]

        def parse(script):
            script = PLACEHOLDER.sub("placeholder", script)
            done = subprocess.run(
                ["bash", "--norc", "--noprofile", "-n"],
                input=script.encode(),
                capture_output=True,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                timeout=30,
            )
            return done.stderr.decode(errors="replace") if done.returncode else ""

        scripts = sorted({script for _, _, script in blocks})
        with ThreadPoolExecutor(8) as pool:
            errors = dict(zip(scripts, pool.map(parse, scripts), strict=True))
        for page, first, script in blocks:
            if errors[script]:
                found = re.search(r"line (\d+): (.*)", errors[script])
                line, why = (int(found[1]), found[2]) if found else (0, "it does not parse")
                self.add("shell", page.path, first + min(line, script.count("\n")), f"bash -n: {why}")

    def run(self):
        code_rules = {"commands", "paths", "options", "variables"} & set(self.rules)
        self.wanted, self.written = [], set()
        if code_rules:
            self.build()
        for page in self.pages.values():
            if page.unread:
                continue
            self.check_links(page)
            self.check_titles(page)
            if code_rules:
                self.check_code(page)
        self.check_operations()
        if "paths" in self.rules:
            self.settle_paths()
        if "shell" in self.rules:
            self.check_shell()
        kept, used = [], set()
        for finding in sorted(set(self.findings)):
            path, _, rule, text = finding
            hits = [n for n, a in enumerate(self.allow) if (a["rule"], a["path"]) == (rule, path) and a["text"] in text]
            used.update(hits)
            if not hits:
                kept.append(finding)
        for number, item in enumerate(self.allow):
            if number not in used and item["rule"] in self.rules:
                kept.append((self.config, 1, "settings", f"allow {item['path']} {item['text']!r}: matches nothing"))
        for item in self.exclude:
            if not any(fnmatch.fnmatchcase(name, item["pattern"]) for name in self.tracked):
                kept.append((self.config, 1, "settings", f"exclude {item['pattern']!r}: matches nothing"))
        return sorted(kept)


def opens(line, quotes):
    """(the word that ends the here-document this line opens, or nothing; the quotes that stay open after it).
    A `<<` in a comment, in a string or in arithmetic opens none."""
    found, index, stack = "", 0, list(quotes)
    while index < len(line):
        rest, top = line[index:], stack[-1] if stack else ""
        step = 1
        if top == "'":
            if rest[0] == "'":
                stack.pop()
        elif rest[0] == "\\":
            step = 2
        elif rest.startswith(("$((", "((")):
            stack.append("((")
            step = 3 if rest[0] == "$" else 2
        elif rest.startswith("$("):
            stack.append("(")
            step = 2
        elif top == '"':
            if rest[0] == '"':
                stack.pop()
        elif rest[0] in "\"'":
            stack.append(rest[0])
        elif top == "((" and rest.startswith("))"):
            stack.pop()
            step = 2
        elif top == "(" and rest[0] == ")":
            stack.pop()
        elif rest[0] == "#" and (not index or line[index - 1] in " \t;&|("):
            break
        elif rest.startswith("<<<"):
            step = 3
        elif top != "((" and (here := re.match(r"<<-?\s*\\?([\"']?)([A-Za-z_][\w.-]*)\1", rest)):
            found, step = found or here[2], here.end()
        index += step
    return found, stack


def printable(text):
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def main(args=None):
    parser = argparse.ArgumentParser(add_help=True, usage=__doc__.split("Usage: ")[1].split("\n")[0])
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--config", type=Path)
    try:
        options = parser.parse_args(args)
    except SystemExit as stop:
        return stop.code
    try:
        check = Check(options.root, options.config)
        findings = check.run()
    except (Unreadable, OSError, subprocess.TimeoutExpired) as error:
        print(f"docs_check: {printable(str(error))}", file=sys.stderr)
        return 2
    for path, line, rule, text in findings:
        print(printable(f"{path}:{line} {rule} {text}"))
    print(f"checked {check.commands} commands, {check.paths} paths; not judged: {check.unjudged}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
