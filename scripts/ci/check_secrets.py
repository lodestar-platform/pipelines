#!/usr/bin/env python3
"""check_secrets.py: find real values in the Secrets of a chart's templates.

Called by check-secrets.sh, which lists the YAML and .tpl files (NUL-separated, on stdin) and
prints the summary. The files are Helm templates, not valid YAML, so this reads text by lines and
indentation and never renders anything. Run it with `python3 -I`.

Which files and documents are read is in check-secrets.sh. This file judges the values:

  - A value is read in this order: every `{{ … }}` is masked (quotes inside belong to it), the
    outer quotes come off, then the text that is left is judged.
  - Under a key that names a secret no fixed text may be part of the value, and every quoted string
    inside an expression is a value unless it stands where it cannot become one (a message, a
    lookup key, a comparison). Anything not known is a value.
  - A URL is judged for every key: no text in the user information after its first colon, none in
    a query parameter that names a secret; in a web URL (http, https, git+http, git+https) with no
    password, the user name is judged like one.

Exit codes: 0 all clear, 10 a real value was found, 11 a file could not be read (and no real
value), 12 no file was selected.
"""

from __future__ import annotations

import re
import sys
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from functools import cache
from pathlib import Path
from typing import NamedTuple

_MARK = "\x00"
_PLACEHOLDER = re.compile(r"^REPLACE_WITH_[A-Za-z0-9_.-]*$")
_KIND_LINE = re.compile(r"""^(\s*)((?:-\s+)*)(["']?)kind\3\s*:(.*)$""")
_KIND_WORD = re.compile(r"""^["']?([A-Za-z0-9_.-]+)["']?,?$""")
_KIND_ANY = re.compile(r"""["']?kind["']?\s*:\s*["']?(Secret|SecretList)\b""")
_KIND_EXPR = re.compile(r"""["']?kind["']?\s*:\s*\{\{[^\n]*\bSecret\b""")
_KIND_OTHER_EXPR = re.compile(r"""["']?kind["']?\s*:\s*\{\{""")
_HEADER = re.compile(r"""^(\s*)((?:-\s+)*)(["']?)(stringData|data)\3\s*:(.*)$""")
_DASH = re.compile(r"^(\s*)-(\s+)\S")
_BLOCK_SCALAR = re.compile(r"^[|>][-+0-9]*(\s+#.*)?$")
_URL = re.compile(r"^(?:jdbc:)?([A-Za-z\x00][A-Za-z0-9+.\x00-]*)://")
_WEBS = ("http", "https", "git+http", "git+https")


def is_web(scheme: str) -> bool:
    """A web scheme: one of _WEBS (any case), or a scheme with expressions that may become one: a
    fixed piece is one (a branch of an if), or the pieces with any text between them match one."""
    pieces = scheme.lower().split(_MARK)
    if len(pieces) == 1:
        return scheme.lower() in _WEBS
    shape = re.compile(".*".join(map(re.escape, pieces)))
    return any(p in _WEBS for p in pieces) or any(shape.fullmatch(w) for w in _WEBS)


_GO_MYSQL = re.compile(r"^[^:@/\s]*:([^@]*)@(?:tcp|unix)\(")
# A ; ends a part of a URL only in front of a name=value (SQL Server), not inside a password.
_AUTH_END = re.compile(r"[/?#]|;(?=[^;=@]*=)")
_PATH_END = re.compile(r"[?#]|;(?=[^;=@]*=)")
_PORT = re.compile(r"^(?:\d+|\x00)(?:$|[/?#]|;[^;=@]*=)")
_PARAM = re.compile(
    r"[?&]([^=&;?#]*)=((?:(?![&#]|;[^;=&]*=).)*)|;([^=&;?#]*)=((?:(?!;|&[^;=&]*=).)*)", re.DOTALL
)
_MAX_DEPTH = 64
_DOC_END = re.compile(r"^---(\s|$)")
_ASSIGN = re.compile(r"^(\$\w+)\s*:?=\s*(.*)$", re.DOTALL)
_ASSIGN_LIST = re.compile(r"^\$\w+(\s*,\s*\$\w+)?\s*:=\s*")
_SET = re.compile(r"\bset\s+\$")
_CONTROL = re.compile(r"^(?:else\s+)?(?:if|with|range)\b\s*(.*)$", re.DOTALL)
_VERB = re.compile(r"%[-+# 0-9.*]*[A-Za-z%]")

# Functions whose quoted strings are messages, names, keys or comparands, never the value.
_ALL_EXEMPT = frozenset(
    [
        "contains",
        "hasPrefix",
        "hasSuffix",
        "trimPrefix",
        "trimSuffix",
        "trimAll",
        "kindIs",
        "typeIs",
        "splitList",
        "split",
        "join",
        "regexMatch",
        "genPrivateKey",
        "index",
        "get",
        "hasKey",
        "pluck",
    ]
)
_FIRST_EXEMPT = frozenset(["required", "fail", "include", "template", "define", "block"])
_REGEX_REPLACE = frozenset(
    [
        "regexReplaceAll",
        "regexReplaceAllLiteral",
        "mustRegexReplaceAll",
        "mustRegexReplaceAllLiteral",
    ]
)
_DICT_SECRET = ("PASSWORD", "PASSWD", "PWD", "PASS", "TOKEN", "CREDENTIAL")
_DICT_VALUE_KEYS = frozenset(["VALUE", "DEFAULT", "DEFAULTVALUE"])
# Functions whose arguments (a name, a path, a comparand, a certificate name) are never the value,
# also when an argument is a bracketed command.
_NO_VALUES = frozenset(
    ["lookup", "eq", "ne", "lt", "le", "gt", "ge", "genCA", "genSelfSignedCert", "genSignedCert"]
)
# The same, but the last argument is a private key: only that one is judged.
_WITH_KEY = frozenset(["genCAWithKey", "genSelfSignedCertWithKey", "genSignedCertWithKey"])
_MESSAGE_FIRST = frozenset(["required", "fail", "include", "template"])
_FILES = re.compile(r"^\$?\.Files\.(Get|Glob|Lines|GetBytes)$")
_ESCAPE = re.compile(r"\\.")
_ESCAPED_QUOTE = re.compile(r'\\(["\\])')
_SET_ARGS = 4  # set $d KEY VALUE, with the command name
_SECRET_END = ("PASS", "PWD", "DSN", "KEY", "KEYS")
_SECRET_IN = ("PASSWORD", "PASSWD", "PASSPHRASE", "TOKEN", "SECRET", "CREDENTIAL")

Arg = tuple[str, object]  # ("s", text) | ("w", word) | ("g", pipeline)
Command = list[Arg]
Pipeline = list[Command]
Assigns = dict[str, list[Pipeline]]


class Unreadable(Exception):  # noqa: N818 - a reason, not an error of the program
    """A template that cannot be read; the reason holds no text of the file."""

    reason = "cannot be read"

    def __str__(self) -> str:
        return self.reason


class TooDeep(Unreadable):
    reason = "nested too deeply"


class EmptyCommand(Unreadable):
    reason = "an empty command in a pipe"


class StrayBracket(Unreadable):
    reason = "a bracket is closed that was not opened"


class OpenBracket(Unreadable):
    reason = "a bracket is not closed"


class NotText(Unreadable):
    reason = "not text (a NUL byte: UTF-16 without a mark?)"


def out(text: str, *, err: bool = False) -> None:
    stream = sys.stderr if err else sys.stdout
    stream.buffer.write((text + "\n").encode())
    stream.flush()


def show(name: str) -> str:
    """A file name with control characters escaped, so it cannot write a log command."""
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in name)


# --- Reading text ------------------------------------------------------------


def _quote_end(text: str, start: int) -> int:
    """Index of the quote that closes the one at `start`, or the end of the text."""
    q = text[start]
    i = start + 1
    while i < len(text):
        if text[i] == "\\" and q == '"':
            i += 2
            continue
        if text[i] == q:
            return i
        i += 1
    return len(text)


_COMMENT_START = re.compile(r"\{\{-?\s*/\*")
_COMMENT_END = re.compile(r"\s*-?\}\}")


def split_exprs(text: str) -> tuple[str, list[str]]:
    """The text with every `{{ … }}` taken out (a mark stands in its place), and the bodies. A
    comment {{/* … */}} is read up to its end, so a quote inside opens nothing. After a `{{` with
    no end the rest of the text stays text (it is never searched again)."""
    marked: list[str] = []
    bodies: list[str] = []
    i = 0
    while i < len(text):
        if text.startswith("{{", i):
            end = _expr_end(text, i)
            if end < 0:
                marked.append(text[i:])
                break
            bodies.append(text[i + 2 : end])
            marked.append(_MARK)
            i = end + 2
            continue
        marked.append(text[i])
        i += 1
    return "".join(marked), bodies


def _expr_end(text: str, i: int) -> int:
    """Index of the `}}` that closes the `{{` at i, or -1."""
    if _COMMENT_START.match(text, i):
        stop = text.find("*/", i)
        m = _COMMENT_END.match(text, stop + 2) if stop >= 0 else None
        return m.end() - 2 if m else -1
    j = i + 2
    while j < len(text) and not text.startswith("}}", j):
        if text[j] in "\"'`":
            j = _quote_end(text, j)
        j += 1
    return j if j < len(text) else -1


def has_text(text: str) -> bool:
    return bool(text.replace(_MARK, "").strip())


def is_placeholder(text: str) -> bool:
    return text in ("", "null", "~") or _PLACEHOLDER.match(text) is not None


def unquote(marked: str) -> str:
    """The text inside a "…" or '…' value (up to its first closing quote), or a plain value without
    its trailing comment. Anything else (an unterminated quote, text after the closing quote) comes
    back as it is, quote included, and is never a placeholder."""
    value = marked.strip()
    m = re.match(r'^"([^"]*)"\s*(#.*)?$', value) or re.match(r"^'([^']*)'\s*(#.*)?$", value)
    if m:
        return m.group(1).strip()
    if value.startswith("#"):
        return ""
    if value[:1] in ('"', "'"):
        return value
    cut = re.search(r"\s#", value)
    return (value[: cut.start()] if cut else value).strip()


# --- Keys --------------------------------------------------------------------


def key_words(key: str) -> list[str]:
    """The upper-case words of a key's fixed text (expressions count as separators)."""
    fixed = split_exprs(key)[0].replace(_MARK, "_").strip("\"' ")
    fixed = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", fixed)
    return [w.upper() for w in re.split(r"[_\-.\s]+", fixed) if w]


def words_name_secret(words: list[str]) -> bool:
    return any(any(s in w for s in _SECRET_IN) or w.endswith(_SECRET_END) for w in words)


def key_is_secret(key: str) -> bool:
    return words_name_secret(key_words(key))


# --- URLs --------------------------------------------------------------------


def _param_spans(tail: str, base: int) -> list[tuple[int, int]]:
    """The spans of the values of the parameters (?a=b&c=d or ;a=b) that name a secret."""
    return [
        (base + m.start(g + 1), base + m.end(g + 1))
        for m in _PARAM.finditer(tail)
        for g in (1, 3)
        if m.group(g) is not None and words_name_secret(key_words(m.group(g)))
    ]


def url_places(text: str, *, secret: bool, dsn: bool) -> tuple[bool, list[tuple[int, int]]] | None:
    """For a URL (expressions masked), or None: whether it holds a value, and the spans where an
    expression is a value too (the password, a secret query parameter). A hit is: text in the
    password, in a query parameter that names a secret, in the user name of a web URL with no
    password; under a key that names a secret also text in user information without a colon, and,
    unless the key is a DSN or URL, in the path. All else (user, host, port, database) is free,
    whatever the key is called. The password ends at the @; with no @ in the authority, a later @
    makes the text after the first colon a password unless it is a port."""
    m = _URL.match(text)
    if m is None:
        g = _GO_MYSQL.match(text)
        return None if g is None else (has_text(g.group(1)), [g.span(1)])
    off = m.end()
    rest = text[off:]
    cut = _AUTH_END.search(rest)
    alen = cut.start() if cut else len(rest)
    auth = rest[:alen]
    spans: list[tuple[int, int]] = []
    if "@" in auth:
        at = auth.rfind("@")
        c = auth.find(":", 0, at)
        if c >= 0:
            spans.append((off + c + 1, off + at))
        if is_web(m.group(1)) and (c < 0 or not auth[c + 1 : at].strip()):
            spans.append((off, off + (at if c < 0 else c)))  # the user name is the token
        elif c < 0 and secret:
            spans.append((off, off + at))
    elif ":" in auth and "@" in rest[alen:]:
        c = auth.index(":")
        at = rest.index("@", c)
        if not _PORT.match(rest[c + 1 : at]):
            spans.append((off + c + 1, off + at))
    off += alen
    tail = text[off:]
    if secret and not dsn:
        spans.append((off, off + len(_PATH_END.split(tail, maxsplit=1)[0])))
    spans += _param_spans(tail, off)
    return any(has_text(text[a:b].replace("/", "")) for a, b in spans), spans


def web_marks(text: str, *, outer: bool = False) -> set[int]:
    """The numbers of the marks in the authority of a web URL (before the first / ? or #), none when
    the fixed text there holds an @ (a password follows the user name). A text that is no URL is
    read as the start of one when OUTER, the URL it lies in, is a web URL."""
    if outer and not _URL.match(text):
        text = "https://" + text
    m = _URL.match(text)
    if m is None or not is_web(m.group(1)):
        return set()
    cut = _AUTH_END.search(text, m.end())
    end = cut.start() if cut else len(text)
    return set() if "@" in text[m.end() : end] else set(range(text.count(_MARK, 0, end)))


def mark_indexes(text: str, spans: list[tuple[int, int]]) -> set[int]:
    """The numbers of the marks (expressions, in order) that lie inside the spans."""
    return {k for a, b in spans for k in range(text.count(_MARK, 0, a), text.count(_MARK, 0, b))}


# --- Expressions -------------------------------------------------------------


def _inner(body: str) -> str:
    return body.strip().removeprefix("-").removesuffix("-").strip()


def _finish(pipe: Pipeline) -> Pipeline:
    if len(pipe) > 1 and not all(pipe):
        raise EmptyCommand
    return pipe if pipe[0] else []


def _atom(body: str, i: int) -> tuple[Arg, int]:
    """The string or word that starts at i, and the index after it."""
    if body[i] in "\"'`":
        j = _quote_end(body, i)
        text = body[i + 1 : j]
        if body[i] == '"' and "{{" in text:  # a text for tpl: its actions hold plain quotes
            text = _ESCAPED_QUOTE.sub(r"\1", text)
        return ("s", text), j + 1
    j = i
    while j < len(body) and not body[j].isspace() and body[j] not in "()|\"'`":
        j += 1
    return ("w", body[i:j]), j


def _parse(body: str, i: int = 0, depth: int = 0) -> tuple[Pipeline, int]:
    """The pipeline of an expression: commands split at |, a bracketed part is one argument."""
    if depth > _MAX_DEPTH:
        raise TooDeep
    pipe: Pipeline = [[]]
    while i < len(body):
        c = body[i]
        if c == ")":
            if depth == 0:
                raise StrayBracket
            return _finish(pipe), i + 1
        if c == "(":
            sub, i = _parse(body, i + 1, depth + 1)
            pipe[-1].append(("g", sub))
        elif c == "|":
            pipe.append([])
            i += 1
        elif c.isspace():
            i += 1
        else:
            arg, i = _atom(body, i)
            pipe[-1].append(arg)
    if depth > 0:
        raise OpenBracket
    return _finish(pipe), i


@dataclass
class Ctx:
    """What an expression is judged against: the key it sits under and the file's variables.
    relaxed: a dict is judged by its keys (the context of include, the field of a variable).
    names: below a dict key outside the judged list, where a string is a name.
    part: in a URL, outside the place of a secret; a string may still hold user:password@host.
    web: part, in the authority of a web URL; a string may still hold a token@host.
    fields: the fields in use ($auth.apiKey); a dict key of that name is judged.
    verbs: in the format of a printf, its other arguments: a string is judged together with them.
    seen: the variables being followed, each once per way of judging it.
    open: the assignments being followed (by id); none is read again inside itself."""

    secret: bool
    dsn: bool
    assigns: Assigns = field(default_factory=dict)
    seen: set[tuple[str, bool, bool, bool, bool]] = field(default_factory=set)
    relaxed: bool = False
    names: bool = False
    part: bool = False
    web: bool = False
    fields: frozenset[str] = frozenset()
    verbs: list[Arg] | None = None
    open: frozenset[int] = frozenset()

    @property
    def strict(self) -> bool:
        return self.secret and not self.names

    def at(self, *, inside: bool, web: bool = False) -> Ctx:
        """The context of an expression in a URL: inside a place of a secret, or elsewhere."""
        return replace(self, secret=inside, names=False, part=not inside, web=web and not inside)


def _mask_verbs(fmt: str) -> str:
    return _VERB.sub(lambda m: "%" if m.group(0) == "%%" else _MARK, fmt)


def _url_marks(text: str, ctx: Ctx) -> tuple[bool, set[int]] | None:
    """url_places for a string of an expression: whether it holds a value, and the numbers of the
    verbs in a place of a secret. A part of a URL is read as its start and as its parameters."""
    part = ctx.part and not _URL.match(text)
    hit, marks, known = False, set[int](), False
    for start in ("https://" if ctx.web else "x://", "x://?") if part else ("",):
        places = url_places(start + text, secret=ctx.strict, dsn=ctx.dsn)
        if places is not None:
            known = True
            hit = hit or places[0]
            marks |= mark_indexes(start + text, places[1])
    return (hit, marks) if known else None


def _printf_hit(args: list[Arg], ctx: Ctx) -> bool:
    """A printf with a format: a URL format is judged by the URL rule, and the argument of the verb
    in a password place is judged like a value under a secret key."""
    masked = _mask_verbs(str(args[0][1]))
    places = _url_marks(masked, ctx)
    if places is None:
        if ctx.strict and any(c.isalnum() for c in masked.replace(_MARK, "")):
            return True
        return any(_arg_hit(a, ctx) for a in args[1:])
    hit, inside = places
    return hit or any(
        _arg_hit(a, ctx.at(inside=k in inside, web=k in web_marks(masked, outer=ctx.web)))
        for k, a in enumerate(args[1:])
    )


def _string_hit(text: str, ctx: Ctx) -> bool:
    if is_placeholder(text):
        return False
    if ctx.verbs is not None:
        # Under a key that names a secret the path of such a format is judged, also for a URL key.
        use = replace(ctx, verbs=None, dsn=ctx.dsn and not ctx.strict)
        return _printf_hit([("s", text), *ctx.verbs], use)
    if ctx.strict:
        return True
    marked, bodies = split_exprs(text)  # actions in a text for tpl
    places = _url_marks(marked, ctx)
    if places is None or places[0]:
        return places is not None
    return any(
        body_hit(b, ctx.at(inside=k in places[1], web=k in web_marks(marked, outer=ctx.web)))
        for k, b in enumerate(bodies)
    )


def _exempt(name: str, args: list[Arg]) -> tuple[set[int], set[int]]:
    """The argument positions whose strings cannot become the value, and those whose strings are
    harmless only when they hold no letters or digits (the new text of a replace)."""
    n = len(args)
    every = set(range(n))
    if _FILES.match(name) or name in _ALL_EXEMPT:
        return every, set()
    if name in _FIRST_EXEMPT:
        return {0}, set()
    special: dict[str, tuple[set[int], set[int]]] = {
        "dig": (every - {n - 2}, set()),
        "dict": (set(range(0, n, 2)), set()),
        "replace": ({0}, {1}),
    }
    if name in _REGEX_REPLACE:
        return {0}, {n - 1} if n > 1 else set()
    return special.get(name, (set(), set()))


def _harmless(text: str) -> bool:
    return not any(c.isalnum() for c in _ESCAPE.sub("", text))


def _fills(pipe: Pipeline, name: str) -> bool:
    """True when the pipeline has a printf with the variable as its format."""
    return any(
        cmd[:2] == [("w", "printf"), ("w", name)]
        or any(kind == "g" and _fills(sub, name) for kind, sub in cmd)  # type: ignore[arg-type]
        for cmd in pipe
    )


def _var_hit(word: str, ctx: Ctx) -> bool:
    """A use of a variable (or of a field of it): its assignments are judged as a value here.
    For a field, a literal in a dict counts only under a password-like key or that field.
    A variable that is filled by its own printf ($u = printf $u …) holds a format."""
    name, *path = word.split(".")
    key = (name, ctx.verbs is None, ctx.strict, ctx.part, ctx.web)
    if key in ctx.seen or name not in ctx.assigns:
        return False
    if ctx.verbs is None and not ctx.strict and any(_fills(p, name) for p in ctx.assigns[name]):
        ctx = replace(ctx, verbs=[])
    ctx.seen.add(key)
    try:
        use = replace(ctx, relaxed=ctx.relaxed or "." in word, fields=ctx.fields.union(path))
        return any(
            _pipe_hit(p, replace(use, open=ctx.open | {id(p)}))
            for p in ctx.assigns[name]
            if id(p) not in ctx.open
        )
    finally:
        ctx.seen.discard(key)


def _arg_hit(arg: Arg, ctx: Ctx, *, soft: bool = False) -> bool:
    kind, payload = arg
    if kind == "g":
        return _pipe_hit(payload, ctx)  # type: ignore[arg-type]
    text = str(payload)
    if kind == "s":
        return False if soft and _harmless(text) else _string_hit(text, ctx)
    return text.startswith("$") and _var_hit(text, ctx)


def _dict_hit(args: list[Arg], ctx: Ctx) -> bool:
    """A dict judged by its keys: a string counts under a password-like key or the field in use."""
    for key, value in zip(args[::2], args[1::2], strict=False):
        text = str(key[1]) if key[0] == "s" else ""
        name = text.upper()
        judged = name in _DICT_VALUE_KEYS or any(w in name for w in _DICT_SECRET)
        names = not judged and (ctx.names or text not in ctx.fields)
        if _arg_hit(value, replace(ctx, names=names)):
            return True
    return False


def _special_hit(name: str, args: list[Arg], ctx: Ctx) -> bool | None:
    """The judgement of the functions with a rule of their own, None for every other one."""
    if name in _NO_VALUES or _FILES.match(name):
        return False
    if name == "printf" and args:
        fmt, *rest = args
        return (
            _printf_hit(args, ctx)
            if fmt[0] == "s"  # else an expression, which may hold formats or be unknown
            else _arg_hit(fmt, replace(ctx, verbs=rest)) or any(_arg_hit(a, ctx) for a in rest)
        )
    if name == "set":  # one more KEY VALUE pair of its first argument
        pair: Command = [("w", "dict"), *args[1:]]
        return any(_arg_hit(a, ctx) for a in args[:1]) or _command_hit(pair, ctx)
    if name == "dict" and ctx.relaxed:
        return _dict_hit(args, ctx)
    if name == "list" and ctx.relaxed:
        return any(_arg_hit(a, replace(ctx, names=ctx.names or a[0] == "s")) for a in args)
    return None


def _command_hit(cmd: Command, ctx: Ctx) -> bool:
    name = str(cmd[0][1]) if cmd[0][0] == "w" else ""
    args = cmd[1:] if name else cmd
    special = _special_hit(name, args, ctx)
    if special is not None:
        return special
    if name in _WITH_KEY:
        args = args[-1:]
    if name in ("include", "template"):
        ctx = replace(ctx, relaxed=True, fields=frozenset())
    exempt, soft = _exempt(name, args)
    for i, arg in enumerate(args):
        if i in exempt and (arg[0] == "s" or (name in _MESSAGE_FIRST and i == 0)):
            continue
        if _arg_hit(arg, ctx, soft=i in soft):
            return True
    if name.startswith("$"):
        return _var_hit(name, ctx)
    return cmd[0][0] != "w" and _arg_hit(cmd[0], ctx)


def _pipe_hit(pipe: Pipeline, ctx: Ctx) -> bool:
    return any(_command_hit(cmd, ctx) for cmd in pipe)


def _prepare(body: str) -> Pipeline:
    """The pipeline of an expression body, without a control keyword or a variable to assign."""
    inner = _inner(body)
    if inner.startswith("/*"):
        return []
    m = _CONTROL.match(inner)
    if m:
        inner = _ASSIGN_LIST.sub("", m.group(1))
    a = _ASSIGN.match(inner)
    return _parse(a.group(2) if a else inner)[0]


def body_hit(body: str, ctx: Ctx) -> bool:
    """True when the expression holds a real value (see the module header)."""
    return _pipe_hit(_prepare(body), ctx)


def value_hit(
    raw: str,
    *,
    secret: bool,
    words: list[str] | None = None,
    assigns: Assigns | None = None,
) -> bool:
    """True when RAW (one value, or one line of a multi-line value) is a real value."""
    ctx = Ctx(secret, "DSN" in (words or []) or "URL" in (words or []), assigns or {})
    marked, bodies = split_exprs(raw.strip())
    text = unquote(marked)
    bodies = bodies[: text.count(_MARK)]
    if _MARK not in text:
        return not is_placeholder(text)
    places = url_places(text, secret=secret, dsn=ctx.dsn)
    if places is None:
        return (secret and has_text(text)) or any(body_hit(b, ctx) for b in bodies)
    inside = mark_indexes(text, places[1])
    return places[0] or any(
        body_hit(b, ctx.at(inside=k in inside, web=k in web_marks(text, outer=ctx.web)))
        for k, b in enumerate(bodies)
    )


# --- Keys and maps -----------------------------------------------------------


def split_key(line: str) -> tuple[str, str] | None:
    """The key of a `KEY: value` line and the text after its colon, or None when the line is not
    one (a colon in the middle of a word is not a key)."""
    s = line.strip()
    if s[:1] in ('"', "'"):
        end = _quote_end(s, 0)
        after = s[end + 1 :].lstrip()
        return (s[1:end], after[1:]) if after.startswith(":") else None
    i = 0
    while i < len(s):
        if s.startswith("{{", i):
            j = s.find("}}", i)
            if j < 0:
                return None
            i = j + 2
            continue
        if s[i] == ":":
            rest = s[i + 1 :]
            if rest == "" or rest[0].isspace():
                return s[:i], rest
            return None
        i += 1
    return None


def _split_top(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    cur = 0
    i = 0
    while i < len(text):
        if text[i] in "\"'":
            i = _quote_end(text, i)
        elif text[i] == sep:
            parts.append(text[cur:i])
            cur = i + 1
        i += 1
    parts.append(text[cur:])
    return parts


def flow_hit(marked: str) -> bool:
    """True when a flow map (expressions masked) is not empty or only placeholders."""
    if not (marked.startswith("{") and marked.endswith("}")):
        return True
    for entry in _split_top(marked[1:-1], ","):
        pair = _split_top(entry, ":")
        if len(pair) == 1:
            if _MARK in entry:
                return True
        elif not is_placeholder(unquote(":".join(pair[1:]))):
            return True
    return False


def header_state(rest: str) -> tuple[bool, bool]:
    """(the map's keys follow, the header's own value is a hit) for the text after `stringData:`."""
    text = unquote(split_exprs(rest.strip())[0])
    if text == "":
        return True, False
    if text.startswith(_MARK):
        return True, False
    if is_placeholder(text):
        return False, False
    if text.startswith("{") and not text.startswith(_MARK):
        return False, flow_hit(text)
    return False, True


def _blank_comments(lines: list[str]) -> list[str]:
    """The lines with the inside of a multi-line template comment blanked."""
    result = list(lines)
    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if re.match(r"^\{\{-?\s*/\*", s) and "*/" not in s:
            j = i + 1
            while j < len(lines) and "*/" not in lines[j]:
                j += 1
            if j < len(lines):
                last = j if lines[j].rstrip().endswith("}}") else j - 1
                for k in range(i, last + 1):
                    result[k] = ""
                i = j
        i += 1
    return result


def _lead(line: str) -> int:
    return len(line) - len(line.lstrip())


def _significant(line: str) -> bool:
    s = line.strip()
    if s == "" or s.startswith("#"):
        return False
    marked, bodies = split_exprs(s)
    return not (bodies and not has_text(marked))


class _Map:
    """The state of one scan over the lines of a Secret: the data maps at INDENT."""

    def __init__(self, indent: int, assigns: Callable[[], Assigns]) -> None:
        self.indent = indent
        self.assigns = assigns
        self.hits: set[int] = set()
        self.block = False
        self.key_indent = -1
        self.words: list[str] = []

    @property
    def secret(self) -> bool:
        return words_name_secret(self.words)

    def judge(self, n: int, raw: str, *, secret: bool | None = None) -> None:
        sec = self.secret if secret is None else secret
        if value_hit(raw, secret=sec, words=self.words, assigns=self.assigns()):
            self.hits.add(n)

    def feed(self, n: int, line: str) -> None:
        h = _HEADER.match(line)
        if h and len(h.group(1)) + len(h.group(2)) == self.indent:
            self.block, bad = header_state(h.group(5))
            self.key_indent = -1
            self.words = []
            if bad:
                self.hits.add(n)
            return
        s = line.strip()
        if not self.block or s == "":
            return
        # The map ends at the next line at its own indent or less; a template line or a comment
        # does not end it.
        if s[0] not in "#{" and _lead(line) <= self.indent:
            self.block = False
            return
        self.entry(n, line, s)

    def entry(self, n: int, line: str, s: str) -> None:
        lead = _lead(line)
        deeper = self.key_indent >= 0 and lead > self.key_indent
        if not s.startswith("#") and not _significant(line):
            # A template line is skipped, except inside the value of a key that names a secret.
            if deeper and self.secret:
                self.judge(n, s)
        elif deeper:
            # A line deeper than the keys belongs to a multi-line value and is checked whole;
            # there a # starts text, not a comment.
            self.judge(n, s)
        elif s.startswith("{") and not s.startswith("{{"):
            if flow_hit(unquote(split_exprs(s)[0])):
                self.hits.add(n)
        elif not s.startswith("#"):
            if self.key_indent < 0:
                self.key_indent = lead
            self.key_line(n, line)

    def key_line(self, n: int, line: str) -> None:
        pair = split_key(line)
        if pair is None:
            self.hits.add(n)
            return
        key, rest = pair
        self.words = key_words(key)
        if _BLOCK_SCALAR.match(rest.strip()):
            return
        self.judge(n, rest)


def scan_map(
    lines: list[str], lo: int, hi: int, indent: int, assigns: Callable[[], Assigns]
) -> set[int]:
    """The hit lines (1-based) of the data maps at INDENT in lines[lo:hi]."""
    scan = _Map(indent, assigns)
    for i in range(lo, hi):
        scan.feed(i + 1, lines[i])
    return scan.hits


# --- Documents ---------------------------------------------------------------


class _Kind(NamedTuple):
    """A kind: line: its line index, indent, kind ("?" when not a plain word) and dash."""

    idx: int
    indent: int
    word: str
    dash: bool


def _kind_word(rest: str) -> str:
    if "{{" in rest:
        return "Secret" if re.search(r"\bSecret\b", rest) else "?"
    w = _KIND_WORD.match(re.sub(r"\s+#.*$", "", rest.strip()))
    return w.group(1) if w else "?"


def _kinds(lines: list[str], lo: int, hi: int) -> list[_Kind]:
    found: list[_Kind] = []
    for i in range(lo, hi):
        m = _KIND_LINE.match(lines[i])
        if m is None:
            continue
        indent = len(m.group(1)) + len(m.group(2))
        found.append(_Kind(i, indent, _kind_word(m.group(4)), bool(m.group(2))))
    return found


def _item_extent(lines: list[str], lo: int, hi: int, kind: _Kind) -> tuple[int, int]:
    """The lines of the list item that has this kind: line: from its dash to the next line that is
    less indented than its content."""
    start = kind.idx
    j = kind.idx - 1
    while j >= lo and not kind.dash:
        ln = lines[j]
        if _significant(ln):
            d = _DASH.match(ln)
            if d and len(d.group(1)) + 1 + len(d.group(2)) == kind.indent:
                start = j
                break
            if _lead(ln) < kind.indent:
                break
            start = j
        j -= 1
    end = kind.idx + 1
    while end < hi and not (_significant(lines[end]) and _lead(lines[end]) < kind.indent):
        end += 1
    return start, end


def _list_items(lines: list[str], lo: int, hi: int) -> list[tuple[int, int, int]]:
    """(first line, end, content indent) of each item of the first list in lines[lo:hi]."""
    items: list[tuple[int, int, int]] = []
    first = -1
    for i in range(lo, hi):
        d = _DASH.match(lines[i])
        if d is None or not _significant(lines[i]):
            continue
        if first < 0:
            first = len(d.group(1))
        if len(d.group(1)) == first:
            if items:
                items[-1] = (items[-1][0], i, items[-1][2])
            items.append((i, hi, first + 1 + len(d.group(2))))
        elif len(d.group(1)) < first:
            break
    return items


def _sets(pipe: Pipeline, found: Assigns) -> None:
    """Record `set $d KEY VALUE` as an assignment of `dict KEY VALUE` to $d, however
    its result is used."""
    for cmd in pipe:
        if cmd[0] == ("w", "set") and len(cmd) >= _SET_ARGS and cmd[1][0] == "w":
            found.setdefault(str(cmd[1][1]), []).append([[("w", "dict"), *cmd[2:4]]])
        for kind, payload in cmd:
            if kind == "g":
                _sets(payload, found)  # type: ignore[arg-type]


def _assigns(lines: list[str]) -> Assigns:
    """The variables of the file (Helm keeps them across documents). No other expression is parsed:
    what is no value of a Secret cannot make the file unreadable."""
    found: Assigns = {}
    for line in lines:
        for body in split_exprs(line)[1]:
            a = _ASSIGN.match(_inner(body))
            if not a and not _SET.search(body):
                continue
            pipe = _prepare(body)
            _sets(pipe, found)
            if a:
                found.setdefault(a.group(1), []).append(pipe)
    return found


def _has_string_data(lines: list[str], lo: int, hi: int) -> bool:
    for i in range(lo, hi):
        h = _HEADER.match(lines[i])
        if h and h.group(4) == "stringData":
            return True
    return False


def _is_flow_doc(lines: list[str], lo: int, hi: int) -> int:
    """The index of the first line when the document is flow style or JSON, else -1."""
    first = next((i for i in range(lo, hi) if lines[i].strip()), -1)
    start = lines[first].lstrip() if first >= 0 else ""
    return first if start.startswith("{") and not start.startswith("{{") else -1


def check_doc(lines: list[str], lo: int, hi: int, assigns: Callable[[], Assigns]) -> set[int]:
    flow = _is_flow_doc(lines, lo, hi)
    if flow >= 0:
        # Flow style or JSON cannot be read line by line: a Secret in it is a hit.
        return {flow + 1} if _KIND_ANY.search("\n".join(lines[lo:hi])) else set()
    kinds = _kinds(lines, lo, hi)
    if not kinds:
        return scan_map(lines, lo, hi, 0, assigns)
    low = min(k.indent for k in kinds)
    low_words = [k.word for k in kinds if k.indent == low]
    hits: set[int] = set()
    whole = False
    for k in kinds:
        if k.word not in ("Secret", "?") or (k.word == "?" and not _has_string_data(lines, lo, hi)):
            continue
        if k.indent == low and not k.dash:
            whole = True
        elif k.dash or "List" in low_words:
            a, b = _item_extent(lines, lo, hi, k)
            hits |= scan_map(lines, a, b, k.indent, assigns)
    if "SecretList" in low_words:
        for a, b, indent in _list_items(lines, lo, hi):
            hits |= scan_map(lines, a, b, indent, assigns)
    if whole:
        hits |= scan_map(lines, lo, hi, low, assigns)
    return hits


def check_text(text: str) -> set[int]:
    lines = _blank_comments(text.replace("\r\n", "\n").split("\n"))

    @cache
    def assigns() -> Assigns:  # read when the first value of a Secret is judged
        return _assigns(lines)

    hits: set[int] = set()
    lo = 0
    for i in range(len(lines) + 1):
        if i == len(lines) or _DOC_END.match(lines[i]):
            hits |= check_doc(lines, lo, i, assigns)
            lo = i + 1
    return hits


def selected(name: str, text: str) -> bool:
    """A file is read when its name holds "secret" or it names the kind Secret or SecretList."""
    if "secret" in Path(name).name.lower():
        return True
    if any(
        k.word in ("Secret", "SecretList")
        for k in _kinds(text.split("\n"), 0, text.count("\n") + 1)
    ):
        return True
    if _KIND_ANY.search(text) or _KIND_EXPR.search(text):
        return True
    return bool(_KIND_OTHER_EXPR.search(text)) and "stringData" in text


def _read(name: str) -> str | None:
    try:
        text = Path(name).read_bytes().decode("utf-8-sig")
    except (OSError, UnicodeDecodeError):
        out(f"::error::check-secrets: cannot read {show(name)}, so it was not checked", err=True)
        return None
    return text


def _inspect(name: str, text: str) -> tuple[bool, set[int]]:
    if _MARK in text:
        raise NotText
    if not selected(name, text):
        return False, set()
    return True, check_text(text)


def _check_file(name: str, text: str) -> tuple[bool, set[int]] | None:
    """(was it read, its hit lines), or None when the template cannot be read; the reason names no
    text of the file."""
    try:
        return _inspect(name, text)
    except Exception as exc:  # noqa: BLE001 - whatever a file does, it is named and the rest goes on
        reason = str(exc) if isinstance(exc, Unreadable) else type(exc).__name__
        out(f"::error::check-secrets: cannot be read: {show(name)}: {reason}", err=True)
        return None


def main() -> int:
    names = [n for n in sys.stdin.buffer.read().decode(errors="replace").split("\0") if n]
    checked = False
    real = False
    unreadable = False
    for name in names:
        text = _read(name)
        result = None if text is None else _check_file(name, text)
        if result is None:
            unreadable = True
            continue
        read, hits = result
        if not read:
            continue
        checked = True
        out(f"Checking: {show(name)}")
        for n in sorted(hits):
            out(f"❌ ERROR: Real value detected in {show(name)}:")
            out(f"   {show(name)}:{n}: (value hidden)")
            out("   Secrets must use placeholder pattern: REPLACE_WITH_*")
            out("   Or use sealed-secrets/External Secrets Operator.")
        real = real or bool(hits)
    if real:
        return 10
    if unreadable:
        return 11
    return 0 if checked else 12


if __name__ == "__main__":
    sys.exit(main())
