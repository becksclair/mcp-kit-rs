#!/usr/bin/env python3
"""Syntax-aware semantic spacing checker and formatter for Rust source files.

Enforces blank-line boundaries at structural responsibility transitions that
rustfmt preserves but does not insert:
  - guard-to-continuation: early-exit `if` guard or `let ... else` before a non-guard
  - multiline-control-flow: multi-line control-flow block or `let = if/match` before next step
  - test-assertions: non-assertion statement before the first assertion in a `#[test]` fn
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
import sys

ASSERT_MACROS = frozenset(
    {
        "assert",
        "assert_eq",
        "assert_ne",
        "debug_assert",
        "debug_assert_eq",
        "debug_assert_ne",
    }
)
CONTINUATION_TOKENS = frozenset(
    {".", "?", "+", "-", "*", "/", "%", "&&", "||", "==", "!=", "<", ">", "<=", ">=", "as"}
)
ITEM_MODIFIERS = frozenset({"pub", "async", "const", "unsafe", "extern", "default"})
ITEM_KEYWORDS = frozenset({"fn", "struct", "enum", "trait", "impl", "mod", "union"})
CONTROL_FLOW_KEYWORDS = frozenset({"if", "for", "while", "loop", "match"})
BLOCK_EXIT_KEYWORDS = frozenset({"return", "break", "continue"})
TWO_CHAR_PUNCT = frozenset({"=>", "::", "->", "..", "==", "!=", "<=", ">=", "&&", "||"})


@dataclass(frozen=True)
class Token:
    kind: str
    text: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Statement:
    start_idx: int
    head_idx: int
    end_idx: int
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Violation:
    path: Path
    insert_before_line: int
    rule: str
    message: str


def tokenize(source: str) -> list[Token]:
    tokens: list[Token] = []
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        if ch in " \t\r\n":
            if ch == "\n":
                line += 1
            i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue

        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2

            while i < n and depth > 0:
                if source[i] == "\n":
                    line += 1
                    i += 1
                elif source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    i += 1
            continue

        raw_prefix = match_raw_string_prefix(source, i)
        if raw_prefix is not None:
            prefix_len, hashes = raw_prefix
            start_line = line
            i += prefix_len
            closing = '"' + "#" * hashes

            while i < n:
                if source.startswith(closing, i):
                    i += len(closing)
                    break
                if source[i] == "\n":
                    line += 1
                i += 1

            tokens.append(Token("STRING", '""', start_line, line))
            continue

        if ch == '"' or (ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            start_line = line
            i += 2 if ch != '"' else 1
            i, line = consume_quoted(source, i, line, '"')
            tokens.append(Token("STRING", '""', start_line, line))
            continue

        if ch == "b" and i + 1 < n and source[i + 1] == "'":
            start_line = line
            i, line = consume_quoted(source, i + 2, line, "'")
            tokens.append(Token("CHAR", "''", start_line, line))
            continue

        if ch == "'":
            start_line = line
            if is_char_literal_start(source, i):
                i, line = consume_quoted(source, i + 1, line, "'")
                tokens.append(Token("CHAR", "''", start_line, line))
            else:
                j = i + 1
                while j < n and (source[j].isalnum() or source[j] == "_"):
                    j += 1
                tokens.append(Token("LIFETIME", source[i:j], start_line, line))
                i = j
            continue

        if (
            ch == "r"
            and i + 2 < n
            and source[i + 1] == "#"
            and (source[i + 2].isalpha() or source[i + 2] == "_")
        ):
            j = i + 2
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line, line))
            i = j
            continue

        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("IDENT", source[i:j], line, line))
            i = j
            continue

        if ch.isdigit():
            j = i + 1
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(Token("NUMBER", source[i:j], line, line))
            i = j
            continue

        if i + 1 < n and source[i : i + 2] in TWO_CHAR_PUNCT:
            tokens.append(Token("PUNCT", source[i : i + 2], line, line))
            i += 2
            continue

        tokens.append(Token("PUNCT", ch, line, line))
        i += 1

    return tokens


def match_raw_string_prefix(source: str, i: int) -> tuple[int, int] | None:
    n = len(source)
    j = i

    if source[j] in ("b", "c"):
        j += 1

    if j >= n or source[j] != "r":
        return None

    j += 1
    hashes = 0
    while j < n and source[j] == "#":
        hashes += 1
        j += 1

    if j < n and source[j] == '"':
        return (j - i + 1, hashes)

    return None


def is_char_literal_start(source: str, i: int) -> bool:
    n = len(source)
    if i + 1 >= n:
        return False
    if source[i + 1] == "\\":
        return True
    return i + 2 < n and source[i + 1] not in ("\n", "'") and source[i + 2] == "'"


def consume_quoted(source: str, i: int, line: int, quote: str) -> tuple[int, int]:
    n = len(source)
    while i < n:
        if source[i] == "\\" and i + 1 < n:
            if source[i + 1] == "\n":
                line += 1
            i += 2
        elif source[i] == quote:
            return i + 1, line
        else:
            if source[i] == "\n":
                line += 1
            i += 1
    return i, line


def build_delim_map(tokens: list[Token]) -> dict[int, int]:
    stack: list[tuple[str, int]] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    mapping: dict[int, int] = {}

    for idx, tok in enumerate(tokens):
        if tok.kind != "PUNCT":
            continue
        if tok.text in pairs:
            stack.append((pairs[tok.text], idx))
        elif stack and tok.text == stack[-1][0]:
            _, open_idx = stack.pop()
            mapping[open_idx] = idx

    return mapping


class Analyzer:
    def __init__(self, path: Path, source: str) -> None:
        self.path = path
        self.lines = source.split("\n")
        self.tokens = tokenize(source)
        self.delim_map = build_delim_map(self.tokens)
        self.violations: list[Violation] = []

    def run(self) -> list[Violation]:
        self.scan_items(0, len(self.tokens))
        self.violations.sort(key=lambda item: item.insert_before_line)
        return self.violations

    def find_next_brace(self, start: int, end: int, *, stop_at_semi: bool = False) -> int | None:
        j = start
        while j < end:
            tok = self.tokens[j]
            if tok.text in ("(", "[") and j in self.delim_map:
                j = self.delim_map[j] + 1
                continue
            if stop_at_semi and tok.text == ";":
                return None
            if tok.text == "{" and j in self.delim_map:
                return j
            j += 1
        return None

    def is_test_attribute(self, open_bracket: int, close_bracket: int) -> bool:
        inner = self.tokens[open_bracket + 1 : close_bracket]
        if not inner:
            return False

        path_end = next(
            (idx for idx, tok in enumerate(inner) if tok.kind == "PUNCT" and tok.text == "("),
            len(inner),
        )
        path_tokens = inner[:path_end]
        return bool(path_tokens) and path_tokens[-1].kind == "IDENT" and path_tokens[-1].text == "test"

    def scan_items(self, start: int, end: int) -> None:
        i = start
        pending_test = False

        while i < end:
            tok = self.tokens[i]

            if tok.kind == "PUNCT" and tok.text == "#":
                bracket = i + 2 if i + 1 < end and self.tokens[i + 1].text == "!" else i + 1
                if bracket < end and self.tokens[bracket].text == "[" and bracket in self.delim_map:
                    close = self.delim_map[bracket]
                    if self.tokens[i + 1].text != "!" and self.is_test_attribute(bracket, close):
                        pending_test = True
                    i = close + 1
                    continue

            if tok.kind == "IDENT" and tok.text in ITEM_MODIFIERS:
                i += 1
                if tok.text == "pub" and i < end and self.tokens[i].text == "(" and i in self.delim_map:
                    i = self.delim_map[i] + 1
                elif tok.text == "extern" and i < end and self.tokens[i].kind == "STRING":
                    i += 1
                continue

            if tok.kind == "IDENT" and tok.text == "fn":
                is_test = pending_test
                pending_test = False
                if i + 1 < end and self.tokens[i + 1].kind == "IDENT":
                    brace = self.find_next_brace(i + 2, end, stop_at_semi=True)
                    if brace is not None:
                        close = self.delim_map[brace]
                        self.analyze_block(brace, close, in_test=is_test)
                        i = close + 1
                        continue
                i += 1
                continue

            if tok.kind == "IDENT" and tok.text in ("mod", "impl", "trait"):
                pending_test = False
                brace = self.find_next_brace(i + 1, end, stop_at_semi=True)
                if brace is not None:
                    close = self.delim_map[brace]
                    self.scan_items(brace + 1, close)
                    i = close + 1
                    continue
                i += 1
                continue

            if tok.kind == "PUNCT" and tok.text == "{":
                pending_test = False
                i = self.delim_map.get(i, i) + 1
                continue

            if tok.kind == "PUNCT" and tok.text == ";":
                pending_test = False

            i += 1

    def analyze_block(self, open_idx: int, close_idx: int, *, in_test: bool) -> None:
        statements = self.split_statements(open_idx, close_idx)

        if self.tokens[open_idx].start_line < self.tokens[close_idx].end_line:
            for prev, curr in zip(statements, statements[1:]):
                self.check_transition(prev, curr, in_test=in_test)

        for stmt in statements:
            if self.starts_item(stmt.head_idx, stmt.end_idx + 1):
                self.scan_items(stmt.start_idx, stmt.end_idx + 1)
            else:
                self.scan_nested_blocks(stmt.head_idx, stmt.end_idx + 1, in_test=in_test)

    def split_statements(self, open_idx: int, close_idx: int) -> list[Statement]:
        statements: list[Statement] = []
        i = open_idx + 1

        while i < close_idx:
            if self.tokens[i].kind == "PUNCT" and self.tokens[i].text == ";":
                i += 1
                continue

            start_idx = i
            while (
                i + 1 < close_idx
                and self.tokens[i].text == "#"
                and self.tokens[i + 1].text == "["
                and (i + 1) in self.delim_map
            ):
                i = self.delim_map[i + 1] + 1

            if i >= close_idx:
                break

            head_idx = i
            end_idx = self.find_statement_end(head_idx, close_idx)
            statements.append(
                Statement(
                    start_idx=start_idx,
                    head_idx=head_idx,
                    end_idx=end_idx,
                    start_line=self.tokens[start_idx].start_line,
                    end_line=self.tokens[end_idx].end_line,
                )
            )
            i = end_idx + 1

        return statements

    def find_statement_end(self, head_idx: int, close_idx: int) -> int:
        i = head_idx
        if self.tokens[i].kind == "LIFETIME" and i + 1 < close_idx and self.tokens[i + 1].text == ":":
            i += 2

        if self.starts_item(i, close_idx):
            brace = self.find_next_brace(i, close_idx, stop_at_semi=True)
            if brace is not None:
                return self.delim_map[brace]
            return self.scan_until_semi(i, close_idx)

        if self.starts_block_expr(i, close_idx):
            block_end = self.scan_block_expr(i, close_idx)
            nxt = block_end + 1
            if nxt < close_idx and self.tokens[nxt].text == ";":
                return nxt
            if nxt < close_idx and self.tokens[nxt].text in CONTINUATION_TOKENS:
                return self.scan_until_semi(nxt, close_idx)
            return block_end

        if (
            self.tokens[i].kind == "IDENT"
            and i + 2 < close_idx
            and self.tokens[i + 1].text == "!"
            and self.tokens[i + 2].text == "{"
            and (i + 2) in self.delim_map
        ):
            end = self.delim_map[i + 2]
            return end + 1 if end + 1 < close_idx and self.tokens[end + 1].text == ";" else end

        return self.scan_until_semi(i, close_idx)

    def starts_item(self, start: int, close_idx: int) -> bool:
        j = start
        while j < close_idx and self.tokens[j].kind == "IDENT" and self.tokens[j].text in ITEM_MODIFIERS:
            kw = self.tokens[j].text
            j += 1
            if kw == "pub" and j < close_idx and self.tokens[j].text == "(" and j in self.delim_map:
                j = self.delim_map[j] + 1
            elif kw == "extern" and j < close_idx and self.tokens[j].kind == "STRING":
                j += 1
        return j < close_idx and self.tokens[j].kind == "IDENT" and self.tokens[j].text in ITEM_KEYWORDS

    def starts_block_expr(self, i: int, close_idx: int) -> bool:
        if i >= close_idx:
            return False
        tok = self.tokens[i]
        if tok.text == "{" or (tok.kind == "IDENT" and tok.text in CONTROL_FLOW_KEYWORDS):
            return True
        return (
            tok.kind == "IDENT"
            and tok.text in ("unsafe", "async")
            and i + 1 < close_idx
            and self.tokens[i + 1].text == "{"
        )

    def scan_block_expr(self, i: int, close_idx: int) -> int:
        if self.tokens[i].text == "{" and i in self.delim_map:
            return self.delim_map[i]
        if self.tokens[i].text in ("unsafe", "async") and (i + 1) in self.delim_map:
            return self.delim_map[i + 1]
        if self.tokens[i].text == "if":
            return self.scan_if_chain(i, close_idx)

        brace = self.find_next_brace(i + 1, close_idx)
        return self.delim_map[brace] if brace is not None else close_idx - 1

    def scan_if_chain(self, if_idx: int, close_idx: int) -> int:
        brace = self.find_next_brace(if_idx + 1, close_idx)
        if brace is None:
            return close_idx - 1

        body_end = self.delim_map[brace]
        nxt = body_end + 1
        if nxt < close_idx and self.tokens[nxt].kind == "IDENT" and self.tokens[nxt].text == "else":
            after = nxt + 1
            if after < close_idx and self.tokens[after].kind == "IDENT" and self.tokens[after].text == "if":
                return self.scan_if_chain(after, close_idx)
            if after < close_idx and self.tokens[after].text == "{" and after in self.delim_map:
                return self.delim_map[after]

        return body_end

    def scan_until_semi(self, start: int, close_idx: int) -> int:
        j = start
        while j < close_idx:
            if self.tokens[j].text in ("(", "[", "{") and j in self.delim_map:
                j = self.delim_map[j] + 1
                continue
            if self.tokens[j].text == ";":
                return j
            j += 1
        return close_idx - 1

    def scan_nested_blocks(self, start: int, end: int, *, in_test: bool) -> None:
        i = start
        while i < end:
            tok = self.tokens[i]

            if tok.kind == "PUNCT" and tok.text == "!" and (i + 1) in self.delim_map:
                i = self.delim_map[i + 1] + 1
                continue

            if tok.kind == "IDENT" and tok.text == "match":
                brace = self.find_next_brace(i + 1, end)
                if brace is not None:
                    close = self.delim_map[brace]
                    self.scan_match_arms(brace + 1, close, in_test=in_test)
                    i = close + 1
                    continue

            if tok.kind == "IDENT" and tok.text in ("if", "for", "while", "loop"):
                brace = self.find_next_brace(i + 1, end)
                if brace is not None:
                    close = self.delim_map[brace]
                    self.analyze_block(brace, close, in_test=in_test)
                    i = close + 1
                    continue

            if tok.kind == "IDENT" and tok.text == "else" and (i + 1) in self.delim_map and self.tokens[i + 1].text == "{":
                close = self.delim_map[i + 1]
                self.analyze_block(i + 1, close, in_test=in_test)
                i = close + 1
                continue

            if tok.text == "(" and i in self.delim_map:
                close = self.delim_map[i]
                self.scan_nested_blocks(i + 1, close, in_test=in_test)
                i = close + 1
                continue

            if tok.text == "{" and i in self.delim_map:
                close = self.delim_map[i]
                prev_text = self.tokens[i - 1].text if i > start else ""
                if i == start or prev_text in ("|", "=>", "=", "unsafe", "async"):
                    self.analyze_block(i, close, in_test=in_test)
                i = close + 1
                continue

            i += 1

    def scan_match_arms(self, start: int, end: int, *, in_test: bool) -> None:
        i = start
        while i < end:
            if self.tokens[i].text == "=>" and (i + 1) in self.delim_map and self.tokens[i + 1].text == "{":
                close = self.delim_map[i + 1]
                self.analyze_block(i + 1, close, in_test=in_test)
                i = close + 1
                continue
            if self.tokens[i].text in ("(", "[", "{") and i in self.delim_map:
                i = self.delim_map[i] + 1
                continue
            i += 1

    def check_transition(self, prev: Statement, curr: Statement, *, in_test: bool) -> None:
        if prev.end_line >= curr.start_line:
            return

        anchor_line = self.find_anchor_line(prev.end_line, curr.start_line)
        if anchor_line > prev.end_line + 1:
            return

        prev_guard = self.is_guard(prev)
        curr_guard = self.is_guard(curr)

        if prev_guard and not curr_guard:
            self.violations.append(
                Violation(
                    path=self.path,
                    insert_before_line=anchor_line,
                    rule="guard-to-continuation",
                    message="expected a blank line between a guard and the following statement",
                )
            )
            return

        if self.is_multiline_control_flow(prev) and not (prev_guard and curr_guard):
            self.violations.append(
                Violation(
                    path=self.path,
                    insert_before_line=anchor_line,
                    rule="multiline-control-flow",
                    message="expected a blank line after a multi-line control-flow block",
                )
            )
            return

        if in_test and not self.is_assertion(prev) and self.is_assertion(curr):
            self.violations.append(
                Violation(
                    path=self.path,
                    insert_before_line=anchor_line,
                    rule="test-assertions",
                    message="expected a blank line before test assertions",
                )
            )

    def find_anchor_line(self, prev_end_line: int, curr_start_line: int) -> int:
        anchor = curr_start_line
        while anchor - 1 > prev_end_line:
            above = self.lines[anchor - 2].strip()
            if not above or not above.startswith(("//", "#[", "/*", "*")):
                break
            anchor -= 1
        return anchor

    def is_guard(self, stmt: Statement) -> bool:
        head = self.tokens[stmt.head_idx]

        if head.kind == "IDENT" and head.text == "let":
            saw_if = False
            i = stmt.head_idx + 1
            while i <= stmt.end_idx:
                tok = self.tokens[i]
                if tok.text in ("(", "[", "{") and i in self.delim_map:
                    i = self.delim_map[i] + 1
                    continue
                if tok.kind == "IDENT" and tok.text == "if":
                    saw_if = True
                elif tok.kind == "IDENT" and tok.text == "else" and not saw_if:
                    return True
                i += 1
            return False

        if head.kind != "IDENT" or head.text != "if":
            return False

        brace = self.find_next_brace(stmt.head_idx + 1, stmt.end_idx + 1)
        if brace is None:
            return False

        body_close = self.delim_map[brace]
        if body_close < stmt.end_idx and self.tokens[body_close + 1].text == "else":
            return False

        inner = self.split_statements(brace, body_close)
        if not inner:
            return False

        last_head = self.tokens[inner[-1].head_idx]
        return last_head.kind == "IDENT" and last_head.text in BLOCK_EXIT_KEYWORDS

    def is_multiline_control_flow(self, stmt: Statement) -> bool:
        if stmt.start_line >= stmt.end_line:
            return False

        head = self.tokens[stmt.head_idx]
        if head.kind == "LIFETIME" and stmt.head_idx + 2 <= stmt.end_idx:
            head = self.tokens[stmt.head_idx + 2]

        if head.kind == "IDENT" and head.text in CONTROL_FLOW_KEYWORDS:
            return True

        if head.kind == "IDENT" and head.text == "let":
            i = stmt.head_idx + 1
            while i <= stmt.end_idx:
                tok = self.tokens[i]
                if tok.text in ("(", "[", "{") and i in self.delim_map:
                    i = self.delim_map[i] + 1
                    continue
                if tok.kind == "PUNCT" and tok.text == "=":
                    return (
                        i + 1 <= stmt.end_idx
                        and self.tokens[i + 1].kind == "IDENT"
                        and self.tokens[i + 1].text in ("if", "match")
                    )
                i += 1

        return False

    def is_assertion(self, stmt: Statement) -> bool:
        head = self.tokens[stmt.head_idx]
        return (
            head.kind == "IDENT"
            and head.text in ASSERT_MACROS
            and stmt.head_idx + 1 <= stmt.end_idx
            and self.tokens[stmt.head_idx + 1].text == "!"
        )


def split_lf_lines(source: str) -> list[str]:
    parts = source.split("\n")
    if source.endswith("\n"):
        return [line + "\n" for line in parts[:-1]]
    return [line + "\n" for line in parts[:-1]] + [parts[-1]]


def apply_insertions(source: str, violations: list[Violation]) -> str:
    if not violations:
        return source

    lines = split_lf_lines(source)
    for line_no in sorted({item.insert_before_line for item in violations}, reverse=True):
        lines.insert(line_no - 1, "\n")

    return "".join(lines)


def collect_rust_files(targets: list[Path]) -> list[Path]:
    files: list[Path] = []
    for target in targets:
        if target.is_file() and target.suffix == ".rs":
            files.append(target)
        elif target.is_dir():
            for path in sorted(target.rglob("*.rs")):
                if any(part in ("target", ".git") for part in path.parts):
                    continue
                files.append(path)

    return sorted(set(files))


def main() -> int:
    parser = argparse.ArgumentParser(description="Check or enforce Rust semantic spacing.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="Fail if any boundary is missing a blank line.")
    mode.add_argument("--write", action="store_true", help="Insert missing blank lines in place.")
    parser.add_argument("paths", nargs="+", type=Path, help="Rust files or directories to inspect.")
    args = parser.parse_args()

    all_violations: list[Violation] = []

    for path in collect_rust_files(args.paths):
        source = path.read_text(encoding="utf-8")
        violations = Analyzer(path, source).run()
        if not violations:
            continue

        if args.write:
            path.write_text(apply_insertions(source, violations), encoding="utf-8")
        else:
            all_violations.extend(violations)

    if args.check and all_violations:
        for violation in all_violations:
            print(
                f"{violation.path}:{violation.insert_before_line}: [{violation.rule}] {violation.message}",
                file=sys.stderr,
            )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
