#!/usr/bin/env python3
"""dd2vm — Standalone Datadog-to-VictoriaMetrics AST Compiler & Non-Blocking Shadow Deterrent.

Zero external dependencies (Python 3.10+ standard library only). Copy this single file
anywhere and run it offline with zero SaaS credentials or vendor disclosure.

Capabilities:
  1. Brace-aware Lexer + Recursive-Descent AST Parser + MetricsQL Compiler:
     `compile_dd_query(query)` — compiles Datadog metric & monitor queries into
     VictoriaMetrics MetricsQL with ZERO silent drops (proprietary ML/log functions
     like `anomalies()`, `forecast()`, `outliers()`, `logs()` are explicitly flagged
     and quarantined).
  2. Bulk Datadog Monitor + Dashboard Translator:
     `translate_monitors_and_dashboards(...)` — emits `vmalert_rules.yml`,
     `grafana_dashboards.json`, and an honest coverage + red-flag audit report.
  3. Non-Blocking Shadow Stack Generator (`shadow-config`):
     Emits `vector.yaml`, 1-line `shadow_env.sh`, and `datadog_shadow.yaml` with
     MANDATORY `"is_reliable":false` + `buffer.when_full: drop_newest` production
     backpressure circuit breakers, verified programmatically before output.
  4. Offline CFO Renewal vs. BYOC Cutover Economics Calculator (`roi`).

License: MIT (see LICENSE)
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys
from typing import Any, Sequence

__version__ = "1.0.0"

NON_BLOCKING_MARKER = '"is_reliable":false'
DROP_NEWEST_MARKER = "when_full: drop_newest"

SPACE_AGGREGATORS = frozenset(
    {"avg", "sum", "min", "max", "count", "p50", "p75", "p90", "p95", "p99"}
)
PERCENTILE_MAP: dict[str, str] = {
    "p50": "0.50",
    "p75": "0.75",
    "p90": "0.90",
    "p95": "0.95",
    "p99": "0.99",
}
TIME_AGG_MAP: dict[str, str] = {
    "avg": "avg_over_time",
    "sum": "sum_over_time",
    "min": "min_over_time",
    "max": "max_over_time",
    "count": "count_over_time",
    "last": "last_over_time",
}
MONITOR_TIME_AGGS = frozenset({"avg", "sum", "min", "max", "last"})
CHANGE_MONITOR_AGGS = frozenset({"change", "pct_change"})

UNMAPPED_FUNCTIONS: dict[str, str] = {
    "anomalies": (
        "Datadog ML anomaly detection (basic/agile/robust seasonal bands) has no exact stateless "
        "MetricsQL equivalent; review base series or deploy VictoriaMetrics vmanomaly / static threshold."
    ),
    "forecast": (
        "Datadog seasonal/linear forecast bands cannot be losslessly compiled to stateless MetricsQL; "
        "review base series and calibrate predict_linear() or vmanomaly manually."
    ),
    "outliers": (
        "Datadog cross-series outlier clustering (DBSCAN/MAD/scaledDBSCAN) has no 1:1 MetricsQL operator; "
        "requires manual statistical threshold rule."
    ),
    "robust_trend": (
        "Datadog Theil-Sen robust_trend has no exact stateless MetricsQL equivalent; review base series manually."
    ),
    "trend_line": (
        "Datadog view-window OLS trend_line depends on interactive UI span; calibrate manually."
    ),
    "piecewise_constant": (
        "Datadog piecewise_constant interpolation has no direct 1:1 MetricsQL function; review manually."
    ),
    "autosmooth": (
        "Datadog autosmooth adaptive windowing has no deterministic stateless MetricsQL equivalent; "
        "replace with explicit smooth_exponential() or avg_over_time()."
    ),
    "top_offset": (
        "Datadog top_offset pagination cannot be losslessly mapped to MetricsQL; review topk() manually."
    ),
    "calendar_shift": (
        "Datadog DST/timezone-aware calendar_shift cannot be losslessly mapped to fixed MetricsQL offset."
    ),
    "ewma": (
        "Bare ewma() without span suffix is ambiguous; use ewma_3/ewma_5/ewma_10/ewma_20."
    ),
    "logs": (
        "Datadog log query targets VictoriaLogs LogsQL rather than VictoriaMetrics MetricsQL; "
        "migrate as a vmalert vlogs rule."
    ),
    "events": (
        "Datadog event stream query has no direct MetricsQL equivalent; migrate to VictoriaLogs LogsQL."
    ),
}

_DURATION_RE = re.compile(r"^(?:last_)?(\d+)(s|m|h|d|w|mo)$", re.IGNORECASE)
_EWMA_RE = re.compile(r"^ewma_(\d+)$", re.IGNORECASE)
_MEDIAN_RE = re.compile(r"^median_(\d+)$", re.IGNORECASE)


class DDQuerySyntaxError(ValueError):
    """Raised when a Datadog query cannot be lexed or parsed."""

    def __init__(self, message: str, pos: int = -1) -> None:
        self.pos = pos
        super().__init__(f"{message} (at pos {pos})" if pos >= 0 else message)


# ---------------------------------------------------------------------------
# 1. Brace-Aware Lexer
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    pos: int


_TWO_CHAR_OPS = {
    ">=": "GE",
    "<=": "LE",
    "==": "EQ",
    "!=": "NE",
}
_ONE_CHAR_OPS = {
    "+": "PLUS",
    "-": "MINUS",
    "*": "STAR",
    "/": "SLASH",
    "%": "PERCENT",
    ">": "GT",
    "<": "LT",
    "=": "ASSIGN",
    "(": "LPAREN",
    ")": "RPAREN",
    ",": "COMMA",
    ":": "COLON",
    ".": "DOT",
    "!": "BANG",
}
_SCOPE_STOP_CHARS = frozenset(" \t\r\n,{}()!\"'")


def tokenize(source: str) -> list[Token]:
    """Tokenize a Datadog metric/monitor query with brace-aware tag scope scanning."""
    tokens: list[Token] = []
    n = len(source)
    i = 0
    brace_depth = 0

    while i < n:
        ch = source[i]
        if ch.isspace():
            i += 1
            continue

        if ch in ("'", '"'):
            start = i
            quote = ch
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == "\\" and i + 1 < n:
                    buf.append(source[i + 1])
                    i += 2
                    continue
                if c == quote:
                    i += 1
                    closed = True
                    break
                buf.append(c)
                i += 1
            if not closed:
                raise DDQuerySyntaxError(f"Unterminated string literal starting with {quote}", start)
            tokens.append(Token("STRING", "".join(buf), start))
            continue

        if ch == "{":
            tokens.append(Token("LBRACE", "{", i))
            brace_depth += 1
            i += 1
            continue

        if ch == "}":
            if brace_depth <= 0:
                raise DDQuerySyntaxError("Unexpected closing brace '}'", i)
            tokens.append(Token("RBRACE", "}", i))
            brace_depth -= 1
            i += 1
            continue

        if brace_depth > 0:
            if ch == ",":
                tokens.append(Token("COMMA", ",", i))
                i += 1
                continue
            if ch == "(":
                tokens.append(Token("LPAREN", "(", i))
                i += 1
                continue
            if ch == ")":
                tokens.append(Token("RPAREN", ")", i))
                i += 1
                continue
            if ch == "!":
                tokens.append(Token("BANG", "!", i))
                i += 1
                continue

            start = i
            while i < n and source[i] not in _SCOPE_STOP_CHARS:
                i += 1
            raw = source[start:i]
            upper = raw.upper()
            if upper in ("AND", "OR", "NOT", "IN"):
                tokens.append(Token("SCOPE_KW", upper, start))
            else:
                tokens.append(Token("SCOPE_ATOM", raw, start))
            continue

        two = source[i : i + 2]
        if two in _TWO_CHAR_OPS:
            tokens.append(Token(_TWO_CHAR_OPS[two], two, i))
            i += 2
            continue

        if ch in _ONE_CHAR_OPS:
            tokens.append(Token(_ONE_CHAR_OPS[ch], ch, i))
            i += 1
            continue

        if ch == "$":
            start = i
            i += 1
            while i < n and (source[i].isalnum() or source[i] in ("_", ".")):
                i += 1
            if i == start + 1:
                raise DDQuerySyntaxError("Expected template variable name after '$'", start)
            tokens.append(Token("VAR", source[start:i], start))
            continue

        if ch.isdigit():
            start = i
            while i < n and source[i].isdigit():
                i += 1
            has_dot = False
            if i + 1 < n and source[i] == "." and source[i + 1].isdigit():
                has_dot = True
                i += 1
                while i < n and source[i].isdigit():
                    i += 1
            if i < n and source[i] in ("e", "E"):
                exp_i = i + 1
                if exp_i < n and source[exp_i] in ("+", "-"):
                    exp_i += 1
                if exp_i < n and source[exp_i].isdigit():
                    i = exp_i
                    while i < n and source[i].isdigit():
                        i += 1
                    tokens.append(Token("NUMBER", source[start:i], start))
                    continue
            if not has_dot and i < n and (source[i].isalpha() or source[i] == "_"):
                while i < n and (source[i].isalnum() or source[i] == "_"):
                    i += 1
                tokens.append(Token("IDENT", source[start:i], start))
                continue
            tokens.append(Token("NUMBER", source[start:i], start))
            continue

        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (source[i].isalnum() or source[i] == "_"):
                i += 1
            tokens.append(Token("IDENT", source[start:i], start))
            continue

        raise DDQuerySyntaxError(f"Unexpected character {ch!r}", i)

    if brace_depth != 0:
        raise DDQuerySyntaxError("Unclosed '{' in query", n)

    tokens.append(Token("EOF", "", n))
    return tokens


# ---------------------------------------------------------------------------
# 2. AST Node Definitions
# ---------------------------------------------------------------------------


class ASTNode:
    def to_dict(self) -> dict[str, Any]:
        raise NotImplementedError


@dataclass(frozen=True)
class NumberLit(ASTNode):
    value: float
    raw: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "NumberLit", "value": self.value, "raw": self.raw}


@dataclass(frozen=True)
class StringLit(ASTNode):
    value: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "StringLit", "value": self.value}


@dataclass(frozen=True)
class IdentNode(ASTNode):
    name: str

    def to_dict(self) -> dict[str, Any]:
        return {"type": "IdentNode", "name": self.name}


@dataclass(frozen=True)
class TagFilter(ASTNode):
    key: str
    op: str  # "=", "!=", "=~", "!~"
    value: str
    negated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "TagFilter",
            "key": self.key,
            "op": self.op,
            "value": self.value,
            "negated": self.negated,
        }


@dataclass(frozen=True)
class MethodCall(ASTNode):
    name: str
    args: tuple[ASTNode, ...]
    kwargs: tuple[tuple[str, ASTNode], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "MethodCall",
            "name": self.name,
            "args": [a.to_dict() for a in self.args],
            "kwargs": {k: v.to_dict() for k, v in self.kwargs},
        }


@dataclass(frozen=True)
class MetricSelector(ASTNode):
    space_agg: str | None
    metric: str
    filters: tuple[TagFilter, ...]
    group_by: tuple[str, ...]
    modifiers: tuple[MethodCall, ...] = ()
    scope_warnings: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "MetricSelector",
            "space_agg": self.space_agg,
            "metric": self.metric,
            "filters": [f.to_dict() for f in self.filters],
            "group_by": list(self.group_by),
            "modifiers": [m.to_dict() for m in self.modifiers],
        }


@dataclass(frozen=True)
class FuncCall(ASTNode):
    name: str
    args: tuple[ASTNode, ...]
    kwargs: tuple[tuple[str, ASTNode], ...]
    modifiers: tuple[MethodCall, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "FuncCall",
            "name": self.name,
            "args": [a.to_dict() for a in self.args],
            "kwargs": {k: v.to_dict() for k, v in self.kwargs},
            "modifiers": [m.to_dict() for m in self.modifiers],
        }


@dataclass(frozen=True)
class PostfixNode(ASTNode):
    expr: ASTNode
    modifiers: tuple[MethodCall, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "PostfixNode",
            "expr": self.expr.to_dict(),
            "modifiers": [m.to_dict() for m in self.modifiers],
        }


@dataclass(frozen=True)
class UnaryOp(ASTNode):
    op: str
    operand: ASTNode

    def to_dict(self) -> dict[str, Any]:
        return {"type": "UnaryOp", "op": self.op, "operand": self.operand.to_dict()}


@dataclass(frozen=True)
class BinaryOp(ASTNode):
    op: str
    left: ASTNode
    right: ASTNode

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "BinaryOp",
            "op": self.op,
            "left": self.left.to_dict(),
            "right": self.right.to_dict(),
        }


@dataclass(frozen=True)
class ComparisonOp(ASTNode):
    op: str
    left: ASTNode
    right: ASTNode

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "ComparisonOp",
            "op": self.op,
            "left": self.left.to_dict(),
            "right": self.right.to_dict(),
        }


@dataclass(frozen=True)
class MonitorQuery(ASTNode):
    time_agg: str
    window: str
    expr: ASTNode
    comparator: str | None = None
    threshold: float | None = None
    compare_shift: str | None = None
    is_pct_change: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "MonitorQuery",
            "time_agg": self.time_agg,
            "window": self.window,
            "expr": self.expr.to_dict(),
            "comparator": self.comparator,
            "threshold": self.threshold,
            "compare_shift": self.compare_shift,
            "is_pct_change": self.is_pct_change,
        }


# ---------------------------------------------------------------------------
# 3. Recursive-Descent Parser
# ---------------------------------------------------------------------------


def _normalize_duration(raw: str) -> str | None:
    m = _DURATION_RE.match(raw.strip())
    if not m:
        return None
    amount = int(m.group(1))
    unit = m.group(2).lower()
    if unit == "w":
        return f"{amount * 7}d"
    if unit == "mo":
        return f"{amount * 30}d"
    return f"{amount}{unit}"


_RE_META_CHARS = frozenset(".^$+()[]{}\\|")


def _regex_escape_literal(val: str) -> str:
    return "".join("\\" + ch if ch in _RE_META_CHARS or ch in ("*", "?") else ch for ch in val)


def _glob_to_regex(val: str) -> str:
    out: list[str] = []
    for ch in val:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        elif ch in _RE_META_CHARS:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def _sanitize_label_key(key: str) -> str:
    return key.strip().replace("-", "_")


def _parse_single_tag(raw: str, negated: bool) -> tuple[TagFilter | None, str | None]:
    raw = raw.strip()
    if raw == "*":
        return None, None
    if raw.startswith("$"):
        var_name = raw[1:].split(".", 1)[0]
        label = _sanitize_label_key(var_name)
        op = "!~" if negated else "=~"
        return TagFilter(label, op, f"${var_name}", negated=negated), None

    if ":" in raw:
        key, val = raw.split(":", 1)
        label = _sanitize_label_key(key)
        if not label:
            return None, f"Malformed tag selector {raw!r}: missing tag key."
        if val.startswith("$"):
            var_name = val[1:].split(".", 1)[0]
            op = "!~" if negated else "=~"
            return TagFilter(label, op, f"${var_name}", negated=negated), None
        if "*" in val or "?" in val:
            regex_val = _glob_to_regex(val)
            op = "!~" if negated else "=~"
            return TagFilter(label, op, regex_val, negated=negated), None
        op = "!=" if negated else "="
        return TagFilter(label, op, val, negated=negated), None

    label = _sanitize_label_key(raw)
    if negated:
        return TagFilter(label, "=", "", negated=True), None
    return TagFilter(label, "!=", "", negated=False), None


class DDQueryParser:
    """Recursive-descent parser for Datadog Metric & Monitor queries."""

    def __init__(self, tokens: Sequence[Token]) -> None:
        self.tokens = list(tokens)
        self.pos = 0

    def _cur(self) -> Token:
        return self.tokens[self.pos]

    def _peek(self, offset: int = 1) -> Token:
        idx = self.pos + offset
        if idx < len(self.tokens):
            return self.tokens[idx]
        return self.tokens[-1]

    def _advance(self) -> Token:
        tok = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def _expect(self, kind: str, msg: str | None = None) -> Token:
        tok = self._cur()
        if tok.kind != kind:
            detail = msg or f"Expected {kind}, got {tok.kind} ({tok.value!r})"
            raise DDQuerySyntaxError(detail, tok.pos)
        return self._advance()

    def parse(self) -> ASTNode:
        node = self._try_parse_monitor_query()
        if node is None:
            node = self._parse_comparison()
        if self._cur().kind != "EOF":
            tok = self._cur()
            raise DDQuerySyntaxError(f"Unexpected trailing token {tok.value!r}", tok.pos)
        return node

    def _try_parse_monitor_query(self) -> MonitorQuery | None:
        saved = self.pos
        cur = self._cur()
        if cur.kind != "IDENT":
            return None

        head = cur.value.lower()
        if head in MONITOR_TIME_AGGS and self._peek(1).kind == "LPAREN":
            try:
                self._advance()
                self._expect("LPAREN")
                win_tok = self._expect("IDENT")
                window = _normalize_duration(win_tok.value)
                if not window:
                    self.pos = saved
                    return None
                self._expect("RPAREN")
                if self._cur().kind != "COLON":
                    self.pos = saved
                    return None
                self._advance()
                inner = self._parse_comparison()
                comp: str | None = None
                threshold: float | None = None
                if isinstance(inner, ComparisonOp) and isinstance(inner.right, NumberLit):
                    comp = inner.op
                    threshold = inner.right.value
                    inner = inner.left
                elif (
                    isinstance(inner, ComparisonOp)
                    and isinstance(inner.right, UnaryOp)
                    and inner.right.op == "-"
                    and isinstance(inner.right.operand, NumberLit)
                ):
                    comp = inner.op
                    threshold = -inner.right.operand.value
                    inner = inner.left
                return MonitorQuery(
                    time_agg=head,
                    window=window,
                    expr=inner,
                    comparator=comp,
                    threshold=threshold,
                )
            except DDQuerySyntaxError:
                self.pos = saved
                return None

        if head in CHANGE_MONITOR_AGGS and self._peek(1).kind == "LPAREN":
            try:
                self._advance()
                self._expect("LPAREN")
                inner_agg_tok = self._expect("IDENT")
                inner_agg = inner_agg_tok.value.lower()
                if inner_agg not in MONITOR_TIME_AGGS:
                    self.pos = saved
                    return None
                self._expect("LPAREN")
                win_tok = self._expect("IDENT")
                window = _normalize_duration(win_tok.value)
                self._expect("RPAREN")
                self._expect("COMMA")
                shift_tok = self._expect("IDENT")
                shift = _normalize_duration(shift_tok.value)
                self._expect("RPAREN")
                if not window or not shift or self._cur().kind != "COLON":
                    self.pos = saved
                    return None
                self._advance()
                inner = self._parse_comparison()
                comp = None
                threshold = None
                if isinstance(inner, ComparisonOp) and isinstance(inner.right, NumberLit):
                    comp = inner.op
                    threshold = inner.right.value
                    inner = inner.left
                return MonitorQuery(
                    time_agg=inner_agg,
                    window=window,
                    expr=inner,
                    comparator=comp,
                    threshold=threshold,
                    compare_shift=shift,
                    is_pct_change=(head == "pct_change"),
                )
            except DDQuerySyntaxError:
                self.pos = saved
                return None

        return None

    def _parse_comparison(self) -> ASTNode:
        left = self._parse_additive()
        if self._cur().kind in ("GT", "GE", "LT", "LE", "EQ", "NE"):
            op_tok = self._advance()
            right = self._parse_additive()
            return ComparisonOp(op_tok.value, left, right)
        return left

    def _parse_additive(self) -> ASTNode:
        node = self._parse_multiplicative()
        while self._cur().kind in ("PLUS", "MINUS"):
            op_tok = self._advance()
            right = self._parse_multiplicative()
            node = BinaryOp(op_tok.value, node, right)
        return node

    def _parse_multiplicative(self) -> ASTNode:
        node = self._parse_unary()
        while self._cur().kind in ("STAR", "SLASH", "PERCENT"):
            op_tok = self._advance()
            right = self._parse_unary()
            node = BinaryOp(op_tok.value, node, right)
        return node

    def _parse_unary(self) -> ASTNode:
        if self._cur().kind in ("MINUS", "PLUS"):
            op_tok = self._advance()
            return UnaryOp(op_tok.value, self._parse_unary())
        return self._parse_postfix()

    def _parse_postfix(self) -> ASTNode:
        node = self._parse_primary()
        modifiers: list[MethodCall] = []
        while self._cur().kind == "DOT":
            self._advance()
            name_tok = self._expect("IDENT", "Expected modifier method name after '.'")
            self._expect("LPAREN", f"Expected '(' after modifier '.{name_tok.value}'")
            args, kwargs = self._parse_arg_list()
            self._expect("RPAREN", f"Expected ')' closing '.{name_tok.value}(...)'")
            modifiers.append(MethodCall(name_tok.value, tuple(args), tuple(kwargs)))

        if not modifiers:
            return node
        if isinstance(node, MetricSelector):
            group_by = node.group_by
            if not group_by and self._cur().kind == "IDENT" and self._cur().value.lower() == "by":
                self._advance()
                group_by = tuple(self._parse_group_by_block())
            return MetricSelector(
                space_agg=node.space_agg,
                metric=node.metric,
                filters=node.filters,
                group_by=group_by,
                modifiers=node.modifiers + tuple(modifiers),
                scope_warnings=node.scope_warnings,
            )
        if isinstance(node, FuncCall):
            return FuncCall(
                name=node.name,
                args=node.args,
                kwargs=node.kwargs,
                modifiers=node.modifiers + tuple(modifiers),
            )
        return PostfixNode(node, tuple(modifiers))

    def _looks_like_bare_metric_selector(self) -> bool:
        i = self.pos
        if self.tokens[i].kind != "IDENT":
            return False
        i += 1
        while i < len(self.tokens) and self.tokens[i].kind == "DOT":
            if i + 1 < len(self.tokens) and self.tokens[i + 1].kind in ("IDENT", "NUMBER"):
                i += 2
            else:
                return False
        return i < len(self.tokens) and self.tokens[i].kind == "LBRACE"

    def _parse_primary(self) -> ASTNode:
        tok = self._cur()
        if tok.kind == "NUMBER":
            self._advance()
            return NumberLit(float(tok.value), tok.value)
        if tok.kind == "STRING":
            self._advance()
            return StringLit(tok.value)
        if tok.kind == "VAR":
            self._advance()
            return IdentNode(tok.value)
        if tok.kind == "LPAREN":
            self._advance()
            expr = self._parse_comparison()
            self._expect("RPAREN", "Expected closing ')'")
            return expr
        if tok.kind == "IDENT":
            nxt = self._peek(1)
            if nxt.kind == "LPAREN":
                fn_tok = self._advance()
                self._expect("LPAREN")
                args, kwargs = self._parse_arg_list()
                self._expect("RPAREN", f"Expected ')' closing '{fn_tok.value}(...)'")
                return FuncCall(fn_tok.value, tuple(args), tuple(kwargs))
            if nxt.kind == "COLON":
                return self._parse_metric_selector(has_agg=True)
            if self._looks_like_bare_metric_selector():
                return self._parse_metric_selector(has_agg=False)
            self._advance()
            return IdentNode(tok.value)

        raise DDQuerySyntaxError(f"Unexpected token {tok.kind} ({tok.value!r})", tok.pos)

    def _parse_arg_list(self) -> tuple[list[ASTNode], list[tuple[str, ASTNode]]]:
        args: list[ASTNode] = []
        kwargs: list[tuple[str, ASTNode]] = []
        if self._cur().kind == "RPAREN":
            return args, kwargs
        while True:
            if self._cur().kind == "IDENT" and self._peek(1).kind == "ASSIGN":
                key_tok = self._advance()
                self._advance()
                val_node = self._parse_comparison()
                kwargs.append((key_tok.value, val_node))
            else:
                args.append(self._parse_comparison())
            if self._cur().kind == "COMMA":
                self._advance()
                continue
            break
        return args, kwargs

    def _parse_metric_name(self) -> str:
        first = self._expect("IDENT", "Expected metric name")
        parts = [first.value]
        while self._cur().kind == "DOT":
            if self._peek(1).kind in ("IDENT", "NUMBER"):
                self._advance()
                seg = self._advance()
                parts.append(seg.value)
            else:
                break
        return ".".join(parts)

    def _parse_metric_selector(self, *, has_agg: bool) -> MetricSelector:
        space_agg: str | None = None
        if has_agg:
            agg_tok = self._expect("IDENT")
            self._expect("COLON")
            space_agg = agg_tok.value.lower()

        metric = self._parse_metric_name()
        filters, scope_warnings = self._parse_scope_block()

        group_by: list[str] = []
        if self._cur().kind == "IDENT" and self._cur().value.lower() == "by":
            self._advance()
            group_by = self._parse_group_by_block()

        return MetricSelector(
            space_agg=space_agg,
            metric=metric,
            filters=tuple(filters),
            group_by=tuple(group_by),
            scope_warnings=tuple(scope_warnings),
        )

    def _parse_scope_block(self) -> tuple[list[TagFilter], list[str]]:
        self._expect("LBRACE", "Expected '{' starting tag scope")
        filters: list[TagFilter] = []
        warnings: list[str] = []

        if self._cur().kind == "RBRACE":
            self._advance()
            return filters, warnings

        pending_or = False
        while self._cur().kind != "RBRACE":
            if self._cur().kind in ("COMMA", "LPAREN", "RPAREN"):
                self._advance()
                pending_or = False
                continue
            if self._cur().kind == "SCOPE_KW":
                kw = self._cur().value
                if kw == "AND":
                    self._advance()
                    pending_or = False
                    continue
                if kw == "OR":
                    self._advance()
                    pending_or = True
                    continue

            negated = False
            if self._cur().kind == "BANG":
                self._advance()
                negated = True
            elif self._cur().kind == "SCOPE_KW" and self._cur().value == "NOT":
                self._advance()
                negated = True

            atom_tok = self._cur()
            if atom_tok.kind not in ("SCOPE_ATOM", "STRING"):
                raise DDQuerySyntaxError(
                    f"Expected tag filter inside '{{...}}', got {atom_tok.kind} ({atom_tok.value!r})",
                    atom_tok.pos,
                )
            self._advance()

            if (
                ":" not in atom_tok.value
                and self._cur().kind == "SCOPE_KW"
                and self._cur().value in ("IN", "NOT")
            ):
                in_negated = negated
                if self._cur().value == "NOT":
                    self._advance()
                    in_negated = not in_negated
                if self._cur().kind != "SCOPE_KW" or self._cur().value != "IN":
                    raise DDQuerySyntaxError("Expected 'IN' after 'NOT' in tag scope", self._cur().pos)
                self._advance()
                self._expect("LPAREN", "Expected '(' after IN in tag scope")
                vals: list[str] = []
                while self._cur().kind != "RPAREN":
                    if self._cur().kind == "COMMA":
                        self._advance()
                        continue
                    vtok = self._cur()
                    if vtok.kind not in ("SCOPE_ATOM", "STRING"):
                        raise DDQuerySyntaxError(
                            f"Expected value inside IN (...), got {vtok.value!r}",
                            vtok.pos,
                        )
                    self._advance()
                    vals.append(_glob_to_regex(vtok.value))
                self._expect("RPAREN", "Expected ')' closing IN (...)")
                key = _sanitize_label_key(atom_tok.value)
                op = "!~" if in_negated else "=~"
                filters.append(TagFilter(key, op, "|".join(vals), negated=in_negated))
                pending_or = False
                continue

            tf, warn = _parse_single_tag(atom_tok.value, negated)
            if warn:
                warnings.append(warn)
            if tf is not None:
                if pending_or and filters:
                    prev = filters[-1]
                    if prev.key == tf.key and prev.op in ("=", "=~") and tf.op in ("=", "=~"):
                        prev_re = prev.value if prev.op == "=~" else _regex_escape_literal(prev.value)
                        cur_re = tf.value if tf.op == "=~" else _regex_escape_literal(tf.value)
                        filters[-1] = TagFilter(prev.key, "=~", f"{prev_re}|{cur_re}", negated=False)
                    else:
                        warnings.append(
                            f"Cross-key boolean OR between {prev.key!r} and {tf.key!r} in scope cannot be "
                            "represented in a single PromQL/MetricsQL selector; review manually."
                        )
                        filters.append(tf)
                else:
                    filters.append(tf)
            pending_or = False

        self._expect("RBRACE", "Expected '}' closing tag scope")
        return filters, warnings

    def _parse_group_by_block(self) -> list[str]:
        self._expect("LBRACE", "Expected '{' after 'by'")
        tags: list[str] = []
        while self._cur().kind != "RBRACE":
            if self._cur().kind == "COMMA":
                self._advance()
                continue
            tok = self._cur()
            if tok.kind not in ("SCOPE_ATOM", "STRING"):
                raise DDQuerySyntaxError(
                    f"Expected group-by tag inside 'by {{...}}', got {tok.value!r}",
                    tok.pos,
                )
            self._advance()
            raw = tok.value.strip()
            if raw == "*":
                tags.append("*")
            elif raw.startswith("$"):
                tags.append(_sanitize_label_key(raw[1:].split(".", 1)[0]))
            else:
                tags.append(_sanitize_label_key(raw))
        self._expect("RBRACE", "Expected '}' closing 'by {...}'")
        return tags


# ---------------------------------------------------------------------------
# 4. AST -> VictoriaMetrics MetricsQL Compiler
# ---------------------------------------------------------------------------


def _fmt_number(val: float, raw: str | None = None) -> str:
    if raw is not None:
        return raw
    if val == int(val):
        return str(int(val))
    return f"{val:g}"


def _escape_label_val(val: str) -> str:
    return val.replace("\\", "\\\\").replace('"', '\\"')


def _expr_precedence(node: ASTNode) -> int:
    if isinstance(node, ComparisonOp):
        return 1
    if isinstance(node, BinaryOp):
        if node.op in ("+", "-"):
            return 2
        if node.op in ("*", "/", "%"):
            return 3
    if isinstance(node, UnaryOp):
        return 4
    return 5


class MetricsQLCompiler:
    """Compiles parsed Datadog AST nodes into VictoriaMetrics MetricsQL with lossless tracking."""

    def __init__(
        self,
        *,
        sanitize_metric_names: bool = False,
        default_window: str = "1m",
        var_bindings: dict[str, str] | None = None,
    ) -> None:
        self.sanitize_metric_names = sanitize_metric_names
        self.default_window = default_window
        self.var_bindings = dict(var_bindings or {})
        self.mapped: bool = True
        self.warnings: list[str] = []
        self.unmapped_functions: list[str] = []

    def _flag_unmapped(self, warning: str, func_name: str | None = None) -> None:
        self.mapped = False
        if warning not in self.warnings:
            self.warnings.append(warning)
        if func_name and func_name not in self.unmapped_functions:
            self.unmapped_functions.append(func_name)

    def compile(self, node: ASTNode) -> tuple[str, str, dict[str, Any] | None]:
        """Return (full_metricsql, value_metricsql, monitor_meta)."""
        if isinstance(node, MonitorQuery):
            return self._compile_monitor(node)
        val = self._emit(node)
        return val, val, None

    def _compile_monitor(self, node: MonitorQuery) -> tuple[str, str, dict[str, Any]]:
        inner = self._emit(node.expr)
        t_agg = TIME_AGG_MAP.get(node.time_agg)
        if not t_agg:
            self._flag_unmapped(
                f"UNMAPPED MONITOR AGGREGATOR '{node.time_agg}': unsupported timeframe aggregator.",
                node.time_agg,
            )
            val = inner
        else:
            current = f"{t_agg}(({inner})[{node.window}])"
            if node.compare_shift:
                prev = f"({current} offset {node.compare_shift})"
                if node.is_pct_change:
                    val = f"(({current} - {prev}) / {prev}) * 100"
                else:
                    val = f"({current} - {prev})"
            else:
                val = current

        if node.comparator is not None and node.threshold is not None:
            full = f"{val} {node.comparator} {_fmt_number(node.threshold)}"
        else:
            full = val

        meta = {
            "time_agg": node.time_agg,
            "window": node.window,
            "comparator": node.comparator,
            "threshold": node.threshold,
            "compare_shift": node.compare_shift,
            "is_pct_change": node.is_pct_change,
        }
        return full, val, meta

    def _emit(self, node: ASTNode) -> str:
        if isinstance(node, NumberLit):
            return _fmt_number(node.value, node.raw)
        if isinstance(node, StringLit):
            return f'"{_escape_label_val(node.value)}"'
        if isinstance(node, IdentNode):
            if node.name in self.var_bindings:
                bound = self.var_bindings[node.name]
                return f"({bound})" if bound else node.name
            return node.name
        if isinstance(node, UnaryOp):
            operand = self._emit(node.operand)
            if _expr_precedence(node.operand) < _expr_precedence(node):
                operand = f"({operand})"
            return f"{node.op}{operand}"
        if isinstance(node, BinaryOp):
            return self._emit_binary(node)
        if isinstance(node, ComparisonOp):
            left = self._emit(node.left)
            right = self._emit(node.right)
            return f"{left} {node.op} {right}"
        if isinstance(node, MetricSelector):
            return self._emit_selector(node)
        if isinstance(node, FuncCall):
            return self._emit_func(node)
        if isinstance(node, PostfixNode):
            base = self._emit(node.expr)
            return self._apply_post_modifiers(base, node.modifiers)
        raise DDQuerySyntaxError(f"Unsupported AST node: {type(node).__name__}")

    def _emit_binary(self, node: BinaryOp) -> str:
        my_prec = _expr_precedence(node)
        left_s = self._emit(node.left)
        right_s = self._emit(node.right)
        if _expr_precedence(node.left) < my_prec:
            left_s = f"({left_s})"
        right_prec = _expr_precedence(node.right)
        if right_prec < my_prec or (right_prec == my_prec and node.op in ("-", "/", "%")):
            right_s = f"({right_s})"
        return f"{left_s} {node.op} {right_s}"

    def _extract_str_or_ident(self, node: ASTNode) -> str | None:
        if isinstance(node, StringLit):
            return node.value
        if isinstance(node, IdentNode):
            return node.name
        return None

    def _extract_interval(self, node: ASTNode) -> str | None:
        if isinstance(node, NumberLit):
            sec = int(node.value)
            if sec <= 0:
                return None
            return f"{sec}s"
        if isinstance(node, StringLit):
            return _normalize_duration(node.value)
        if isinstance(node, IdentNode):
            return _normalize_duration(node.name)
        return None

    def _emit_selector(self, node: MetricSelector) -> str:
        for w in node.scope_warnings:
            self._flag_unmapped(f"SCOPE WARNING: {w}")

        metric_name = node.metric.replace(".", "_") if self.sanitize_metric_names else node.metric
        if node.filters:
            parts = [f'{f.key}{f.op}"{_escape_label_val(f.value)}"' for f in node.filters]
            selector = f"{metric_name}{{{','.join(parts)}}}"
        else:
            selector = metric_name

        rollup_agg: str | None = None
        rollup_window: str | None = None
        as_rate = False
        as_count = False
        post_mods: list[MethodCall] = []

        for mod in node.modifiers:
            mname = mod.name.lower()
            if mname == "rollup":
                if not mod.args:
                    self._flag_unmapped("UNMAPPED MODIFIER '.rollup()': missing aggregation argument.", "rollup")
                    continue
                agg_raw = self._extract_str_or_ident(mod.args[0])
                if not agg_raw or agg_raw.lower() not in TIME_AGG_MAP:
                    self._flag_unmapped(
                        f"UNMAPPED MODIFIER '.rollup({agg_raw!r})': unsupported rollup method.",
                        "rollup",
                    )
                    continue
                rollup_agg = agg_raw.lower()
                if len(mod.args) >= 2:
                    win = self._extract_interval(mod.args[1])
                    if not win:
                        self._flag_unmapped(
                            "UNMAPPED MODIFIER '.rollup(...)': invalid interval argument.",
                            "rollup",
                        )
                        continue
                    rollup_window = win
                else:
                    rollup_window = "60s"
            elif mname == "as_rate":
                as_rate = True
            elif mname == "as_count":
                as_count = True
            elif mname == "extrapolate":
                continue
            elif mname == "fill":
                post_mods.append(mod)
            else:
                self._flag_unmapped(
                    f"UNMAPPED MODIFIER '.{mod.name}()': no exact MetricsQL equivalent; review manually.",
                    mod.name,
                )

        # Datadog evaluates time aggregation BEFORE space aggregation
        window = rollup_window or self.default_window
        if as_rate:
            timed = f"rate({selector}[{window}])"
        elif as_count:
            timed = f"increase({selector}[{window}])"
        elif rollup_agg is not None:
            timed = f"{TIME_AGG_MAP[rollup_agg]}({selector}[{window}])"
        else:
            timed = selector

        agg = node.space_agg
        groups = [g for g in node.group_by if g != "*"]
        keep_all_tags = "*" in node.group_by

        if agg is None or keep_all_tags:
            spaced = timed
        elif agg in PERCENTILE_MAP:
            q = PERCENTILE_MAP[agg]
            if groups:
                spaced = f"quantile by ({', '.join(groups)}) ({q}, {timed})"
            else:
                spaced = f"quantile({q}, {timed})"
        elif agg in SPACE_AGGREGATORS:
            if groups:
                spaced = f"{agg} by ({', '.join(groups)}) ({timed})"
            else:
                spaced = f"{agg}({timed})"
        else:
            self._flag_unmapped(
                f"UNMAPPED SPACE AGGREGATOR '{agg}': unsupported Datadog space aggregator.",
                agg,
            )
            spaced = timed

        return self._apply_post_modifiers(spaced, post_mods)

    def _apply_post_modifiers(self, expr: str, modifiers: Sequence[MethodCall]) -> str:
        cur = expr
        for mod in modifiers:
            mname = mod.name.lower()
            if mname == "fill":
                if not mod.args:
                    continue
                arg = mod.args[0]
                if isinstance(arg, NumberLit):
                    cur = f"({cur} default {_fmt_number(arg.value, arg.raw)})"
                else:
                    mode = (self._extract_str_or_ident(arg) or "").lower()
                    if mode == "zero":
                        cur = f"({cur} default 0)"
                    elif mode == "null":
                        continue
                    elif mode == "linear":
                        cur = f"interpolate({cur})"
                    elif mode == "last":
                        cur = f"last_over_time(({cur})[5m])"
                    else:
                        self._flag_unmapped(
                            f"UNMAPPED MODIFIER '.fill({mode})': unsupported fill strategy.",
                            "fill",
                        )
            elif mname == "rollup":
                agg_raw = self._extract_str_or_ident(mod.args[0]) if mod.args else None
                win = self._extract_interval(mod.args[1]) if len(mod.args) >= 2 else "60s"
                if agg_raw and agg_raw.lower() in TIME_AGG_MAP and win:
                    cur = f"{TIME_AGG_MAP[agg_raw.lower()]}(({cur})[{win}])"
                else:
                    self._flag_unmapped("UNMAPPED MODIFIER '.rollup(...)': invalid arguments.", "rollup")
            elif mname == "as_rate":
                cur = f"rate(({cur})[{self.default_window}])"
            elif mname == "as_count":
                cur = f"increase(({cur})[{self.default_window}])"
            elif mname == "extrapolate":
                continue
            else:
                self._flag_unmapped(
                    f"UNMAPPED MODIFIER '.{mod.name}()': no exact MetricsQL equivalent; review manually.",
                    mod.name,
                )
        return cur

    def _emit_func(self, node: FuncCall) -> str:
        fn = node.name.lower()

        if fn in UNMAPPED_FUNCTIONS:
            self._flag_unmapped(f"UNMAPPED FUNCTION '{node.name}': {UNMAPPED_FUNCTIONS[fn]}", node.name)
            fallback = self._emit(node.args[0]) if node.args else ""
            return self._apply_post_modifiers(fallback, node.modifiers)

        ewma_m = _EWMA_RE.match(fn)
        if ewma_m:
            span = int(ewma_m.group(1))
            if span < 1 or not node.args:
                self._flag_unmapped(f"UNMAPPED FUNCTION '{node.name}': invalid EWMA span or arguments.", node.name)
                return self._emit(node.args[0]) if node.args else ""
            alpha = round(2.0 / (span + 1), 4)
            inner = self._emit(node.args[0])
            res = f"smooth_exponential({inner}, {alpha:g})"
            return self._apply_post_modifiers(res, node.modifiers)

        med_m = _MEDIAN_RE.match(fn)
        if med_m and node.args:
            span = int(med_m.group(1))
            inner = self._emit(node.args[0])
            res = f"median_over_time(({inner})[{span}m])"
            return self._apply_post_modifiers(res, node.modifiers)

        if fn == "moving_rollup" and len(node.args) >= 3:
            inner = self._emit(node.args[0])
            win = self._extract_interval(node.args[1])
            method = (self._extract_str_or_ident(node.args[2]) or "").lower()
            if win and method in TIME_AGG_MAP:
                res = f"{TIME_AGG_MAP[method]}(({inner})[{win}])"
                return self._apply_post_modifiers(res, node.modifiers)
            self._flag_unmapped(f"UNMAPPED FUNCTION '{node.name}': invalid moving_rollup arguments.", node.name)
            return inner

        if fn == "hour_before" and node.args:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])}) offset 1h", node.modifiers)
        if fn == "day_before" and node.args:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])}) offset 1d", node.modifiers)
        if fn == "week_before" and node.args:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])}) offset 7d", node.modifiers)
        if fn == "month_before" and node.args:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])}) offset 30d", node.modifiers)
        if fn == "timeshift" and len(node.args) >= 2:
            inner = self._emit(node.args[0])
            off = node.args[1]
            sec: int | None = None
            if isinstance(off, NumberLit):
                sec = int(off.value)
            elif isinstance(off, UnaryOp) and off.op == "-" and isinstance(off.operand, NumberLit):
                sec = -int(off.operand.value)
            if sec is None:
                self._flag_unmapped("UNMAPPED FUNCTION 'timeshift': non-numeric offset.", node.name)
                return inner
            vm_offset = f"{abs(sec)}s" if sec <= 0 else f"-{sec}s"
            return self._apply_post_modifiers(f"({inner}) offset {vm_offset}", node.modifiers)

        if fn == "top" and len(node.args) >= 2:
            inner = self._emit(node.args[0])
            k_str = self._emit(node.args[1])
            agg_raw = (self._extract_str_or_ident(node.args[2]) if len(node.args) >= 3 else "mean") or "mean"
            dir_raw = (self._extract_str_or_ident(node.args[3]) if len(node.args) >= 4 else "desc") or "desc"
            agg_map = {"mean": "avg", "avg": "avg", "max": "max", "min": "min", "last": "last", "sum": "sum"}
            vm_agg = agg_map.get(agg_raw.lower())
            prefix = "bottomk" if dir_raw.lower() == "asc" else "topk"
            if vm_agg:
                res = f"{prefix}_{vm_agg}({k_str}, {inner})"
                return self._apply_post_modifiers(res, node.modifiers)
            self._flag_unmapped(f"UNMAPPED FUNCTION 'top': unsupported ranking aggregator {agg_raw!r}.", node.name)
            return inner

        direct_1arg = {
            "abs": "abs",
            "log2": "log2",
            "log10": "log10",
            "ln": "ln",
            "sqrt": "sqrt",
            "cumsum": "running_sum",
            "integral": "integrate",
            "deriv": "deriv",
            "sum": "sum",
            "avg": "avg",
            "min": "min",
            "max": "max",
            "count": "count",
        }
        if fn in direct_1arg and len(node.args) == 1:
            res = f"{direct_1arg[fn]}({self._emit(node.args[0])})"
            return self._apply_post_modifiers(res, node.modifiers)

        if fn in ("dt", "diff") and len(node.args) == 1:
            return self._apply_post_modifiers(f"delta(({self._emit(node.args[0])})[{self.default_window}])", node.modifiers)
        if fn in ("rate", "per_second") and len(node.args) == 1:
            return self._apply_post_modifiers(f"rate(({self._emit(node.args[0])})[{self.default_window}])", node.modifiers)
        if fn == "per_minute" and len(node.args) == 1:
            return self._apply_post_modifiers(f"(rate(({self._emit(node.args[0])})[{self.default_window}]) * 60)", node.modifiers)
        if fn == "per_hour" and len(node.args) == 1:
            return self._apply_post_modifiers(f"(rate(({self._emit(node.args[0])})[{self.default_window}]) * 3600)", node.modifiers)
        if fn == "monotonic_diff" and len(node.args) == 1:
            return self._apply_post_modifiers(f"increase(({self._emit(node.args[0])})[{self.default_window}])", node.modifiers)
        if fn == "default_zero" and len(node.args) == 1:
            return self._apply_post_modifiers(f"({self._emit(node.args[0])} default 0)", node.modifiers)
        if fn == "exclude_null" and len(node.args) == 1:
            return self._apply_post_modifiers(self._emit(node.args[0]), node.modifiers)

        if fn in ("clamp_min", "clamp_max") and len(node.args) == 2:
            res = f"{fn}({self._emit(node.args[0])}, {self._emit(node.args[1])})"
            return self._apply_post_modifiers(res, node.modifiers)
        if fn == "cutoff_min" and len(node.args) == 2:
            res = f"({self._emit(node.args[0])} >= {self._emit(node.args[1])})"
            return self._apply_post_modifiers(res, node.modifiers)
        if fn == "cutoff_max" and len(node.args) == 2:
            res = f"({self._emit(node.args[0])} <= {self._emit(node.args[1])})"
            return self._apply_post_modifiers(res, node.modifiers)

        self._flag_unmapped(
            f"UNMAPPED FUNCTION '{node.name}': unrecognized Datadog function cannot be safely auto-compiled; "
            "requires manual MetricsQL review.",
            node.name,
        )
        fallback = self._emit(node.args[0]) if node.args else ""
        return self._apply_post_modifiers(fallback, node.modifiers)


def compile_dd_query(
    query: str,
    *,
    sanitize_metric_names: bool = False,
    default_window: str = "1m",
) -> dict[str, Any]:
    """Compile a Datadog metric or monitor query into VictoriaMetrics MetricsQL."""
    src = (query or "").strip()
    if not src:
        warn = "PARSE_ERROR: Empty Datadog query."
        return {
            "query": query,
            "metricsql": "",
            "expr_metricsql": "",
            "mapped": False,
            "warning": warn,
            "warnings": [warn],
            "unmapped_functions": [],
            "monitor_meta": None,
            "ast": None,
        }

    try:
        tokens = tokenize(src)
        ast_root = DDQueryParser(tokens).parse()
    except DDQuerySyntaxError as exc:
        warn = f"PARSE_ERROR: {exc}"
        return {
            "query": src,
            "metricsql": "",
            "expr_metricsql": "",
            "mapped": False,
            "warning": warn,
            "warnings": [warn],
            "unmapped_functions": [],
            "monitor_meta": None,
            "ast": None,
        }

    compiler = MetricsQLCompiler(
        sanitize_metric_names=sanitize_metric_names,
        default_window=default_window,
    )
    full_mql, expr_mql, mon_meta = compiler.compile(ast_root)
    return {
        "query": src,
        "metricsql": full_mql,
        "expr_metricsql": expr_mql,
        "mapped": compiler.mapped,
        "warning": " | ".join(compiler.warnings),
        "warnings": list(compiler.warnings),
        "unmapped_functions": list(compiler.unmapped_functions),
        "monitor_meta": mon_meta,
        "ast": ast_root.to_dict(),
    }


# ---------------------------------------------------------------------------
# 5. Bulk Monitor + Dashboard Translator (vmalert YAML + Grafana JSON)
# ---------------------------------------------------------------------------


def _load_json_arg(obj: Any) -> Any:
    if obj is None:
        return []
    if isinstance(obj, Path):
        return json.loads(obj.read_text(encoding="utf-8"))
    if isinstance(obj, str):
        stripped = obj.strip()
        if not stripped:
            return []
        if stripped.startswith(("{", "[")):
            return json.loads(stripped)
        p = Path(obj)
        if p.is_file():
            return json.loads(p.read_text(encoding="utf-8"))
        return json.loads(stripped)
    return obj


def _yaml_quote(value: str) -> str:
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r\n", "\\n")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _slugify_alert_name(monitor_id: Any, name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", name).strip("_")
    cleaned = cleaned[:64] if cleaned else "Monitor"
    prefix = f"DD_{monitor_id}_" if monitor_id not in (None, "") else "DD_"
    return f"{prefix}{cleaned}"


def _extract_monitor_labels(monitor: dict[str, Any]) -> dict[str, str]:
    labels: dict[str, str] = {
        "source": "datadog_migration",
        "dd2vm_mapped": "true",
    }
    if monitor.get("id") is not None:
        labels["dd_monitor_id"] = str(monitor["id"])
    tags = monitor.get("tags") or []
    severity = "warning"
    for raw_tag in tags:
        tag_s = str(raw_tag).strip()
        if ":" in tag_s:
            k, v = tag_s.split(":", 1)
            lk = re.sub(r"[^A-Za-z0-9_]", "_", k.strip())
            if lk and lk[0].isalpha():
                labels[lk] = v.strip()
                if lk == "severity":
                    severity = v.strip()
    if "severity" not in labels:
        labels["severity"] = severity
    return labels


def _render_vmalert_yaml(
    mapped_rules: Sequence[dict[str, Any]],
    unmapped_monitors: Sequence[dict[str, Any]],
) -> str:
    lines: list[str] = [
        f"# Generated by dd2vm v{__version__} (Standalone Datadog -> VictoriaMetrics AST Compiler)",
        "# Target: VictoriaMetrics vmalert (-rule=/etc/vmalert/rules/*.yml)",
        "groups:",
        "  - name: datadog_migrated_monitors",
        "    interval: 30s",
        "    rules:",
    ]
    if not mapped_rules:
        lines.append("      []")
    else:
        for rule in mapped_rules:
            lines.append(f"      - alert: {_yaml_quote(rule['alert'])}")
            lines.append(f"        expr: {_yaml_quote(rule['expr'])}")
            if rule.get("for"):
                lines.append(f"        for: {_yaml_quote(rule['for'])}")
            lines.append("        labels:")
            for lk, lv in sorted(rule["labels"].items()):
                lines.append(f"          {lk}: {_yaml_quote(str(lv))}")
            lines.append("        annotations:")
            for ak, av in sorted(rule["annotations"].items()):
                lines.append(f"          {ak}: {_yaml_quote(str(av))}")

    if unmapped_monitors:
        lines.append("")
        lines.append("# ===========================================================================")
        lines.append("# [RED FLAG] UNMAPPED DATADOG MONITORS — REQUIRES MANUAL REVIEW (NOT DROPPED)")
        lines.append("# ===========================================================================")
        for item in unmapped_monitors:
            lines.append(f"# Monitor ID   : {item.get('id', 'unknown')}")
            lines.append(f"# Monitor Name : {item.get('name', 'unnamed')}")
            lines.append(f"# Warning      : {item.get('warning', '')}")
            lines.append(f"# Unmapped Fn  : {', '.join(item.get('unmapped_functions', [])) or 'non-metric/syntax'}")
            lines.append(f"# Original DD  : {item.get('query', '')}")
            if item.get("metricsql"):
                lines.append(f"# Draft Base   : {item['metricsql']}")
            lines.append("# ---------------------------------------------------------------------------")

    return "\n".join(lines) + "\n"


def _compile_formula(
    formula: str,
    compiled_map: dict[str, str],
    *,
    sanitize_metric_names: bool = False,
) -> tuple[str, bool, list[str], list[str]]:
    ast_root = DDQueryParser(tokenize(formula)).parse()
    compiler = MetricsQLCompiler(
        sanitize_metric_names=sanitize_metric_names,
        var_bindings=compiled_map,
    )
    full_mql, _, _ = compiler.compile(ast_root)
    return full_mql, compiler.mapped, compiler.warnings, compiler.unmapped_functions


def _flatten_widgets(widgets: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    flat: list[dict[str, Any]] = []
    for w in widgets:
        defn = w.get("definition") or {}
        if defn.get("type") == "group" and isinstance(defn.get("widgets"), list):
            flat.extend(_flatten_widgets(defn["widgets"]))
        else:
            flat.append(w)
    return flat


_GRAFANA_PANEL_TYPE_MAP: dict[str, str] = {
    "timeseries": "timeseries",
    "query_value": "stat",
    "toplist": "bargauge",
    "heatmap": "heatmap",
    "distribution": "histogram",
    "treemap": "table",
    "query_table": "table",
    "note": "text",
    "change": "bargauge",
}


def translate_monitors_and_dashboards(
    monitors_json: Any,
    dashboards_json: Any = None,
    *,
    sanitize_metric_names: bool = False,
) -> dict[str, Any]:
    """Translate Datadog Monitors (+ optional Dashboards) into vmalert YAML, Grafana JSON & audit."""
    raw_monitors = _load_json_arg(monitors_json)
    if isinstance(raw_monitors, dict):
        monitors_list = raw_monitors.get("monitors") if "monitors" in raw_monitors else [raw_monitors]
    elif isinstance(raw_monitors, list):
        monitors_list = raw_monitors
    else:
        monitors_list = []

    raw_dashboards = _load_json_arg(dashboards_json)
    if isinstance(raw_dashboards, dict):
        dashboards_list = raw_dashboards.get("dashboards") if "dashboards" in raw_dashboards else [raw_dashboards]
    elif isinstance(raw_dashboards, list):
        dashboards_list = raw_dashboards
    else:
        dashboards_list = []

    monitor_results: list[dict[str, Any]] = []
    mapped_rules: list[dict[str, Any]] = []
    unmapped_monitors: list[dict[str, Any]] = []
    unmapped_items: list[dict[str, Any]] = []
    all_warnings: list[str] = []

    def _record_warning(w: str) -> None:
        if w and w not in all_warnings:
            all_warnings.append(w)

    for idx, mon in enumerate(monitors_list):
        mon_id = mon.get("id", idx + 1)
        mon_name = str(mon.get("name") or f"Monitor {mon_id}")
        mon_type = str(mon.get("type") or "metric alert").lower()
        mon_query = str(mon.get("query") or "")

        if mon_type not in ("metric alert", "query alert"):
            warn = (
                f"UNMAPPED MONITOR TYPE '{mon_type}' on monitor '{mon_name}': "
                "non-metric Datadog monitor requires VictoriaLogs LogsQL or manual migration."
            )
            compiled: dict[str, Any] = {
                "query": mon_query,
                "metricsql": "",
                "expr_metricsql": "",
                "mapped": False,
                "warning": warn,
                "warnings": [warn],
                "unmapped_functions": [mon_type],
                "monitor_meta": None,
                "ast": None,
            }
        else:
            compiled = compile_dd_query(mon_query, sanitize_metric_names=sanitize_metric_names)

        rec = {
            "id": mon_id,
            "name": mon_name,
            "type": mon_type,
            "query": mon_query,
            "metricsql": compiled["metricsql"],
            "mapped": compiled["mapped"],
            "warning": compiled["warning"],
            "warnings": compiled["warnings"],
            "unmapped_functions": compiled["unmapped_functions"],
        }
        monitor_results.append(rec)

        if compiled["mapped"]:
            meta = compiled.get("monitor_meta") or {}
            options = mon.get("options") or {}
            thresholds = options.get("thresholds") or {}
            annotations: dict[str, str] = {
                "summary": mon_name,
                "description": str(mon.get("message") or mon_name),
                "original_dd_query": mon_query,
            }
            if "warning" in thresholds and thresholds["warning"] is not None:
                annotations["dd_warning_threshold"] = str(thresholds["warning"])
            if options.get("notify_no_data"):
                annotations["dd_notify_no_data"] = "true"
            mapped_rules.append(
                {
                    "alert": _slugify_alert_name(mon_id, mon_name),
                    "expr": compiled["metricsql"],
                    "for": meta.get("window") or "5m",
                    "labels": _extract_monitor_labels(mon),
                    "annotations": annotations,
                }
            )
        else:
            unmapped_monitors.append(rec)
            unmapped_items.append(
                {
                    "kind": "monitor",
                    "id": mon_id,
                    "name": mon_name,
                    "query": mon_query,
                    "warning": compiled["warning"],
                    "unmapped_functions": compiled["unmapped_functions"],
                }
            )
            for w in compiled["warnings"]:
                _record_warning(f"[Monitor {mon_id}: {mon_name}] {w}")

    vmalert_yaml = _render_vmalert_yaml(mapped_rules, unmapped_monitors)

    grafana_dashboards: list[dict[str, Any]] = []
    dashboard_results: list[dict[str, Any]] = []
    total_dash_queries = 0
    mapped_dash_queries = 0

    for d_idx, dash in enumerate(dashboards_list):
        d_title = str(dash.get("title") or f"Datadog Dashboard {d_idx + 1}")
        d_id = str(dash.get("id") or f"dd-dash-{d_idx + 1}")
        uid = re.sub(r"[^a-zA-Z0-9_-]", "-", d_id).lower()[:40]

        templating_list: list[dict[str, Any]] = []
        for tv in dash.get("template_variables") or []:
            tv_name = str(tv.get("name") or "").strip()
            if not tv_name:
                continue
            prefix = _sanitize_label_key(str(tv.get("prefix") or tv_name))
            default_val = str(tv.get("default") or "*")
            templating_list.append(
                {
                    "name": tv_name,
                    "type": "query",
                    "datasource": {"type": "prometheus", "uid": "${DS_VICTORIAMETRICS}"},
                    "query": f"label_values({prefix})",
                    "current": {"text": default_val, "value": default_val},
                    "includeAll": True,
                    "multi": True,
                }
            )

        panels: list[dict[str, Any]] = []
        dash_query_records: list[dict[str, Any]] = []
        widgets = _flatten_widgets(dash.get("widgets") or [])

        panel_id = 1
        for w in widgets:
            defn = w.get("definition") or {}
            w_type = str(defn.get("type") or "timeseries").lower()
            w_title = str(defn.get("title") or f"Panel {panel_id}")
            g_type = _GRAFANA_PANEL_TYPE_MAP.get(w_type, "timeseries")

            if w_type == "note":
                panels.append(
                    {
                        "id": panel_id,
                        "type": "text",
                        "title": w_title,
                        "gridPos": {"x": ((panel_id - 1) % 2) * 12, "y": ((panel_id - 1) // 2) * 8, "w": 12, "h": 4},
                        "options": {"mode": "markdown", "content": str(defn.get("content") or "")},
                    }
                )
                panel_id += 1
                continue

            requests = defn.get("requests") or []
            if isinstance(requests, dict):
                requests = [requests]

            targets: list[dict[str, Any]] = []
            panel_warnings: list[str] = []
            ref_ord = ord("A")

            for req in requests:
                if isinstance(req.get("queries"), list) and req["queries"]:
                    sub_compiled: dict[str, str] = {}
                    sub_mapped = True
                    sub_warnings: list[str] = []
                    sub_unmapped_fns: list[str] = []
                    raw_sub_queries: list[str] = []

                    for qobj in req["queries"]:
                        qname = str(qobj.get("name") or f"q{len(sub_compiled) + 1}")
                        ds = str(qobj.get("data_source") or "metrics").lower()
                        qstr = str(qobj.get("query") or "")
                        raw_sub_queries.append(f"{qname}={qstr}")
                        if ds != "metrics":
                            sub_mapped = False
                            sub_unmapped_fns.append(f"data_source:{ds}")
                            sub_warnings.append(
                                f"UNMAPPED DATA SOURCE '{ds}' in widget '{w_title}': "
                                "requires VictoriaLogs or non-metric Grafana datasource."
                            )
                            sub_compiled[qname] = ""
                        else:
                            c = compile_dd_query(qstr, sanitize_metric_names=sanitize_metric_names)
                            sub_compiled[qname] = c["expr_metricsql"] or c["metricsql"]
                            if not c["mapped"]:
                                sub_mapped = False
                                sub_warnings.extend(c["warnings"])
                                sub_unmapped_fns.extend(c["unmapped_functions"])

                    formulas = req.get("formulas") or [{"formula": qobj.get("name", "query1")} for qobj in req["queries"]]
                    for fobj in formulas:
                        total_dash_queries += 1
                        formula_str = str(fobj.get("formula") or "").strip()
                        f_mapped = sub_mapped
                        f_warnings = list(sub_warnings)
                        f_unmapped_fns = list(sub_unmapped_fns)
                        try:
                            if formula_str:
                                expr, fm_ok, fm_warns, fm_fns = _compile_formula(
                                    formula_str,
                                    sub_compiled,
                                    sanitize_metric_names=sanitize_metric_names,
                                )
                                if not fm_ok:
                                    f_mapped = False
                                    f_warnings.extend(fm_warns)
                                    f_unmapped_fns.extend(fm_fns)
                            else:
                                expr = ""
                        except DDQuerySyntaxError as exc:
                            f_mapped = False
                            f_warnings.append(f"PARSE_ERROR in formula {formula_str!r}: {exc}")
                            expr = ""

                        w_joined = " | ".join(dict.fromkeys(f_warnings))
                        if f_mapped:
                            mapped_dash_queries += 1
                        else:
                            panel_warnings.append(w_joined)
                            unmapped_items.append(
                                {
                                    "kind": "dashboard_widget",
                                    "dashboard": d_title,
                                    "name": w_title,
                                    "query": f"{formula_str} [{'; '.join(raw_sub_queries)}]",
                                    "warning": w_joined,
                                    "unmapped_functions": list(dict.fromkeys(f_unmapped_fns)),
                                }
                            )
                            _record_warning(f"[Dashboard '{d_title}' / '{w_title}'] {w_joined}")

                        dash_query_records.append(
                            {
                                "widget": w_title,
                                "query": f"{formula_str} [{'; '.join(raw_sub_queries)}]",
                                "metricsql": expr,
                                "mapped": f_mapped,
                                "warning": w_joined,
                                "unmapped_functions": list(dict.fromkeys(f_unmapped_fns)),
                            }
                        )
                        targets.append(
                            {
                                "refId": chr(min(ref_ord, ord("Z"))),
                                "expr": expr,
                                "dd2vm_mapped": f_mapped,
                                **({"dd2vm_warning": w_joined} if w_joined else {}),
                            }
                        )
                        ref_ord += 1
                    continue

                qstr = req.get("q")
                if qstr is None:
                    non_metric_key = next((k for k in ("log_query", "apm_query", "rum_query", "process_query") if k in req), None)
                    if non_metric_key:
                        total_dash_queries += 1
                        warn = (
                            f"UNMAPPED WIDGET QUERY '{non_metric_key}' in widget '{w_title}': "
                            "non-metric Datadog query requires VictoriaLogs or manual Grafana datasource mapping."
                        )
                        panel_warnings.append(warn)
                        unmapped_items.append(
                            {
                                "kind": "dashboard_widget",
                                "dashboard": d_title,
                                "name": w_title,
                                "query": json.dumps(req[non_metric_key], sort_keys=True),
                                "warning": warn,
                                "unmapped_functions": [non_metric_key],
                            }
                        )
                        _record_warning(f"[Dashboard '{d_title}' / '{w_title}'] {warn}")
                        dash_query_records.append(
                            {
                                "widget": w_title,
                                "query": non_metric_key,
                                "metricsql": "",
                                "mapped": False,
                                "warning": warn,
                                "unmapped_functions": [non_metric_key],
                            }
                        )
                    continue

                total_dash_queries += 1
                c = compile_dd_query(str(qstr), sanitize_metric_names=sanitize_metric_names)
                if c["mapped"]:
                    mapped_dash_queries += 1
                else:
                    panel_warnings.append(c["warning"])
                    unmapped_items.append(
                        {
                            "kind": "dashboard_widget",
                            "dashboard": d_title,
                            "name": w_title,
                            "query": str(qstr),
                            "warning": c["warning"],
                            "unmapped_functions": c["unmapped_functions"],
                        }
                    )
                    for w_msg in c["warnings"]:
                        _record_warning(f"[Dashboard '{d_title}' / '{w_title}'] {w_msg}")

                dash_query_records.append(
                    {
                        "widget": w_title,
                        "query": str(qstr),
                        "metricsql": c["metricsql"],
                        "mapped": c["mapped"],
                        "warning": c["warning"],
                        "unmapped_functions": c["unmapped_functions"],
                    }
                )
                targets.append(
                    {
                        "refId": chr(min(ref_ord, ord("Z"))),
                        "expr": c["metricsql"],
                        "dd2vm_mapped": c["mapped"],
                        **({"dd2vm_warning": c["warning"]} if c["warning"] else {}),
                    }
                )
                ref_ord += 1

            panel_desc = ""
            if panel_warnings:
                panel_desc = "[RED FLAG - UNMAPPED DD QUERY]: " + " | ".join(dict.fromkeys(panel_warnings))

            panels.append(
                {
                    "id": panel_id,
                    "type": g_type,
                    "title": w_title,
                    "description": panel_desc,
                    "datasource": {"type": "prometheus", "uid": "${DS_VICTORIAMETRICS}"},
                    "gridPos": {"x": ((panel_id - 1) % 2) * 12, "y": ((panel_id - 1) // 2) * 8, "w": 12, "h": 8},
                    "targets": targets,
                }
            )
            panel_id += 1

        grafana_dashboards.append(
            {
                "uid": uid,
                "title": d_title,
                "description": str(dash.get("description") or f"Migrated from Datadog via dd2vm v{__version__}"),
                "tags": ["datadog-migrated", "victoriametrics", "byoc-shadow"],
                "timezone": "browser",
                "schemaVersion": 39,
                "version": 1,
                "templating": {"list": templating_list},
                "panels": panels,
            }
        )
        dashboard_results.append(
            {
                "id": d_id,
                "title": d_title,
                "queries": dash_query_records,
                "mapped_count": sum(1 for q in dash_query_records if q["mapped"]),
                "unmapped_count": sum(1 for q in dash_query_records if not q["mapped"]),
            }
        )

    total_monitors = len(monitor_results)
    mapped_monitors = len(mapped_rules)
    unmapped_monitor_cnt = len(unmapped_monitors)
    unmapped_dash_queries = total_dash_queries - mapped_dash_queries
    total_queries = total_monitors + total_dash_queries
    mapped_queries = mapped_monitors + mapped_dash_queries
    unmapped_queries = total_queries - mapped_queries

    def _pct(num: int, den: int) -> float:
        return round((num / den) * 100.0, 2) if den > 0 else 100.0

    coverage = {
        "total_queries": total_queries,
        "mapped_queries": mapped_queries,
        "unmapped_queries": unmapped_queries,
        "coverage_pct": _pct(mapped_queries, total_queries),
        "total_monitors": total_monitors,
        "mapped_monitors": mapped_monitors,
        "unmapped_monitors": unmapped_monitor_cnt,
        "monitor_coverage_pct": _pct(mapped_monitors, total_monitors),
        "total_dashboards": len(dashboards_list),
        "total_dashboard_queries": total_dash_queries,
        "mapped_dashboard_queries": mapped_dash_queries,
        "unmapped_dashboard_queries": unmapped_dash_queries,
        "dashboard_coverage_pct": _pct(mapped_dash_queries, total_dash_queries),
    }

    return {
        "vmalert_yaml": vmalert_yaml,
        "grafana_dashboards": grafana_dashboards,
        "coverage": coverage,
        "monitors": monitor_results,
        "dashboards": dashboard_results,
        "unmapped_items": unmapped_items,
        "warnings": all_warnings,
    }


# ---------------------------------------------------------------------------
# 6. Non-Blocking Vector + Datadog Agent Shadow Config Generator & Safety Gate
# ---------------------------------------------------------------------------


def generate_shadow_vector_yaml(
    *,
    vpc_host: str = "10.0.10.50",
    logs_port: int = 10518,
    metrics_port: int = 8282,
    api_key: str = "shadow-deterrent-vpc-only",
    victorialogs_url: str = "http://victorialogs:9428",
    victoriametrics_url: str = "http://victoriametrics:8428",
) -> str:
    """Generate a non-blocking Vector router config with mandatory drop_newest backpressure guard."""
    vl_uri = f"{victorialogs_url.rstrip('/')}/insert/datadog/api/v2/logs"
    vm_uri = f"{victoriametrics_url.rstrip('/')}/datadog/api/v1/series"
    logs_endpoint_json = json.dumps(
        [
            {
                "api_key": api_key,
                "host": vpc_host,
                "port": int(logs_port),
                "use_ssl": False,
                "is_reliable": False,
            }
        ],
        separators=(",", ":"),
    )

    return f"""# Vector BYOC Shadow Router — Generated by dd2vm v{__version__}
#
# MANDATORY PRODUCTION SAFETY CONTRACT (ZERO BACKPRESSURE):
#   1. Upstream Datadog Agents MUST attach with `"is_reliable":false` so shadow VPC
#      congestion or downtime NEVER stalls primary Datadog production log intake:
#      DD_LOGS_CONFIG_ADDITIONAL_ENDPOINTS='{logs_endpoint_json}'
#   2. Both sinks below enforce `buffer.when_full: drop_newest`, `acknowledgements.enabled: false`,
#      and short HTTP timeouts (`timeout_secs: 5`, `retry_attempts: 1`) so Vector sheds shadow
#      overflow immediately rather than backpressuring production agents.

api:
  enabled: true
  address: 0.0.0.0:8686

sources:
  datadog_logs:
    type: datadog_agent
    address: 0.0.0.0:{int(logs_port)}
    multiple_outputs: false
    store_api_key: false
    acknowledgements:
      enabled: false

  datadog_metrics:
    type: datadog_agent
    address: 0.0.0.0:{int(metrics_port)}
    multiple_outputs: false
    store_api_key: false
    acknowledgements:
      enabled: false

transforms:
  dd_logs_normalize:
    type: remap
    inputs:
      - datadog_logs
    source: |
      .shadow_ingested = true
      .shadow_non_blocking_contract = s'{{"is_reliable":false}}'
      if !exists(.ddsource) {{ .ddsource = "vector-shadow" }}

  dd_metrics_to_v1_series:
    type: metric_to_log
    inputs:
      - datadog_metrics
    metric_tag_values: single

  dd_metrics_pack_series:
    type: remap
    inputs:
      - dd_metrics_to_v1_series
    source: |
      ts = to_unix_timestamp(parse_timestamp!(.timestamp, "%+")) ?? to_unix_timestamp(now())
      val = 0.0
      metric_type = "gauge"
      if exists(.gauge.value) {{
        val = to_float!(.gauge.value)
        metric_type = "gauge"
      }} else if exists(.counter.value) {{
        val = to_float!(.counter.value)
        metric_type = "count"
      }}
      tag_list = []
      if is_object(.tags) {{
        for_each(object!(.tags)) -> |k, v| {{
          tag_list = push(tag_list, join!([k, to_string!(v)], ":"))
        }}
      }}
      . = {{
        "series": [
          {{
            "metric": string!(.name),
            "points": [[ts, val]],
            "type": metric_type,
            "tags": tag_list
          }}
        ]
      }}

sinks:
  victorialogs_datadog:
    type: http
    inputs:
      - dd_logs_normalize
    uri: "{vl_uri}"
    method: post
    compression: gzip
    encoding:
      codec: json
    request:
      timeout_secs: 5
      retry_attempts: 1
      headers:
        Content-Type: "application/json"
        DD-API-KEY: "{api_key}"
    batch:
      max_bytes: 1048576
      timeout_secs: 2
    buffer:
      type: memory
      max_events: 10000
      when_full: drop_newest

  victoriametrics_datadog:
    type: http
    inputs:
      - dd_metrics_pack_series
    uri: "{vm_uri}"
    method: post
    compression: gzip
    encoding:
      codec: json
    framing:
      method: newline_delimited
    request:
      timeout_secs: 5
      retry_attempts: 1
      headers:
        Content-Type: "application/json"
        DD-API-KEY: "{api_key}"
    batch:
      max_events: 1
      timeout_secs: 2
    buffer:
      type: memory
      max_events: 10000
      when_full: drop_newest
"""


def generate_shadow_agent_snippets(
    *,
    vpc_host: str = "10.0.10.50",
    logs_port: int = 10518,
    metrics_port: int = 8282,
    api_key: str = "shadow-deterrent-vpc-only",
) -> dict[str, str]:
    """Generate 1-line env export and datadog.yaml dual-ship config enforcing `"is_reliable":false`."""
    logs_payload = json.dumps(
        [
            {
                "api_key": api_key,
                "host": vpc_host,
                "port": int(logs_port),
                "use_ssl": False,
                "is_reliable": False,
            }
        ],
        separators=(",", ":"),
    )
    metrics_payload = json.dumps(
        {f"http://{vpc_host}:{int(metrics_port)}": [api_key]},
        separators=(",", ":"),
    )
    oneline = (
        f"export DD_LOGS_CONFIG_ADDITIONAL_ENDPOINTS='{logs_payload}' "
        f"DD_ADDITIONAL_ENDPOINTS='{metrics_payload}'"
    )
    datadog_yaml = (
        "# Drop into /etc/datadog-agent/datadog.yaml (non-blocking shadow dual-ship)\n"
        "# MANDATORY SAFETY GATE: is_reliable: false guarantees zero production backpressure.\n"
        "logs_config:\n"
        "  additional_endpoints:\n"
        f'    - api_key: "{api_key}"\n'
        f'      host: "{vpc_host}"\n'
        f"      port: {int(logs_port)}\n"
        "      use_ssl: false\n"
        "      is_reliable: false\n"
        "additional_endpoints:\n"
        f'  "http://{vpc_host}:{int(metrics_port)}":\n'
        f'    - "{api_key}"\n'
    )
    return {
        "oneline_env": oneline,
        "datadog_yaml": datadog_yaml,
    }


def verify_shadow_safety_gate(vector_yaml: str, oneline_env: str, datadog_yaml: str = "") -> dict[str, Any]:
    """Programmatically verify all non-blocking backpressure safety gates before emission."""
    checks = {
        "env_has_is_reliable_false": NON_BLOCKING_MARKER in oneline_env,
        "vector_has_is_reliable_false": NON_BLOCKING_MARKER in vector_yaml,
        "vector_has_drop_newest_on_both_sinks": vector_yaml.count(DROP_NEWEST_MARKER) >= 2,
        "vector_disables_acknowledgements": vector_yaml.count("enabled: false") >= 2,
        "vector_routes_victorialogs_dd_v2": "/insert/datadog/api/v2/logs" in vector_yaml,
        "vector_routes_victoriametrics_dd_v1": "/datadog/api/v1/series" in vector_yaml,
        "datadog_yaml_has_is_reliable_false": (not datadog_yaml) or ("is_reliable: false" in datadog_yaml),
    }
    return {"passed": all(checks.values()), "checks": checks}


def build_shadow_bundle(
    *,
    vpc_host: str = "10.0.10.50",
    logs_port: int = 10518,
    metrics_port: int = 8282,
    api_key: str = "shadow-deterrent-vpc-only",
    victorialogs_url: str = "http://victorialogs:9428",
    victoriametrics_url: str = "http://victoriametrics:8428",
) -> dict[str, Any]:
    """Build and safety-verify the complete non-blocking shadow config bundle."""
    vector_yaml = generate_shadow_vector_yaml(
        vpc_host=vpc_host,
        logs_port=logs_port,
        metrics_port=metrics_port,
        api_key=api_key,
        victorialogs_url=victorialogs_url,
        victoriametrics_url=victoriametrics_url,
    )
    snippets = generate_shadow_agent_snippets(
        vpc_host=vpc_host,
        logs_port=logs_port,
        metrics_port=metrics_port,
        api_key=api_key,
    )
    gate = verify_shadow_safety_gate(vector_yaml, snippets["oneline_env"], snippets["datadog_yaml"])
    if not gate["passed"]:
        raise RuntimeError(f"Shadow safety gate failed: {gate['checks']}")
    return {
        "vpc_host": vpc_host,
        "logs_port": int(logs_port),
        "metrics_port": int(metrics_port),
        "vector_yaml": vector_yaml,
        "oneline_env": snippets["oneline_env"],
        "datadog_yaml": snippets["datadog_yaml"],
        "safety_gate": gate,
    }


def compute_walkaway_economics(annual_dd_usd: float, logs_metrics_share: float = 0.80) -> dict[str, Any]:
    """Offline CFO renewal hardball (45-50% cut) vs. BYOC cutover (85% L+M cut) math."""
    if annual_dd_usd <= 0:
        raise ValueError("annual_dd_usd must be positive")
    if logs_metrics_share < 0 or logs_metrics_share > 100:
        raise ValueError("logs_metrics_share must be in [0, 1] or (1, 100]")
    share = logs_metrics_share / 100.0 if logs_metrics_share > 1.0 else float(logs_metrics_share)

    addressable = round(annual_dd_usd * share, 2)
    residual = round(annual_dd_usd - addressable, 2)
    renew_save_low = round(annual_dd_usd * 0.45, 2)
    renew_save_high = round(annual_dd_usd * 0.50, 2)
    byoc_infra = round(addressable * 0.15, 2)
    byoc_savings = round(addressable * 0.85, 2)
    byoc_total = round(byoc_infra + residual, 2)

    return {
        "annual_dd_usd": annual_dd_usd,
        "logs_metrics_share": round(share, 4),
        "addressable_logs_metrics_usd": addressable,
        "option_a_renewal_savings_45_50_usd": [renew_save_low, renew_save_high],
        "option_b_byoc_annual_savings_usd": byoc_savings,
        "option_b_post_cutover_total_usd": byoc_total,
        "option_b_blended_cut_pct": round((byoc_savings / annual_dd_usd) * 100.0, 1),
    }


# ---------------------------------------------------------------------------
# 7. CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dd2vm",
        description="Standalone Datadog -> VictoriaMetrics AST Compiler & Non-Blocking Shadow Deterrent CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_comp = sub.add_parser("compile", help="Compile a single Datadog metric or monitor query to MetricsQL")
    p_comp.add_argument("query", help="Datadog query string")
    p_comp.add_argument("--sanitize-names", action="store_true", help="Convert dots in metric names to underscores")
    p_comp.add_argument("--window", default="1m", help="Default lookback window for .as_rate()/.as_count() (default: 1m)")

    p_tr = sub.add_parser("translate", help="Translate Datadog Monitors (+ optional Dashboards) JSON")
    p_tr.add_argument("--monitors", required=True, help="Path to Datadog monitors JSON export")
    p_tr.add_argument("--dashboards", default=None, help="Optional path to Datadog dashboards JSON export")
    p_tr.add_argument("--out-dir", default=None, help="Directory to write vmalert_rules.yml & reports (optional)")
    p_tr.add_argument("--sanitize-names", action="store_true", help="Convert dots in metric names to underscores")
    p_tr.add_argument("--print-yaml", action="store_true", help="Print compiled vmalert_rules.yml to stdout")

    p_sh = sub.add_parser(
        "shadow-config",
        help="Generate non-blocking Vector YAML + 1-line Datadog Agent dual-ship config (enforces is_reliable:false)",
    )
    p_sh.add_argument("--vpc-host", default="10.0.10.50", help="Private VPC IP/hostname of the shadow Vector node")
    p_sh.add_argument("--logs-port", type=int, default=10518, help="Vector datadog_logs port (default: 10518)")
    p_sh.add_argument("--metrics-port", type=int, default=8282, help="Vector datadog_metrics port (default: 8282)")
    p_sh.add_argument("--api-key", default="shadow-deterrent-vpc-only", help="Dummy local shadow API key")
    p_sh.add_argument("--victorialogs-url", default="http://victorialogs:9428")
    p_sh.add_argument("--victoriametrics-url", default="http://victoriametrics:8428")
    p_sh.add_argument("--out-dir", default=None, help="Write vector.yaml, shadow_env.sh, and datadog_shadow.yaml")

    p_roi = sub.add_parser("roi", help="Offline CFO renewal hardball vs. BYOC cutover economics math")
    p_roi.add_argument("--annual-dd-usd", type=float, required=True, help="Annual Datadog spend in USD")
    p_roi.add_argument("--logs-metrics-share", type=float, default=0.80, help="Logs+Metrics share (0-1 or 0-100)")

    args = parser.parse_args(argv)

    if args.cmd == "compile":
        res = compile_dd_query(
            args.query,
            sanitize_metric_names=args.sanitize_names,
            default_window=args.window,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0 if res["mapped"] else 1

    if args.cmd == "translate":
        report = translate_monitors_and_dashboards(
            Path(args.monitors),
            Path(args.dashboards) if args.dashboards else None,
            sanitize_metric_names=args.sanitize_names,
        )
        if args.out_dir:
            out_dir = Path(args.out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "vmalert_rules.yml").write_text(report["vmalert_yaml"], encoding="utf-8")
            if args.dashboards:
                (out_dir / "grafana_dashboards.json").write_text(
                    json.dumps(report["grafana_dashboards"], ensure_ascii=False, indent=2),
                    encoding="utf-8",
                )
            (out_dir / "translation_report.json").write_text(
                json.dumps(report, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        if args.print_yaml:
            print(report["vmalert_yaml"], end="")
        else:
            summary = {
                "coverage": report["coverage"],
                "mapped_monitors": [
                    {"id": m["id"], "name": m["name"], "metricsql": m["metricsql"]}
                    for m in report["monitors"]
                    if m["mapped"]
                ],
                "quarantined_red_flags": report["unmapped_items"],
            }
            print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "shadow-config":
        bundle = build_shadow_bundle(
            vpc_host=args.vpc_host,
            logs_port=args.logs_port,
            metrics_port=args.metrics_port,
            api_key=args.api_key,
            victorialogs_url=args.victorialogs_url,
            victoriametrics_url=args.victoriametrics_url,
        )
        if args.out_dir:
            out_dir = Path(args.out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / "vector.yaml").write_text(bundle["vector_yaml"], encoding="utf-8")
            (out_dir / "datadog_shadow.yaml").write_text(bundle["datadog_yaml"], encoding="utf-8")
            env_sh = out_dir / "shadow_env.sh"
            env_sh.write_text(
                "#!/usr/bin/env bash\n"
                "# Non-blocking Datadog Agent dual-ship config (enforces \"is_reliable\":false)\n"
                f"{bundle['oneline_env']}\n",
                encoding="utf-8",
            )
            env_sh.chmod(0o755)
            print(
                json.dumps(
                    {
                        "out_dir": str(out_dir),
                        "files": ["vector.yaml", "datadog_shadow.yaml", "shadow_env.sh"],
                        "oneline_env": bundle["oneline_env"],
                        "safety_gate": bundle["safety_gate"],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"# 1-Line Non-Blocking Datadog Agent Env:\n{bundle['oneline_env']}\n")
            print(bundle["vector_yaml"], end="")
        return 0

    if args.cmd == "roi":
        econ = compute_walkaway_economics(args.annual_dd_usd, args.logs_metrics_share)
        print(json.dumps(econ, ensure_ascii=False, indent=2))
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
