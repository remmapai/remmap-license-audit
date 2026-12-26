"""Recursive-descent SPDX license expression parser and policy evaluator."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Union

from .spdx_data import LICENSE_ALIASES, SPDX_EXCEPTIONS_LOWER, lookup_license


class SpdxParseError(ValueError):
    """Raised when an SPDX license expression has invalid syntax."""


@dataclass(frozen=True)
class LicenseNode:
    """Leaf SPDX license identifier, optional '+' operator, and optional WITH exception."""

    license_id: str
    plus: bool = False
    exception: str | None = None
    document_ref: str | None = None

    @property
    def is_license_ref(self) -> bool:
        return self.license_id.startswith("LicenseRef-")

    @property
    def full_id(self) -> str:
        base = f"{self.document_ref}:{self.license_id}" if self.document_ref else self.license_id
        if self.plus:
            base += "+"
        if self.exception:
            base += f" WITH {self.exception}"
        return base

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "license",
            "id": self.license_id,
            "plus": self.plus,
            "exception": self.exception,
            "document_ref": self.document_ref,
        }


@dataclass(frozen=True)
class AndNode:
    """Conjunctive SPDX expression (left AND right)."""

    left: "ExprNode"
    right: "ExprNode"

    def to_dict(self) -> dict[str, Any]:
        return {"type": "and", "left": self.left.to_dict(), "right": self.right.to_dict()}


@dataclass(frozen=True)
class OrNode:
    """Disjunctive SPDX expression (left OR right)."""

    left: "ExprNode"
    right: "ExprNode"

    def to_dict(self) -> dict[str, Any]:
        return {"type": "or", "left": self.left.to_dict(), "right": self.right.to_dict()}


ExprNode = Union[LicenseNode, AndNode, OrNode]

_TOKEN_RE = re.compile(
    r"""
    (?P<WS>\s+)
    | (?P<LPAREN>\()
    | (?P<RPAREN>\))
    | (?P<PLUS>\+)
    | (?P<ID>[A-Za-z0-9.\-:]+)
    | (?P<BAD>.)
    """,
    re.VERBOSE,
)

_DOC_REF_RE = re.compile(r"^(DocumentRef-[A-Za-z0-9.\-]+):(LicenseRef-[A-Za-z0-9.\-]+)$")
_VALID_ID_RE = re.compile(r"^[A-Za-z0-9.\-]+$")


@dataclass(frozen=True)
class _Token:
    kind: str
    value: str
    pos: int


def _tokenize(expr: str) -> list[_Token]:
    tokens: list[_Token] = []
    for match in _TOKEN_RE.finditer(expr):
        kind = match.lastgroup
        val = match.group()
        pos = match.start()
        if kind == "WS":
            continue
        if kind == "BAD":
            raise SpdxParseError(f"Unexpected character {val!r} at position {pos} in {expr!r}")
        if kind == "ID":
            if val in {"AND", "OR", "WITH"}:
                tokens.append(_Token(val, val, pos))
            elif val.upper() in {"AND", "OR", "WITH"}:
                # SPDX requires uppercase operators; reject lowercase/mixed-case operators cleanly
                raise SpdxParseError(
                    f"SPDX operator {val!r} at position {pos} must be uppercase ({val.upper()})"
                )
            else:
                tokens.append(_Token("ID", val, pos))
        else:
            tokens.append(_Token(kind or "ID", val, pos))
    return tokens


class _Parser:
    """Recursive-descent parser following SPDX Annex D precedence: () > WITH > AND > OR."""

    def __init__(self, tokens: list[_Token], raw: str) -> None:
        self.tokens = tokens
        self.raw = raw
        self.pos = 0

    def _peek(self) -> _Token | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _consume(self, expected: str | None = None) -> _Token:
        tok = self._peek()
        if tok is None:
            raise SpdxParseError(f"Unexpected end of SPDX expression: {self.raw!r}")
        if expected is not None and tok.kind != expected:
            raise SpdxParseError(
                f"Expected {expected} but found {tok.value!r} at position {tok.pos} in {self.raw!r}"
            )
        self.pos += 1
        return tok

    def parse(self) -> ExprNode:
        if not self.tokens:
            raise SpdxParseError("Empty SPDX license expression")
        node = self._parse_or()
        if self._peek() is not None:
            tok = self._peek()
            assert tok is not None
            raise SpdxParseError(
                f"Unexpected token {tok.value!r} at position {tok.pos} in {self.raw!r}"
            )
        return node

    def _parse_or(self) -> ExprNode:
        left = self._parse_and()
        while (tok := self._peek()) is not None and tok.kind == "OR":
            self._consume("OR")
            right = self._parse_and()
            left = OrNode(left, right)
        return left

    def _parse_and(self) -> ExprNode:
        left = self._parse_atom()
        while (tok := self._peek()) is not None and tok.kind == "AND":
            self._consume("AND")
            right = self._parse_atom()
            left = AndNode(left, right)
        return left

    def _parse_atom(self) -> ExprNode:
        tok = self._peek()
        if tok is None:
            raise SpdxParseError(f"Expected license identifier or '(' at end of {self.raw!r}")
        if tok.kind == "LPAREN":
            self._consume("LPAREN")
            if (nxt := self._peek()) is not None and nxt.kind == "RPAREN":
                raise SpdxParseError(f"Empty parentheses '()' at position {tok.pos} in {self.raw!r}")
            node = self._parse_or()
            self._consume("RPAREN")
            if (after := self._peek()) is not None and after.kind == "WITH":
                raise SpdxParseError(
                    f"'WITH' cannot apply to a parenthesized compound expression at position {after.pos}"
                )
            return node
        if tok.kind == "ID":
            return self._parse_simple()
        raise SpdxParseError(
            f"Unexpected token {tok.value!r} at position {tok.pos} in {self.raw!r}"
        )

    def _parse_simple(self) -> LicenseNode:
        id_tok = self._consume("ID")
        doc_ref: str | None = None
        lic_id = id_tok.value

        if ":" in lic_id:
            m = _DOC_REF_RE.match(lic_id)
            if not m:
                raise SpdxParseError(
                    f"Invalid DocumentRef/LicenseRef syntax {lic_id!r} at position {id_tok.pos}"
                )
            doc_ref, lic_id = m.group(1), m.group(2)
        elif not _VALID_ID_RE.match(lic_id):
            raise SpdxParseError(f"Invalid license identifier {lic_id!r} at position {id_tok.pos}")

        plus = False
        if (nxt := self._peek()) is not None and nxt.kind == "PLUS":
            self._consume("PLUS")
            if lic_id.startswith("LicenseRef-"):
                raise SpdxParseError(
                    f"'+' operator cannot be applied to custom LicenseRef {lic_id!r}"
                )
            plus = True

        exception: str | None = None
        if (nxt := self._peek()) is not None and nxt.kind == "WITH":
            self._consume("WITH")
            exc_tok = self._peek()
            if exc_tok is None or exc_tok.kind != "ID":
                raise SpdxParseError(
                    f"Expected exception identifier after WITH at position {nxt.pos} in {self.raw!r}"
                )
            self._consume("ID")
            if ":" in exc_tok.value or not _VALID_ID_RE.match(exc_tok.value):
                raise SpdxParseError(
                    f"Invalid exception identifier {exc_tok.value!r} at position {exc_tok.pos}"
                )
            exception = SPDX_EXCEPTIONS_LOWER.get(exc_tok.value.lower(), exc_tok.value)

        return LicenseNode(
            license_id=lic_id,
            plus=plus,
            exception=exception,
            document_ref=doc_ref,
        )


def parse_spdx(expr: str) -> ExprNode:
    """Parse an SPDX license expression into an AST."""
    if not isinstance(expr, str) or not expr.strip():
        raise SpdxParseError("Empty SPDX license expression")
    tokens = _tokenize(expr.strip())
    return _Parser(tokens, expr.strip()).parse()


def normalize_license_string(raw: str) -> tuple[str, bool]:
    """Normalize common non-SPDX aliases to canonical SPDX where unambiguous.

    Returns (normalized_expression, was_aliased).
    """
    cleaned = " ".join((raw or "").strip().split())
    if not cleaned:
        return "", False

    # Direct exact alias lookup
    low = cleaned.lower()
    if low in LICENSE_ALIASES:
        return LICENSE_ALIASES[low], True

    # Handle "SEE LICENSE IN <file>" style npm declarations
    if low.startswith("see license in "):
        return "LicenseRef-See-License-File", True

    # Handle legacy slash-separated dual licenses like "MIT / Apache-2.0"
    if " / " in cleaned and "(" not in cleaned and ")" not in cleaned:
        parts = [p.strip() for p in cleaned.split(" / ") if p.strip()]
        if len(parts) >= 2:
            norm_parts = [LICENSE_ALIASES.get(p.lower(), p) for p in parts]
            return " OR ".join(norm_parts), True

    # Handle case-insensitive single known SPDX ID (e.g. "mit" -> "MIT")
    if " " not in cleaned and "(" not in cleaned and ")" not in cleaned:
        base = cleaned[:-1] if cleaned.endswith("+") else cleaned
        info = lookup_license(base)
        if info and info.spdx_id != base:
            suffix = "+" if cleaned.endswith("+") else ""
            return f"{info.spdx_id}{suffix}", True

    return cleaned, False


def extract_license_nodes(node: ExprNode) -> list[LicenseNode]:
    """Return all leaf LicenseNode instances in left-to-right order."""
    if isinstance(node, LicenseNode):
        return [node]
    if isinstance(node, (AndNode, OrNode)):
        return extract_license_nodes(node.left) + extract_license_nodes(node.right)
    return []


def collect_conjunctive_sets(node: ExprNode) -> list[list[LicenseNode]]:
    """Expand an SPDX expression into Disjunctive Normal Form (list of AND-sets).

    Each returned list represents one valid license combination a user may elect
    to comply with. For example:
      (A OR B) AND C  ->  [[A, C], [B, C]]
    """
    if isinstance(node, LicenseNode):
        return [[node]]
    if isinstance(node, OrNode):
        return collect_conjunctive_sets(node.left) + collect_conjunctive_sets(node.right)
    if isinstance(node, AndNode):
        left_sets = collect_conjunctive_sets(node.left)
        right_sets = collect_conjunctive_sets(node.right)
        # Cap combinatorial blowup on pathological expressions
        result: list[list[LicenseNode]] = []
        for ls in left_sets[:32]:
            for rs in right_sets[:32]:
                result.append(ls + rs)
        return result
    return []


def evaluate_policy_expr(
    node: ExprNode,
    leaf_evaluator: Callable[[LicenseNode], tuple[bool, list[str]]],
) -> tuple[bool, list[str]]:
    """Evaluate a boolean policy over an SPDX AST.

    - OR passes if EITHER branch passes (choosing the compliant dual-license branch).
    - AND passes only if BOTH branches pass.
    """
    if isinstance(node, LicenseNode):
        return leaf_evaluator(node)
    if isinstance(node, OrNode):
        left_ok, left_reasons = evaluate_policy_expr(node.left, leaf_evaluator)
        if left_ok:
            return True, []
        right_ok, right_reasons = evaluate_policy_expr(node.right, leaf_evaluator)
        if right_ok:
            return True, []
        return False, left_reasons + right_reasons
    if isinstance(node, AndNode):
        left_ok, left_reasons = evaluate_policy_expr(node.left, leaf_evaluator)
        right_ok, right_reasons = evaluate_policy_expr(node.right, leaf_evaluator)
        if left_ok and right_ok:
            return True, []
        reasons: list[str] = []
        if not left_ok:
            reasons.extend(left_reasons)
        if not right_ok:
            reasons.extend(right_reasons)
        return False, reasons
    return False, ["Unsupported expression node"]


def format_expr(node: ExprNode) -> str:
    """Serialize an SPDX AST back into canonical string syntax."""
    if isinstance(node, LicenseNode):
        return node.full_id
    if isinstance(node, AndNode):
        l = f"({format_expr(node.left)})" if isinstance(node.left, OrNode) else format_expr(node.left)
        r = f"({format_expr(node.right)})" if isinstance(node.right, OrNode) else format_expr(node.right)
        return f"{l} AND {r}"
    if isinstance(node, OrNode):
        return f"{format_expr(node.left)} OR {format_expr(node.right)}"
    return ""
