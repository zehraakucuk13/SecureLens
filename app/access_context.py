"""Extract source-backed control-flow context for the authorization reviewer."""

from __future__ import annotations

import ast
import re
from collections.abc import Collection, Iterator
from dataclasses import dataclass

from .models import SourceFile


_SCOPE = re.compile(r"\b(?:workspace|tenant|owner(?:ship)?|account|organi[sz]ation|project)s?\b", re.I)
_RESTRICTION = re.compile(r"\b(?:only|member|own|owned|belongs?|authorized|permitted|allowed)\b", re.I)
_SHARED_SCOPE = re.compile(r"\b(?:all|multiple|different)\s+(?:workspaces|tenants|accounts|organi[sz]ations|owners)\b", re.I)
_NEGATION = re.compile(r"\b(?:not|never|only|no|if)\b", re.I)
_ELIGIBILITY_FIELDS = {"active", "is_active", "authenticated", "is_authenticated"}


@dataclass(frozen=True, slots=True)
class ObjectAccess:
    file: str
    line: int
    lookup: str
    operation: str
    policy: str
    policy_quotes: tuple[str, ...]
    conditions: tuple[str, ...]
    shared_collection_quote: str
    caller_key_quote: str


def _basic_precondition(test: ast.expr, parameters: set[str], selected_names: Collection[str]) -> str | None:
    if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
        value = test.operand
        if (
            isinstance(value, ast.Attribute) and isinstance(value.value, ast.Name)
            and value.value.id in parameters and value.attr in _ELIGIBILITY_FIELDS
        ):
            return ast.unparse(value)
    if (
        isinstance(test, ast.Compare) and len(test.ops) == 1 and isinstance(test.ops[0], ast.Is)
        and isinstance(test.left, ast.Name) and test.left.id in selected_names
        and isinstance(test.comparators[0], ast.Constant) and test.comparators[0].value is None
    ):
        return f"{test.left.id} is not None"
    return None


def python_object_accesses(source: SourceFile, visible_lines: dict[int, str]) -> Iterator[ObjectAccess]:
    """Describe complete lookup paths with only account-status and existence gates."""
    if source.language != "python" or not visible_lines:
        return
    try:
        tree = ast.parse(source.content)
    except (SyntaxError, ValueError, RecursionError):
        return

    last_visible = max(visible_lines)
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if function.end_lineno is None or function.end_lineno > last_visible:
            continue
        policy = (ast.get_docstring(function) or "")[:1200]
        policy_quotes = tuple(
            line.strip() for line in policy.splitlines() if _SCOPE.search(line) and _RESTRICTION.search(line)
        )
        if not policy_quotes:
            continue

        arguments = function.args
        parameters = {arg.arg for arg in (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs)}
        selections: dict[str, tuple[str, str, str]] = {}
        conditions: list[str] = []
        for statement in function.body[1:]:
            if isinstance(statement, ast.If):
                if statement.orelse or len(statement.body) != 1:
                    break
                denial = statement.body[0]
                if isinstance(denial, ast.Return):
                    if denial.value is not None and (
                        not isinstance(denial.value, ast.Constant)
                        or (denial.value.value is not None and denial.value.value is not False)
                    ):
                        break
                elif not isinstance(denial, ast.Raise):
                    break
                condition = _basic_precondition(statement.test, parameters, selections)
                if condition is None:
                    break
                conditions.append(condition)
                continue

            selected = None
            if isinstance(statement, ast.Assign) and len(statement.targets) == 1:
                target = statement.targets[0]
                call = statement.value
                if (
                    isinstance(target, ast.Name)
                    and isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "get" and isinstance(call.func.value, ast.Name)
                    and call.func.value.id in parameters
                    and len(call.args) == 1 and not call.keywords
                    and isinstance(call.args[0], ast.Name) and call.args[0].id in parameters
                ):
                    selections[target.id] = (call.func.value.id, call.args[0].id, visible_lines[statement.lineno].strip())
                    continue
                if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name):
                    selected = target.value.id
            if isinstance(statement, ast.Return) and isinstance(statement.value, ast.Name):
                selected = statement.value.id
            if selected in selections:
                collection, key, lookup = selections[selected]
                coverage = re.compile(
                    rf"\b{re.escape(collection)}\s+(?:spans?|contains?|covers?|includes?|holds?)\b", re.I
                )
                origin = re.compile(
                    rf"\b(?:caller|requester|user|client)\s+(?:supplies|provides|chooses|selects|controls)\s+"
                    rf"(?:the\s+)?{re.escape(key)}\b", re.I
                )
                shared_quote = next((
                    line.strip() for line in policy.splitlines()
                    if coverage.search(line)
                    and _SHARED_SCOPE.search(line) and not _NEGATION.search(line)
                ), "")
                key_quote = next((
                    line.strip() for line in policy.splitlines() if origin.search(line) and not _NEGATION.search(line)
                ), "")
                yield ObjectAccess(
                    source.name, statement.lineno, lookup, visible_lines[statement.lineno].strip(),
                    policy, policy_quotes, tuple(conditions), shared_quote, key_quote,
                )
            break
