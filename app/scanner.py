"""Deterministic static analysis and lightweight source-to-sink tracking."""

from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass
from typing import Iterable

from .models import Finding, SourceFile, distinguish_source_files, sort_findings


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    languages: tuple[str, ...]
    pattern: re.Pattern[str]
    title: str
    severity: str
    confidence: int
    cwe: str
    explanation: str
    remediation: str


def _rule(rule_id: str, languages: tuple[str, ...], pattern: str, title: str, severity: str, confidence: int,
          cwe: str, explanation: str, remediation: str) -> Rule:
    return Rule(rule_id, languages, re.compile(pattern, re.IGNORECASE), title, severity, confidence, cwe,
                explanation, remediation)


RULES = [
    _rule("SL001", ("python", "javascript"), r"\b(password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
          "Hard-coded credential", "high", 88, "CWE-798",
          "A credential-like value is embedded directly in source code and may be recovered from the repository or build artifact.",
          "Move the value to a protected secret store or environment configuration and rotate the exposed credential."),
    _rule("SL002", ("python",), r"\b(eval|exec)\s*\(", "Dynamic code execution", "high", 87, "CWE-94",
          "Dynamic evaluation can turn attacker-controlled text into executable code.",
          "Replace dynamic evaluation with explicit parsing or an allow-listed dispatch table."),
    _rule("SL003", ("javascript",), r"\b(eval\s*\(|new\s+Function\s*\()", "Dynamic code execution", "high", 87, "CWE-94",
          "Dynamic evaluation can turn attacker-controlled text into executable JavaScript.",
          "Replace dynamic evaluation with explicit parsing or an allow-listed operation map."),
    _rule("SL004", ("python",), r"\b(os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_call|check_output))\s*\(",
          "Operating-system command execution", "medium", 72, "CWE-78",
          "Command execution becomes vulnerable when command text or arguments can be influenced by an untrusted source.",
          "Use a fixed executable, pass a validated argument list, and avoid invoking a shell."),
    _rule("SL005", ("javascript",), r"\b(?:child_process\.)?(exec|execSync|spawn)\s*\(",
          "Operating-system command execution", "medium", 72, "CWE-78",
          "Command execution becomes vulnerable when command text or arguments can be influenced by an untrusted source.",
          "Use a fixed executable with an argument array and strict allow-list validation."),
    _rule("SL006", ("python",), r"\bshell\s*=\s*True\b", "Shell execution enabled", "high", 92, "CWE-78",
          "Enabling a shell expands metacharacters and can convert data into command syntax.",
          "Set shell=False and supply the executable and each argument as separate list elements."),
    _rule("SL007", ("javascript",), r"\.(innerHTML|outerHTML)\s*=|document\.write\s*\(", "Potential DOM injection", "medium", 78, "CWE-79",
          "Untrusted text inserted into an HTML execution context can create script-capable markup.",
          "Use textContent for text or sanitize required HTML with a proven context-aware sanitizer."),
    _rule("SL008", ("python",), r"\b(pickle\.(?:load|loads)|yaml\.load)\s*\(", "Unsafe deserialization", "high", 86, "CWE-502",
          "Unsafe object deserialization can instantiate unexpected objects or execute attacker-controlled behavior.",
          "Use a data-only format with schema validation; use yaml.safe_load when YAML is required."),
    _rule("SL009", ("python",), r"\bhashlib\.(md5|sha1)\s*\(", "Risky cryptographic hash", "medium", 90, "CWE-327",
          "MD5 and SHA-1 are unsuitable where collision resistance or modern password protection is required.",
          "Use a purpose-specific modern primitive such as SHA-256 for integrity or Argon2id for passwords."),
    _rule("SL010", ("javascript",), r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]", "Risky cryptographic hash", "medium", 90, "CWE-327",
          "MD5 and SHA-1 are unsuitable where collision resistance or modern password protection is required.",
          "Use a purpose-specific modern primitive such as SHA-256 for integrity or Argon2id for passwords."),
    _rule("SL011", ("python",), r"\bverify\s*=\s*False\b", "TLS certificate verification disabled", "high", 94, "CWE-295",
          "Disabling certificate validation allows a network attacker to impersonate the remote service.",
          "Keep certificate and hostname verification enabled and configure a narrow trust store when needed."),
    _rule("SL012", ("javascript",), r"\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]0",
          "TLS certificate verification disabled", "high", 94, "CWE-295",
          "Disabling certificate validation allows a network attacker to impersonate the remote service.",
          "Keep certificate and hostname verification enabled and configure a narrow trust store when needed."),
    _rule("SL013", ("python",), r"\bdebug\s*=\s*True\b", "Debug mode enabled", "medium", 91, "CWE-200",
          "Production debug mode can expose stack traces, source details, and interactive debugging capabilities.",
          "Disable debug mode outside an isolated development environment and return generic error responses."),
]


PLACEHOLDER_WORDS = {"example", "placeholder", "changeme", "your_key", "your-key", "dummy", "test_secret"}


def _finding_id(file: str, line: int, rule_id: str, evidence: str) -> str:
    material = f"{file}:{line}:{rule_id}:{evidence}".encode("utf-8", errors="replace")
    return hashlib.sha256(material).hexdigest()[:12]


def _make_finding(source: SourceFile, line: int, column: int, rule: Rule, evidence: str,
                  *, severity: str | None = None, confidence: int | None = None,
                  data_flow: list[str] | None = None, title: str | None = None) -> Finding:
    clean_evidence = evidence.strip().replace("\t", "    ")[:300]
    return Finding(
        finding_id=_finding_id(source.name, line, rule.rule_id, clean_evidence),
        rule_id=rule.rule_id,
        title=title or rule.title,
        severity=severity or rule.severity,
        confidence=confidence or rule.confidence,
        cwe=rule.cwe,
        file=source.name,
        line=max(line, 1),
        column=max(column, 1),
        evidence=clean_evidence,
        explanation=rule.explanation,
        remediation=rule.remediation,
        data_flow=data_flow or [],
        references=[f"https://cwe.mitre.org/data/definitions/{rule.cwe.split('-')[-1]}.html"],
    )


def _regex_findings(source: SourceFile) -> list[Finding]:
    findings: list[Finding] = []
    for line_number, line in enumerate(source.content.splitlines(), start=1):
        for rule in RULES:
            if source.language not in rule.languages:
                continue
            match = rule.pattern.search(line)
            if not match:
                continue
            if rule.rule_id == "SL001" and any(word in line.lower() for word in PLACEHOLDER_WORDS):
                continue
            findings.append(_make_finding(source, line_number, match.start() + 1, rule, line))
    return findings


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    if isinstance(node, ast.Subscript):
        return _call_name(node.value)
    return ""


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


class PythonTaintVisitor(ast.NodeVisitor):
    SOURCE_PREFIXES = ("input", "request.", "sys.argv", "os.getenv", "os.environ")
    COMMAND_SINKS = {"os.system", "os.popen", "subprocess.run", "subprocess.Popen", "subprocess.call",
                     "subprocess.check_call", "subprocess.check_output"}
    CODE_SINKS = {"eval", "exec"}
    FILE_SINKS = {
        "open", "os.open", "os.remove", "os.unlink", "os.rename", "os.replace",
        "send_file", "flask.send_file", "Path", "pathlib.Path",
    }
    FILE_SINK_SUFFIXES = (
        ".open", ".read_text", ".read_bytes", ".write_text", ".write_bytes",
        ".unlink", ".rename", ".replace",
    )

    def __init__(self, source: SourceFile) -> None:
        self.source = source
        self.lines = source.content.splitlines()
        self.tainted: dict[str, str] = {}
        self.findings: list[Finding] = []

    def _expression_source(self, node: ast.AST) -> str | None:
        for item in ast.walk(node):
            if isinstance(item, ast.Call):
                name = _call_name(item.func)
                if any(name == prefix or name.startswith(prefix) for prefix in self.SOURCE_PREFIXES):
                    return name
            if isinstance(item, (ast.Attribute, ast.Subscript)):
                name = _call_name(item)
                if any(name.startswith(prefix) for prefix in self.SOURCE_PREFIXES):
                    return name
        tainted_names = _names(node).intersection(self.tainted)
        if tainted_names:
            first = sorted(tainted_names)[0]
            return self.tainted[first]
        return None

    def visit_Assign(self, node: ast.Assign) -> None:
        source_name = self._expression_source(node.value)
        if source_name:
            for target in node.targets:
                for name in _names(target):
                    self.tainted[name] = source_name
                if isinstance(target, ast.Name):
                    self.tainted[target.id] = source_name
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            source_name = self._expression_source(node.value)
            if source_name and isinstance(node.target, ast.Name):
                self.tainted[node.target.id] = source_name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        values = list(node.args) + [keyword.value for keyword in node.keywords]
        source_name = next((self._expression_source(value) for value in values if self._expression_source(value)), None)
        if source_name and (name in self.COMMAND_SINKS or name in self.CODE_SINKS):
            rule = next(rule for rule in RULES if rule.rule_id == ("SL004" if name in self.COMMAND_SINKS else "SL002"))
            evidence = self.lines[node.lineno - 1] if 0 < node.lineno <= len(self.lines) else name
            self.findings.append(_make_finding(
                self.source, node.lineno, node.col_offset + 1, rule, evidence,
                severity="critical", confidence=96,
                data_flow=[f"Untrusted source: {source_name}", f"Sensitive sink: {name}"],
                title="Tainted input reaches " + ("a command sink" if name in self.COMMAND_SINKS else "dynamic execution"),
            ))
        is_file_sink = name in self.FILE_SINKS or name.endswith(self.FILE_SINK_SUFFIXES)
        if source_name and is_file_sink:
            rule = Rule(
                "SL015", ("python",), re.compile(""), "Tainted input reaches a file-system sink",
                "high", 94, "CWE-22",
                "A user-controlled path can escape the intended directory and read, overwrite, move, or delete unauthorized files.",
                "Resolve the candidate path against an explicit allowed root, reject absolute and parent paths, and verify the resolved path remains inside that root.",
            )
            evidence = self.lines[node.lineno - 1] if 0 < node.lineno <= len(self.lines) else name
            self.findings.append(_make_finding(
                self.source, node.lineno, node.col_offset + 1, rule, evidence,
                data_flow=[f"Untrusted path source: {source_name}", f"File-system sink: {name}"],
            ))
        if name.endswith(".execute") and values:
            query = values[0]
            unsafe_shape = isinstance(query, (ast.JoinedStr, ast.BinOp)) or self._expression_source(query)
            if unsafe_shape:
                source_value = self._expression_source(query) or "string-built query"
                rule = Rule("SL014", ("python",), re.compile(""), "Tainted data reaches a SQL query", "critical", 95,
                            "CWE-89", "A dynamically constructed SQL statement can allow user data to alter query structure.",
                            "Use a parameterized query and pass user values separately from the SQL statement.")
                evidence = self.lines[node.lineno - 1] if 0 < node.lineno <= len(self.lines) else name
                self.findings.append(_make_finding(
                    self.source, node.lineno, node.col_offset + 1, rule, evidence,
                    data_flow=[f"Query input: {source_value}", f"Database sink: {name}"],
                ))
        self.generic_visit(node)


def _python_taint_findings(source: SourceFile) -> list[Finding]:
    try:
        tree = ast.parse(source.content, filename=source.name)
    except (SyntaxError, ValueError):
        return []
    visitor = PythonTaintVisitor(source)
    visitor.visit(tree)
    return visitor.findings


JS_SOURCE = re.compile(r"\b(?:req\.(?:body|query|params)|process\.argv|prompt\s*\(|location\.(?:search|hash))")
JS_ASSIGNMENT = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=")
JS_SINKS = [
    (re.compile(r"\b(?:exec|execSync|spawn|eval)\s*\((.*)"), "SL005", "critical", "Tainted input reaches a command or execution sink"),
    (re.compile(r"\.(?:innerHTML|outerHTML)\s*=\s*(.*)"), "SL007", "high", "Tainted input reaches an HTML sink"),
    (re.compile(r"\b(?:query|execute)\s*\((.*)"), "SL005", "critical", "Tainted input may reach a database query"),
    (re.compile(r"\b(?:readFile|readFileSync|createReadStream|sendFile|unlink|unlinkSync|writeFile|writeFileSync)\s*\((.*)"),
     "SL015", "high", "Tainted input reaches a file-system sink"),
]


def _javascript_taint_findings(source: SourceFile) -> list[Finding]:
    tainted: dict[str, str] = {}
    findings: list[Finding] = []
    for number, line in enumerate(source.content.splitlines(), start=1):
        assignment = JS_ASSIGNMENT.search(line)
        if assignment:
            variable = assignment.group(1)
            source_match = JS_SOURCE.search(line)
            propagated = next((name for name in tainted if re.search(rf"\b{re.escape(name)}\b", line)), None)
            if source_match or propagated:
                tainted[variable] = source_match.group(0) if source_match else tainted[propagated]
        for sink_pattern, rule_id, severity, title in JS_SINKS:
            sink = sink_pattern.search(line)
            if not sink:
                continue
            variable = next((name for name in tainted if re.search(rf"\b{re.escape(name)}\b", sink.group(0))), None)
            direct = JS_SOURCE.search(sink.group(0))
            if not variable and not direct:
                continue
            if rule_id == "SL015":
                rule = Rule(
                    "SL015", ("javascript",), re.compile(""), title, severity, 94, "CWE-22",
                    "A user-controlled path can escape the intended directory and access unauthorized files.",
                    "Resolve the path against an explicit allowed root and verify the canonical result remains inside that root.",
                )
            else:
                base_rule = next(rule for rule in RULES if rule.rule_id == rule_id)
                cwe = "CWE-89" if "database" in title else base_rule.cwe
                rule = Rule(base_rule.rule_id, base_rule.languages, base_rule.pattern, title, severity, 94, cwe,
                            "Untrusted data reaches a security-sensitive operation without a proven validation boundary.",
                            "Keep operation structure fixed and apply strict allow-list validation or contextual encoding to data.")
            source_name = direct.group(0) if direct else tainted[variable]
            findings.append(_make_finding(
                source, number, sink.start() + 1, rule, line,
                data_flow=[f"Untrusted source: {source_name}", f"Sensitive sink: {sink.group(0)[:80]}"],
            ))
    return findings


def _deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    selected: dict[tuple[str, int, str], Finding] = {}
    for finding in findings:
        key = (finding.file, finding.line, finding.cwe)
        previous = selected.get(key)
        if previous is None or finding.confidence > previous.confidence or finding.severity == "critical":
            selected[key] = finding
    return sort_findings(list(selected.values()))


def scan_sources(sources: list[SourceFile]) -> list[Finding]:
    findings: list[Finding] = []
    for source in distinguish_source_files(sources):
        findings.extend(_regex_findings(source))
        if source.language == "python":
            findings.extend(_python_taint_findings(source))
        elif source.language == "javascript":
            findings.extend(_javascript_taint_findings(source))
    return _deduplicate(findings)
