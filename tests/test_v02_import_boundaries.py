"""V0.2 AST-based direct and transitive import-boundary tests for R3/R4."""

import ast
from collections import deque
from pathlib import Path
import unittest

PACKAGE_NAMES = (
    "acquisition_contract",
    "acquisition_policy",
    "acquisition_simulator",
    "acquisition_session",
    "attestation",
    "reporting",
    "validation_readiness",
    "execution",
)
PACKAGE_PREFIXES = tuple(f"batteryos.{name}" for name in PACKAGE_NAMES)
PROHIBITED_IMPORT_PREFIXES = {
    "process_or_shell": (
        "subprocess",
        "os",
        "pty",
        "multiprocessing",
        "ctypes",
        "cffi",
    ),
    "network": (
        "socket",
        "ssl",
        "http",
        "urllib",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
    ),
    "host_filesystem_or_device": (
        "pathlib",
        "shutil",
        "tempfile",
        "glob",
        "fcntl",
        "termios",
        "mmap",
        "resource",
        "stat",
        "signal",
        "webbrowser",
    ),
    "dynamic_execution": (
        "importlib",
        "pickle",
        "marshal",
        "shelve",
        "runpy",
        "code",
        "codeop",
        "builtins",
    ),
    "legacy_controls": (
        "apps",
        "boot",
        "commands",
        "config",
        "legacy_quarantine",
        "power",
        "sensors",
        "settings",
        "shell",
        "system",
        "thermal",
        "ui",
    ),
    "host_entrypoints": (
        "batteryos.hardware",
        "batteryos.telemetry.collector",
        "batteryos.telemetry.linux_acquisition",
        "batteryos.benchmark.environment",
        "batteryos.benchmark.store",
        "batteryos.cli",
        "batteryos.daemon",
        "batteryos.logging",
        "scripts",
    ),
}
FORBIDDEN_BUILTIN_CALLS = {"open", "eval", "exec", "compile", "__import__"}
FORBIDDEN_ATTRIBUTE_CALLS = {
    "system",
    "popen",
    "Popen",
    "check_output",
    "check_call",
    "spawn",
    "write_text",
    "write_bytes",
    "writelines",
    "import_module",
}
SKIPPED_DIRECTORIES = {"tests", "__pycache__", ".git", ".github", "build", "docs"}


def _prohibited_category(module_name: str) -> str | None:
    for category, prefixes in PROHIBITED_IMPORT_PREFIXES.items():
        if any(
            module_name == prefix or module_name.startswith(prefix + ".")
            for prefix in prefixes
        ):
            return category
    return None


def _resolve_import_from(
    current_module: str,
    is_package: bool,
    node: ast.ImportFrom,
) -> str:
    if node.level == 0:
        return node.module or ""
    parts = current_module.split(".")
    package_parts = parts if is_package else parts[:-1]
    ascend = node.level - 1
    if ascend > len(package_parts):
        return node.module or ""
    base_parts = package_parts[: len(package_parts) - ascend] if ascend else package_parts
    if node.module:
        base_parts = base_parts + node.module.split(".")
    return ".".join(base_parts)


def _dynamic_import_allowed(current_module: str, target: str, function: str | None) -> bool:
    return (
        current_module == "batteryos.reporting"
        and function == "__getattr__"
        and (target == "importlib" or target.startswith("importlib."))
    )


class _ImportCollector(ast.NodeVisitor):
    def __init__(self, module_name: str, is_package: bool) -> None:
        self.module_name = module_name
        self.is_package = is_package
        self.functions: list[str] = []
        self.records: list[tuple[str, int, str | None]] = []

    def _record(self, target: str, node: ast.AST) -> None:
        function = self.functions[-1] if self.functions else None
        self.records.append((target, getattr(node, "lineno", 0), function))

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self._record(alias.name, node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        base = _resolve_import_from(self.module_name, self.is_package, node)
        if base:
            self._record(base, node)
        for alias in node.names:
            candidate = f"{base}.{alias.name}" if base else alias.name
            self._record(candidate, node)


class _CallCollector(ast.NodeVisitor):
    def __init__(self) -> None:
        self.functions: list[str] = []
        self.calls: list[tuple[str, int, str | None]] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.functions.append(node.name)
        self.generic_visit(node)
        self.functions.pop()

    def _record(self, name: str, node: ast.AST) -> None:
        function = self.functions[-1] if self.functions else None
        self.calls.append((name, getattr(node, "lineno", 0), function))

    def visit_Call(self, node: ast.Call) -> None:
        function = node.func
        if isinstance(function, ast.Name):
            if function.id in FORBIDDEN_BUILTIN_CALLS or function.id == "import_module":
                self._record(function.id, node)
        elif isinstance(function, ast.Attribute) and function.attr in FORBIDDEN_ATTRIBUTE_CALLS:
            self._record(f".{function.attr}", node)
        self.generic_visit(node)


def _discover_modules(root: Path) -> tuple[dict[str, str], set[str], dict[str, str]]:
    modules: dict[str, str] = {}
    packages: set[str] = set()
    source_paths: dict[str, str] = {}
    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)
        if any(part in SKIPPED_DIRECTORIES for part in relative.parts):
            continue
        module_relative = (
            Path(*relative.parts[1:]) if relative.parts[0] == "src" else relative
        )
        parts = list(module_relative.with_suffix("").parts)
        is_package = bool(parts) and parts[-1] == "__init__"
        if is_package:
            parts = parts[:-1]
        if not parts:
            continue
        module_name = ".".join(parts)
        modules[module_name] = path.read_text(encoding="utf-8")
        source_paths[module_name] = relative.as_posix()
        if is_package:
            packages.add(module_name)
    return modules, packages, source_paths


def _local_module_chain(target: str, modules: dict[str, str]) -> list[str]:
    parts = target.split(".")
    return [
        prefix
        for index in range(1, len(parts) + 1)
        if (prefix := ".".join(parts[:index])) in modules
    ]


def _import_boundary_violations(
    modules: dict[str, str],
    packages: set[str],
    start_prefixes: tuple[str, ...],
    source_paths: dict[str, str] | None = None,
) -> list[str]:
    source_paths = source_paths or {}
    graph: dict[str, list[tuple[str, int, str | None]]] = {}
    for module_name, source in modules.items():
        tree = ast.parse(source, filename=source_paths.get(module_name, module_name))
        collector = _ImportCollector(module_name, module_name in packages)
        collector.visit(tree)
        edges: list[tuple[str, int, str | None]] = []
        for target, line, function in collector.records:
            if _dynamic_import_allowed(module_name, target, function):
                continue
            edges.append((target, line, _prohibited_category(target)))
        graph[module_name] = edges

    starts = sorted(
        module_name
        for module_name in modules
        if any(
            module_name == prefix or module_name.startswith(prefix + ".")
            for prefix in start_prefixes
        )
    )
    violations: set[str] = set()
    for start in starts:
        queue = deque([(start, [start])])
        visited = {start}
        while queue:
            current, path = queue.popleft()
            for target, line, category in graph.get(current, []):
                if category is not None:
                    chain = " -> ".join(path + [target])
                    location = source_paths.get(current, current)
                    violations.add(
                        f"start {start} reached module {current} ({location}) at line {line}, "
                        f"which imports prohibited {category} dependency {target!r}; "
                        f"dependency chain: {chain}"
                    )
                    continue
                for local_target in _local_module_chain(target, modules):
                    if local_target not in visited:
                        visited.add(local_target)
                        queue.append((local_target, path + [local_target]))
    return sorted(violations)


def _call_boundary_violations(
    modules: dict[str, str],
    packages: set[str],
    start_prefixes: tuple[str, ...],
    source_paths: dict[str, str] | None = None,
) -> list[str]:
    source_paths = source_paths or {}
    violations: set[str] = set()
    for module_name, source in modules.items():
        if not any(
            module_name == prefix or module_name.startswith(prefix + ".")
            for prefix in start_prefixes
        ):
            continue
        tree = ast.parse(source, filename=source_paths.get(module_name, module_name))
        collector = _CallCollector()
        collector.visit(tree)
        for name, line, function in collector.calls:
            if name in {"import_module", ".import_module"} and _dynamic_import_allowed(
                module_name, "importlib", function
            ):
                continue
            location = source_paths.get(module_name, module_name)
            violations.add(
                f"module {module_name} ({location}) line {line} calls prohibited interface {name!r}"
            )
    return sorted(violations)


class R3R4ImportBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(__file__).resolve().parents[1]
        self.modules, self.packages, self.source_paths = _discover_modules(self.root)

    def test_inventory_contains_all_eight_r3_r4_packages(self) -> None:
        self.assertEqual(
            PACKAGE_NAMES,
            (
                "acquisition_contract",
                "acquisition_policy",
                "acquisition_simulator",
                "acquisition_session",
                "attestation",
                "reporting",
                "validation_readiness",
                "execution",
            ),
        )
        for package_name in PACKAGE_NAMES:
            with self.subTest(package=package_name):
                package_root = self.root / "src" / "batteryos" / package_name
                self.assertTrue(package_root.is_dir())
                prefix = f"batteryos.{package_name}"
                self.assertTrue(
                    any(
                        module == prefix or module.startswith(prefix + ".")
                        for module in self.modules
                    )
                )

    def test_no_prohibited_direct_or_indirect_import_paths_exist(self) -> None:
        violations = _import_boundary_violations(
            self.modules,
            self.packages,
            PACKAGE_PREFIXES,
            self.source_paths,
        )
        self.assertEqual(violations, [], "\n".join(violations))

    def test_no_prohibited_execution_call_interfaces_exist(self) -> None:
        violations = _call_boundary_violations(
            self.modules,
            self.packages,
            PACKAGE_PREFIXES,
            self.source_paths,
        )
        self.assertEqual(violations, [], "\n".join(violations))

    def test_analyzer_detects_direct_and_indirect_new_imports_with_module_context(self) -> None:
        modules = {
            "batteryos.execution.bad": "import subprocess\n",
            "batteryos.execution.bridge": "from batteryos.execution import bad\n",
        }
        violations = _import_boundary_violations(
            modules,
            set(),
            ("batteryos.execution",),
        )
        self.assertTrue(violations)
        joined = "\n".join(violations)
        self.assertIn("batteryos.execution.bad", joined)
        self.assertIn("batteryos.execution.bridge", joined)
        self.assertIn("subprocess", joined)
        self.assertIn("process_or_shell", joined)
        self.assertIn("dependency chain", joined)

    def test_analyzer_detects_legacy_and_host_entrypoint_imports(self) -> None:
        modules = {
            "batteryos.execution.legacy": "import power.automatic\n",
            "batteryos.validation_readiness.host": (
                "from batteryos.hardware import profile\n"
            ),
        }
        violations = _import_boundary_violations(
            modules,
            set(),
            ("batteryos.execution", "batteryos.validation_readiness"),
        )
        joined = "\n".join(violations)
        self.assertIn("legacy_controls", joined)
        self.assertIn("power.automatic", joined)
        self.assertIn("host_entrypoints", joined)
        self.assertIn("batteryos.hardware", joined)

    def test_analyzer_detects_new_execution_calls_with_module_and_line_context(self) -> None:
        modules = {
            "batteryos.execution.bad": "def unsafe(value):\n    eval(value)\n",
            "batteryos.execution.bridge": "from batteryos.execution import bad\n",
        }
        violations = _call_boundary_violations(
            modules,
            set(),
            ("batteryos.execution",),
        )
        self.assertTrue(violations)
        joined = "\n".join(violations)
        self.assertIn("batteryos.execution.bad", joined)
        self.assertIn("line 2", joined)
        self.assertIn("'eval'", joined)

    def test_reporting_lazy_importlib_exception_is_isolated_to_getattr(self) -> None:
        source = self.modules["batteryos.reporting"]
        tree = ast.parse(source, filename="src/batteryos/reporting/__init__.py")
        collector = _ImportCollector("batteryos.reporting", True)
        collector.visit(tree)
        importlib_records = [
            record
            for record in collector.records
            if record[0] == "importlib" or record[0].startswith("importlib.")
        ]
        self.assertTrue(importlib_records)
        self.assertTrue(
            all(function == "__getattr__" for _, _, function in importlib_records)
        )

        calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "import_module"
        ]
        self.assertEqual(len(calls), 1)
        argument = calls[0].args[0]
        self.assertIsInstance(argument, ast.JoinedStr)
        self.assertTrue(argument.values)
        self.assertIsInstance(argument.values[0], ast.Constant)
        self.assertEqual(argument.values[0].value, "batteryos.reporting.")


if __name__ == "__main__":
    unittest.main()
