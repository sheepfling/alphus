"""Advisory Pydantic source patterns with no consumer-specific model names."""

from __future__ import annotations

import ast
from collections.abc import Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal, TypeAlias

from alphus.config import (
    FiniteStateContract,
    PydanticDomainReturnContract,
    QualityGateConfig,
    UtcPersistenceContract,
)
from alphus.contracts.complaints import ComplaintContract, ComplaintEntry
from alphus.contracts.findings import Finding
from alphus.contracts.rule_tags import Category, Framework, RuleTag, Scope
from alphus.gates.review.frameworks.pydantic.manual_validation import (
    manual_model_validation_lines,
)
from alphus.plugins.builtin import FindingBuiltinFeature
from alphus.policy.base import require_policy
from alphus.policy.feature_definition import FeatureDefinition
from alphus.policy.morphology import (
    ClaimKind,
    DetectionMechanism,
    EvaluationMaturity,
    RuleMorphology,
)
from alphus.policy.review import PydanticPracticePolicy
from alphus.support.inventory import matches_path
from alphus.support.source_scanning import (
    ImportAliases,
    canonical_expression_name,
    import_aliases,
)
from alphus.support.source_text import read_python_source

PydanticComplaint: TypeAlias = Literal[
    "erased-domain-output",
    "model-dump-domain-return",
    "finite-state-string-selector",
    "non-utc-persistence",
    "dump-revalidation",
    "implicit-mutability",
    "deprecated-v1-api",
    "unvalidated-construct",
    "unvalidated-copy-update",
    "validator-fallthrough",
    "field-positional-default",
    "static-mutable-default-factory",
    "custom-init",
    "public-unconstrained-any",
    "external-schema-documentation",
]


@dataclass(frozen=True, slots=True)
class _OptionalFindingRule:
    enabled: bool
    complaint: PydanticComplaint
    lines: list[int]
    message: str


ALPHUS_COMPLAINT_CONTRACTS: Final = (
    ComplaintContract(
        name="pydantic-practices",
        emitters=("pydantic-practices",),
        entries=(
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.CORRECTNESS,
                    "model-dump-domain-return",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.CORRECTNESS,
                    "erased-domain-output",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.STYLE,
                    "finite-state-string-selector",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.CORRECTNESS,
                    "non-utc-persistence",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.VALIDATION,
                    "dump-revalidation",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.CORRECTNESS,
                    "implicit-mutability",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.CORRECTNESS,
                    "deprecated-v1-api",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.VALIDATION,
                    "unvalidated-construct",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.VALIDATION,
                    "unvalidated-copy-update",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.CORRECTNESS,
                    "validator-fallthrough",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.STYLE,
                    "field-positional-default",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.STYLE,
                    "static-mutable-default-factory",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON, Framework.PYDANTIC, Category.VALIDATION, "custom-init"
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.VALIDATION,
                    "public-unconstrained-any",
                ),
            ),
            ComplaintEntry(
                emitter="pydantic-practices",
                tag=RuleTag(
                    Scope.PYTHON,
                    Framework.PYDANTIC,
                    Category.METADATA,
                    "external-schema-documentation",
                ),
            ),
        ),
    ),
)

ALPHUS_CHECK: Final = FeatureDefinition(
    selector="pydantic-practices",
    display_name="Pydantic practices",
    policy_field="pydantic_practices",
    policy_model=PydanticPracticePolicy,
    output_shape="findings",
    summary="Reviews configured Pydantic declarations, validation, and domain-return contracts.",
    applies_to=("python", "pydantic"),
    domains=(),
    requires_files=True,
)

ALPHUS_MORPHOLOGY: Final = RuleMorphology(
    selector="pydantic-practices",
    finding_ids=(
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.CORRECTNESS,
            "model-dump-domain-return",
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.CORRECTNESS,
            "erased-domain-output",
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.STYLE,
            "finite-state-string-selector",
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.CORRECTNESS,
            "non-utc-persistence",
        ),
        RuleTag(
            Scope.PYTHON, Framework.PYDANTIC, Category.VALIDATION, "dump-revalidation"
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.CORRECTNESS,
            "implicit-mutability",
        ),
        RuleTag(
            Scope.PYTHON, Framework.PYDANTIC, Category.CORRECTNESS, "deprecated-v1-api"
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.VALIDATION,
            "unvalidated-construct",
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.VALIDATION,
            "unvalidated-copy-update",
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.CORRECTNESS,
            "validator-fallthrough",
        ),
        RuleTag(
            Scope.PYTHON, Framework.PYDANTIC, Category.STYLE, "field-positional-default"
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.STYLE,
            "static-mutable-default-factory",
        ),
        RuleTag(Scope.PYTHON, Framework.PYDANTIC, Category.VALIDATION, "custom-init"),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.VALIDATION,
            "public-unconstrained-any",
        ),
        RuleTag(
            Scope.PYTHON,
            Framework.PYDANTIC,
            Category.METADATA,
            "external-schema-documentation",
        ),
    ),
    finding_contracts=("pydantic-practices",),
    concern="pydantic-validation-practices",
    claim_kind=ClaimKind.RISK,
    claim=(
        "Configured source patterns may warrant review of Pydantic validation "
        "and model boundaries."
    ),
    mechanisms=(DetectionMechanism.BOUNDED_HEURISTIC,),
    inspected_scope=("configured-python-source", "pydantic-models", "validation-calls"),
    languages_formats=("python",),
    evidence_kinds=("python-ast-pattern", "source-location", "declared-contract"),
    evaluation_maturity=EvaluationMaturity.SYNTHETIC_ONLY,
)


def _pydantic_rule_id(complaint: PydanticComplaint) -> str:
    for entry in ALPHUS_COMPLAINT_CONTRACTS[0].entries:
        if entry.emitter == "pydantic-practices" and entry.tag.complaint == complaint:
            return entry.tag.rule_id
    raise ValueError(f"unknown Pydantic complaint {complaint!r}")


_DUMP_METHODS: Final = frozenset({"model_dump", "model_dump_json"})
_VALIDATION_METHODS: Final = frozenset(
    {"model_validate", "model_validate_json", "validate_python", "validate_json"}
)
_V1_DECORATORS: Final = frozenset(
    {
        "pydantic.validator",
        "pydantic.root_validator",
        "pydantic.v1.validator",
        "pydantic.v1.root_validator",
    }
)
_V1_FUNCTIONS: Final = frozenset({"pydantic.parse_obj_as", "pydantic.v1.parse_obj_as"})
_V1_METHODS: Final = frozenset(
    {"parse_obj", "parse_raw", "parse_file", "from_orm", "dict", "json", "schema"}
)
_FASTAPI_FACTORY_NAMES: Final = frozenset(
    {
        "fastapi.FastAPI",
        "fastapi.APIRouter",
        "fastapi.applications.FastAPI",
        "fastapi.routing.APIRouter",
    }
)
_FASTAPI_ROUTE_METHODS: Final = frozenset(
    {"get", "put", "post", "delete", "options", "head", "patch", "trace", "api_route"}
)


def _names(target: ast.expr) -> set[str]:
    match target:
        case ast.Name(id=name):
            return {name}
        case ast.Tuple(elts=items) | ast.List(elts=items):
            return {name for item in items for name in _names(item)}
        case _:
            return set()


def _contains_dump(expression: ast.AST, dumped: AbstractSet[str]) -> bool:
    for node in ast.walk(expression):
        match node:
            case ast.Call(func=ast.Attribute(attr=method)) if method in _DUMP_METHODS:
                return True
            case ast.Name(id=name, ctx=ast.Load()) if name in dumped:
                return True
            case _:
                pass
    return False


def _literal_bool(value: ast.expr) -> bool:
    match value:
        case ast.Constant(value=bool()):
            return True
        case _:
            return False


class _DumpFlow(ast.NodeVisitor):
    """Follow visible local assignments in one function, without nested scopes."""

    def __init__(self, dumped: AbstractSet[str] = frozenset()) -> None:
        self.dumped: set[str] = set(dumped)
        self.lines: set[int] = set()
        self.reachable = True

    def visit_statements(self, statements: Sequence[ast.stmt]) -> None:
        """Visit a suite only until its path terminates."""
        for statement in statements:
            if not self.reachable:
                break
            self.visit(statement)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Nested functions have their own local assignment state."""

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        """A nested class is another source scope."""

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        targets = {name for target in node.targets for name in _names(target)}
        if _contains_dump(node.value, self.dumped):
            self.dumped.update(targets)
        else:
            self.dumped.difference_update(targets)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is None:
            return
        self.visit(node.value)
        targets = _names(node.target)
        if _contains_dump(node.value, self.dumped):
            self.dumped.update(targets)
        else:
            self.dumped.difference_update(targets)

    def visit_If(self, node: ast.If) -> None:
        """Analyze exclusive arms independently, retaining only common state."""
        if not self.reachable:
            return
        self.visit(node.test)
        incoming = self.dumped.copy()
        body_flow = _DumpFlow(incoming.copy())
        body_flow.visit_statements(node.body)
        self.lines.update(body_flow.lines)

        if node.orelse:
            else_flow = _DumpFlow(incoming.copy())
            else_flow.visit_statements(node.orelse)
            self.lines.update(else_flow.lines)
            if body_flow.reachable and else_flow.reachable:
                self.dumped = body_flow.dumped & else_flow.dumped
            elif body_flow.reachable:
                self.dumped = body_flow.dumped
            elif else_flow.reachable:
                self.dumped = else_flow.dumped
            else:
                # No path reaches statements after this conditional.
                self.dumped = set()
                self.reachable = False
        else:
            # The path where the condition is false preserves the incoming state.
            self.dumped = (
                body_flow.dumped & incoming if body_flow.reachable else incoming
            )

    def visit_Try(self, node: ast.Try) -> None:
        """Keep handler termination local and merge reachable try paths."""
        if not self.reachable:
            return
        incoming = self.dumped.copy()
        body_flow = _DumpFlow(incoming.copy())
        body_flow.visit_statements(node.body)
        self.lines.update(body_flow.lines)

        paths: list[_DumpFlow] = []
        if body_flow.reachable:
            else_flow = _DumpFlow(body_flow.dumped.copy())
            else_flow.visit_statements(node.orelse)
            self.lines.update(else_flow.lines)
            if else_flow.reachable:
                paths.append(else_flow)

        for handler in node.handlers:
            handler_flow = _DumpFlow(incoming.copy())
            handler_flow.visit_statements(handler.body)
            self.lines.update(handler_flow.lines)
            if handler_flow.reachable:
                paths.append(handler_flow)

        if not paths:
            self.dumped = set()
            self.reachable = False
            return

        common_dumped = paths[0].dumped.copy()
        for path in paths[1:]:
            common_dumped.intersection_update(path.dumped)
        self.dumped = common_dumped
        if node.finalbody:
            final_flow = _DumpFlow(self.dumped.copy())
            final_flow.visit_statements(node.finalbody)
            self.lines.update(final_flow.lines)
            self.dumped = final_flow.dumped
            self.reachable = final_flow.reachable

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        self.reachable = False

    def visit_Raise(self, node: ast.Raise) -> None:
        self.generic_visit(node)
        self.reachable = False

    def visit_Call(self, node: ast.Call) -> None:
        match node.func:
            case ast.Attribute(attr=method) if method in _VALIDATION_METHODS:
                values = (*node.args, *(keyword.value for keyword in node.keywords))
                if any(_contains_dump(value, self.dumped) for value in values):
                    self.lines.add(node.lineno)
            case _:
                pass
        self.generic_visit(node)


def _dump_revalidation_lines(module: ast.Module) -> list[int]:
    lines: set[int] = set()
    for node in ast.walk(module):
        match node:
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                flow = _DumpFlow()
                flow.visit_statements(node.body)
                lines.update(flow.lines)
            case _:
                pass
    return sorted(lines)


def _explicit_frozen(node: ast.ClassDef, aliases: ImportAliases) -> bool:
    # A class keyword is a supported Pydantic v2 configuration form.
    if any(
        keyword.arg == "frozen" and _literal_bool(keyword.value)
        for keyword in node.keywords
    ):
        return True
    for statement in node.body:
        match statement:
            case ast.Assign(targets=targets, value=value) if any(
                "model_config" in _names(target) for target in targets
            ):
                pass
            case ast.AnnAssign(target=ast.Name(id="model_config"), value=value):
                pass
            case _:
                continue
        match value:
            case ast.Call(func=function, keywords=keywords) if (
                canonical_expression_name(function, aliases) == "pydantic.ConfigDict"
            ):
                if any(
                    item.arg == "frozen" and _literal_bool(item.value)
                    for item in keywords
                ):
                    return True
            case ast.Dict(keys=keys, values=values):
                if any(
                    _frozen_entry(key, item)
                    for key, item in zip(keys, values, strict=True)
                ):
                    return True
            case _:
                pass
    return False


def _frozen_entry(key: ast.expr | None, value: ast.expr) -> bool:
    match (key, value):
        case (ast.Constant(value="frozen"), ast.Constant(value=bool())):
            return True
        case _:
            return False


def _model_base(
    base: ast.expr, aliases: ImportAliases, local_models: AbstractSet[str]
) -> bool:
    if canonical_expression_name(base, aliases) in {
        "pydantic.BaseModel",
        "pydantic.v1.BaseModel",
    }:
        return True
    match base:
        case ast.Name(id=name):
            return name in local_models
        case _:
            return False


def _implicit_mutability_lines(module: ast.Module) -> list[int]:
    aliases = import_aliases(module)
    local_models: set[str] = set()
    lines: list[int] = []
    for node in module.body:
        match node:
            case ast.ClassDef():
                if not any(
                    _model_base(base, aliases, local_models) for base in node.bases
                ):
                    continue
                local_models.add(node.name)
                if not _explicit_frozen(node, aliases):
                    lines.append(node.lineno)
            case _:
                pass
    return lines


def _model_names(module: ast.Module, aliases: ImportAliases) -> set[str]:
    models: set[str] = set()
    for node in module.body:
        match node:
            case ast.ClassDef(name=name, bases=bases) if any(
                _model_base(base, aliases, models) for base in bases
            ):
                models.add(name)
            case _:
                pass
    return models


class _ScopeNamesAndCalls(ast.NodeVisitor):
    """Collect same-scope calls and bindings without entering child scopes."""

    def __init__(self, methods: AbstractSet[str]) -> None:
        self.methods = methods
        self.calls: list[ast.Call] = []
        self.bound_names: set[str] = set()

    def visit_Name(self, node: ast.Name) -> None:
        match node.ctx:
            case ast.Store() | ast.Del():
                self.bound_names.add(node.id)
            case _:
                pass

    def visit_Call(self, node: ast.Call) -> None:
        match node.func:
            case ast.Attribute(attr=method) if method in self.methods:
                self.calls.append(node)
            case _:
                pass
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        self.bound_names.update(
            alias.asname or alias.name.split(".")[0] for alias in node.names
        )

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.bound_names.update(
            alias.asname or alias.name for alias in node.names if alias.name != "*"
        )

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self.bound_names.add(node.name)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self.bound_names.add(node.name)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.bound_names.add(node.name)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        """A lambda is a child scope with independent local bindings."""


def _binding_names(statements: Sequence[ast.stmt]) -> set[str]:
    visitor = _ScopeNamesAndCalls(frozenset())
    for statement in statements:
        visitor.visit(statement)
    return visitor.bound_names


def _update_model_aliases(
    statement: ast.stmt, aliases: AbstractSet[str], models: AbstractSet[str]
) -> set[str]:
    updated = set(aliases)
    match statement:
        case ast.Assign(targets=targets, value=ast.Name(id=source)):
            names = {name for target in targets for name in _names(target)}
            updated.difference_update(names)
            if source in aliases or source in models:
                updated.update(names)
        case ast.Assign(targets=targets):
            updated.difference_update(
                name for target in targets for name in _names(target)
            )
        case ast.AnnAssign(target=target, value=ast.Name(id=source)):
            names = _names(target)
            updated.difference_update(names)
            if source in aliases or source in models:
                updated.update(names)
        case ast.AnnAssign(target=target):
            updated.difference_update(_names(target))
        case ast.AugAssign(target=target):
            updated.difference_update(_names(target))
        case _:
            pass
    return updated


def _scan_model_call_statements(
    statements: Sequence[ast.stmt],
    aliases: AbstractSet[str],
    models: AbstractSet[str],
    methods: AbstractSet[str],
    update_required: bool,
    *,
    top_level: bool = False,
) -> set[int]:
    lines: set[int] = set()
    model_aliases = set(aliases)
    for statement in statements:
        match statement:
            case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                model_aliases = model_aliases.difference({name})
                continue
            case ast.ClassDef(name=name) if top_level and name in models:
                model_aliases = model_aliases.union({name})
                continue
            case ast.ClassDef(name=name):
                model_aliases = model_aliases.difference({name})
                continue
            case _:
                pass
        visitor = _ScopeNamesAndCalls(methods)
        visitor.visit(statement)
        match statement:
            case ast.Assign() | ast.AnnAssign():
                direct_assignment = True
            case _:
                direct_assignment = False
        uncertain: set[str] = set()
        if not direct_assignment:
            uncertain = model_aliases.intersection(visitor.bound_names)
        for call in visitor.calls:
            match call.func:
                case ast.Attribute(value=ast.Name(id=receiver), attr=method) if (
                    receiver in model_aliases and receiver not in uncertain
                ):
                    if (
                        update_required
                        and method == "model_copy"
                        and not any(
                            keyword.arg == "update" for keyword in call.keywords
                        )
                    ):
                        continue
                    lines.add(call.lineno)
                case _:
                    pass
        model_aliases = _update_model_aliases(statement, model_aliases, models)
        if not direct_assignment:
            model_aliases = model_aliases.difference(visitor.bound_names)
    return lines


def _function_model_call_lines(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    models: AbstractSet[str],
    methods: AbstractSet[str],
    *,
    model_method: bool,
    update_required: bool,
) -> set[int]:
    arguments = [
        *node.args.posonlyargs,
        *node.args.args,
        *node.args.kwonlyargs,
    ]
    local_names = _binding_names(node.body)
    aliases = set(models).difference(local_names)
    for argument in arguments:
        match argument.annotation:
            case ast.Name(id=name) if name in models:
                aliases.add(argument.arg)
            case _:
                pass
    if model_method and arguments and arguments[0].arg in {"self", "cls"}:
        aliases.add(arguments[0].arg)
    return _scan_model_call_statements(
        node.body, aliases, models, methods, update_required
    )


def _model_method_lines(
    module: ast.Module,
    models: AbstractSet[str],
    methods: AbstractSet[str],
    *,
    update_required: bool = False,
) -> list[int]:
    lines = _scan_model_call_statements(
        module.body,
        set(models),
        models,
        methods,
        update_required,
        top_level=True,
    )
    model_method_nodes: set[ast.FunctionDef | ast.AsyncFunctionDef] = set()
    for statement in module.body:
        match statement:
            case ast.ClassDef(name=name, body=body) if name in models:
                for member in body:
                    match member:
                        case ast.FunctionDef() | ast.AsyncFunctionDef():
                            model_method_nodes.add(member)
                        case _:
                            pass
            case _:
                pass
    for node in ast.walk(module):
        match node:
            case ast.FunctionDef() | ast.AsyncFunctionDef():
                lines.update(
                    _function_model_call_lines(
                        node,
                        models,
                        methods,
                        model_method=node in model_method_nodes,
                        update_required=update_required,
                    )
                )
            case _:
                pass
    return sorted(lines)


def _new_api_lines(
    module: ast.Module, models: AbstractSet[str], method: str
) -> list[int]:
    return _model_method_lines(
        module,
        models,
        frozenset({method}),
        update_required=method == "model_copy",
    )


def _deprecated_v1_lines(
    module: ast.Module, aliases: ImportAliases, models: AbstractSet[str]
) -> list[int]:
    lines = set(_model_method_lines(module, models, _V1_METHODS))
    for node in ast.walk(module):
        match node:
            case (
                ast.FunctionDef(decorator_list=decorators)
                | ast.AsyncFunctionDef(decorator_list=decorators)
            ):
                deprecated = [
                    decorator
                    for decorator in decorators
                    if _decorator_name(decorator, aliases) in _V1_DECORATORS
                ]
                lines.update(decorator.lineno for decorator in deprecated)
            case ast.ClassDef(name=name, body=body) if name in models:
                for statement in body:
                    match statement:
                        case ast.ClassDef(name="Config", lineno=line):
                            lines.add(line)
                        case _:
                            pass
            case ast.Call(func=function, lineno=line) if (
                canonical_expression_name(function, aliases) in _V1_FUNCTIONS
            ):
                lines.add(line)
            case _:
                pass
    return sorted(lines)


def _decorator_name(decorator: ast.expr, aliases: ImportAliases) -> str | None:
    match decorator:
        case ast.Call(func=function):
            return canonical_expression_name(function, aliases)
        case _:
            return canonical_expression_name(decorator, aliases)


def _field_positional_lines(
    module: ast.Module, aliases: ImportAliases, models: AbstractSet[str]
) -> list[int]:
    lines: set[int] = set()
    for statement in module.body:
        match statement:
            case ast.ClassDef(name=name, body=body) if name in models:
                pass
            case _:
                continue
        for field in body:
            match field:
                case ast.AnnAssign(annotation=annotation, value=value):
                    expressions = [annotation]
                    if value is not None:
                        expressions.append(value)
                case _:
                    continue
            for expression in expressions:
                for node in ast.walk(expression):
                    match node:
                        case ast.Call(
                            func=function,
                            args=args,
                            keywords=keywords,
                            lineno=line,
                        ) if (
                            canonical_expression_name(function, aliases)
                            == "pydantic.Field"
                            and args
                            and not any(
                                keyword.arg == "default" for keyword in keywords
                            )
                        ):
                            lines.add(line)
                        case _:
                            pass
    return sorted(lines)


def _static_mutable_default_factory_lines(
    module: ast.Module, aliases: ImportAliases, models: AbstractSet[str]
) -> list[int]:
    """Find Pydantic fields whose factory is exactly built-in list or dict."""
    lines: set[int] = set()
    for module_index, statement in enumerate(module.body):
        match statement:
            case ast.ClassDef(name=name, body=body) if name in models:
                pass
            case _:
                continue
        for field_index, field in enumerate(body):
            match field:
                case ast.AnnAssign(annotation=annotation, value=value):
                    expressions = [annotation]
                    if value is not None:
                        expressions.append(value)
                case _:
                    continue
            for expression in expressions:
                for node in ast.walk(expression):
                    match node:
                        case ast.Call(func=function, keywords=keywords) if (
                            canonical_expression_name(function, aliases)
                            in {"pydantic.Field", "pydantic.fields.Field"}
                        ):
                            pass
                        case _:
                            continue
                    factory = next(
                        (
                            keyword.value
                            for keyword in keywords
                            if keyword.arg == "default_factory"
                        ),
                        None,
                    )
                    match factory:
                        case ast.Name(id=name) if (
                            name in {"list", "dict"}
                            and not _scope_binds_name(module.body[:module_index], name)
                            and not _scope_binds_name(body[:field_index], name)
                        ):
                            lines.add(field.lineno)
                        case ast.Name() | ast.Attribute() if canonical_expression_name(
                            factory, aliases
                        ) in {"builtins.list", "builtins.dict"}:
                            lines.add(field.lineno)
                        case _:
                            pass
    return sorted(lines)


class _ScopeBindings(ast.NodeVisitor):
    """Collect bindings in one execution scope, excluding nested scopes."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.bound = False

    def visit_Name(self, node: ast.Name) -> None:
        match node:
            case ast.Name(id=name, ctx=ast.Store() | ast.Del()) if name == self.name:
                self.bound = True
            case _:
                pass

    def visit_Import(self, node: ast.Import) -> None:
        self.bound |= _binds_name(node, self.name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.bound |= _binds_name(node, self.name)

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.bound |= node.name == self.name
        # These expressions execute in the containing scope; the function body
        # executes later in a separate local scope.
        for expression in (
            *node.decorator_list,
            *node.args.defaults,
            *node.args.kw_defaults,
        ):
            if expression is not None:
                self.visit(expression)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.bound |= node.name == self.name
        for expression in (
            *node.decorator_list,
            *node.bases,
            *(item.value for item in node.keywords),
        ):
            self.visit(expression)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for expression in (*node.args.defaults, *node.args.kw_defaults):
            if expression is not None:
                self.visit(expression)

    def _visit_comprehension_generators(
        self, generators: Sequence[ast.comprehension]
    ) -> None:
        for generator in generators:
            self.visit(generator.iter)
            for condition in generator.ifs:
                self.visit(condition)

    def visit_ListComp(self, node: ast.ListComp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.elt)

    def visit_SetComp(self, node: ast.SetComp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.elt)

    def visit_GeneratorExp(self, node: ast.GeneratorExp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.elt)

    def visit_DictComp(self, node: ast.DictComp) -> None:
        self._visit_comprehension_generators(node.generators)
        self.visit(node.key)
        self.visit(node.value)


def _scope_binds_name(statements: Sequence[ast.stmt], name: str) -> bool:
    """Check bindings in a scope without mistaking nested locals for globals."""
    visitor = _ScopeBindings(name)
    for statement in statements:
        visitor.visit(statement)
    return visitor.bound


def _validator_can_fallthrough(statements: Sequence[ast.stmt]) -> bool:
    """Return true only for simple suites with a reachable implicit exit."""
    for statement in statements:
        match statement:
            case ast.Return() | ast.Raise():
                return False
            case ast.If(body=body, orelse=orelse):
                body_falls_through = _validator_can_fallthrough(body)
                else_falls_through = (
                    True if not orelse else _validator_can_fallthrough(orelse)
                )
                if body_falls_through or else_falls_through:
                    continue
                return False
            case (
                ast.For()
                | ast.AsyncFor()
                | ast.While()
                | ast.Try()
                | ast.Match()
                | ast.With()
                | ast.AsyncWith()
            ):
                return False
            case _:
                pass
    return True


def _validator_fallthrough_lines(
    module: ast.Module, aliases: ImportAliases
) -> list[int]:
    lines: list[int] = []
    accepted = {"pydantic.field_validator", "pydantic.model_validator"}
    for node in ast.walk(module):
        match node:
            case ast.FunctionDef(decorator_list=decorators, body=body, lineno=line):
                pass
            case ast.AsyncFunctionDef(
                decorator_list=decorators, body=body, lineno=line
            ):
                pass
            case _:
                continue
        if any(
            _decorator_name(decorator, aliases) in accepted for decorator in decorators
        ) and _validator_can_fallthrough(body):
            lines.append(line)
    return sorted(lines)


def _fastapi_owners(module: ast.Module, aliases: ImportAliases) -> set[str]:
    owners: set[str] = set()
    for statement in module.body:
        match statement:
            case ast.Assign(targets=targets, value=ast.Call(func=function)):
                if (
                    canonical_expression_name(function, aliases)
                    in _FASTAPI_FACTORY_NAMES
                ):
                    for target in targets:
                        match target:
                            case ast.Name(id=name):
                                owners.add(name)
                            case _:
                                pass
            case ast.AnnAssign(target=ast.Name(id=name), value=ast.Call(func=function)):
                if (
                    canonical_expression_name(function, aliases)
                    in _FASTAPI_FACTORY_NAMES
                ):
                    owners.add(name)
            case _:
                pass
    return owners


def _external_models(
    module: ast.Module,
    aliases: ImportAliases,
    models: AbstractSet[str],
    configured: AbstractSet[str],
) -> set[str]:
    declared_classes = {
        node.name for node in module.body if isinstance(node, ast.ClassDef)
    }
    # Explicit configuration can select models that inherit an imported custom
    # Pydantic base which this single-file scan cannot resolve.
    external = set(models).intersection(configured) | declared_classes.intersection(
        configured
    )
    owners = _fastapi_owners(module, aliases)
    for node in module.body:
        match node:
            case ast.FunctionDef(decorator_list=decorators, returns=returns, args=args):
                pass
            case ast.AsyncFunctionDef(
                decorator_list=decorators, returns=returns, args=args
            ):
                pass
            case _:
                continue
        is_route = False
        exposed_expressions: list[ast.expr] = []
        for decorator in decorators:
            match decorator:
                case ast.Call(
                    func=ast.Attribute(value=ast.Name(id=owner), attr=method),
                    keywords=keywords,
                ) if owner in owners and method in _FASTAPI_ROUTE_METHODS:
                    is_route = True
                    exposed_expressions.extend(
                        keyword.value
                        for keyword in keywords
                        if keyword.arg in {"response_model", "responses"}
                    )
                case _:
                    continue
        if not is_route:
            continue
        if returns is not None:
            exposed_expressions.append(returns)
        exposed_expressions.extend(
            argument.annotation
            for argument in [
                *args.posonlyargs,
                *args.args,
                *args.kwonlyargs,
            ]
            if argument.annotation is not None
        )
        for expression in exposed_expressions:
            for candidate in ast.walk(expression):
                match candidate:
                    case ast.Name(id=name) if name in models:
                        external.add(name)
                    case _:
                        pass
    classes: dict[str, ast.ClassDef] = {}
    for node in module.body:
        match node:
            case ast.ClassDef(name=name):
                classes[name] = node
            case _:
                pass
    pending = list(external)
    while pending:
        model = classes.get(pending.pop())
        if model is None:
            continue
        for base in model.bases:
            match base:
                case ast.Name(id=name) if name in models and name not in external:
                    external.add(name)
                    pending.append(name)
                case _:
                    pass
        for statement in model.body:
            match statement:
                case ast.AnnAssign(annotation=annotation):
                    for candidate in ast.walk(annotation):
                        match candidate:
                            case ast.Name(id=name) if (
                                name in models and name not in external
                            ):
                                external.add(name)
                                pending.append(name)
                            case _:
                                pass
                case _:
                    pass
    return external


def _field_has_description(expression: ast.AST, aliases: ImportAliases) -> bool:
    for node in ast.walk(expression):
        match node:
            case ast.Call(func=function, keywords=keywords) if (
                canonical_expression_name(function, aliases)
                in {"pydantic.Field", "pydantic.fields.Field"}
            ):
                pass
            case _:
                continue
        description = next(
            (keyword.value for keyword in keywords if keyword.arg == "description"),
            None,
        )
        if description is not None and _descriptive_expression(description):
            return True
        for keyword in keywords:
            if keyword.arg != "json_schema_extra":
                continue
            match keyword.value:
                case ast.Dict() as extra if _dict_has_description(extra):
                    return True
                case ast.Dict():
                    pass
                case _:
                    return True
    return False


def _descriptive_expression(value: ast.expr) -> bool:
    match value:
        case ast.Constant(value=str() as description):
            return bool(description.strip())
        case ast.Constant():
            return False
        case _:
            return True


def _dict_has_description(value: ast.Dict) -> bool:
    for key, item in zip(value.keys, value.values, strict=True):
        match key:
            case ast.Constant(value="description") if _descriptive_expression(item):
                return True
            case _:
                pass
    return False


def _dict_values(value: ast.Dict, name: str) -> list[ast.expr]:
    result: list[ast.expr] = []
    for key, item in zip(value.keys, value.values, strict=True):
        match key:
            case ast.Constant(value=key_name) if key_name == name:
                result.append(item)
            case _:
                pass
    return result


def _model_has_schema_description(node: ast.ClassDef, aliases: ImportAliases) -> bool:
    docstring = ast.get_docstring(node, clean=False)
    if docstring and docstring.strip():
        return True
    for statement in node.body:
        value: ast.expr | None = None
        match statement:
            case ast.Assign(targets=targets, value=assigned) if any(
                "model_config" in _names(target) for target in targets
            ):
                value = assigned
            case ast.AnnAssign(target=ast.Name(id="model_config"), value=assigned):
                value = assigned
            case _:
                pass
        if value is None:
            continue
        match value:
            case ast.Dict() as config:
                config_values = _dict_values(config, "json_schema_extra")
            case ast.Call(func=function, keywords=keywords) if (
                canonical_expression_name(function, aliases)
                in {"pydantic.ConfigDict", "pydantic.config.ConfigDict"}
            ):
                config_values = [
                    keyword.value
                    for keyword in keywords
                    if keyword.arg == "json_schema_extra"
                ]
            case _:
                continue
        for config_value in config_values:
            match config_value:
                case ast.Dict() as extra:
                    if _dict_has_description(extra):
                        return True
                case _:
                    return True
    return False


def _external_model_doc_lines(
    module: ast.Module,
    aliases: ImportAliases,
    models: AbstractSet[str],
    configured: AbstractSet[str],
) -> list[tuple[int, str]]:
    external = _external_models(module, aliases, models, configured)
    findings: list[tuple[int, str]] = []
    for node in module.body:
        match node:
            case ast.ClassDef(name=name, body=body, lineno=line) if name in external:
                pass
            case _:
                continue
        if not _model_has_schema_description(node, aliases):
            findings.append(
                (
                    line,
                    "add a class description for this external model's JSON Schema",
                )
            )
        for statement in body:
            match statement:
                case ast.AnnAssign(
                    target=ast.Name(id=field_name),
                    annotation=annotation,
                    value=value,
                    lineno=field_line,
                ):
                    pass
                case _:
                    continue
            if field_name == "model_config" or field_name.startswith("_"):
                continue
            class_variable = False
            for part in ast.walk(annotation):
                match part:
                    case ast.Name() | ast.Attribute() if canonical_expression_name(
                        part, aliases
                    ) in {
                        "typing.ClassVar",
                        "typing_extensions.ClassVar",
                        "pydantic.PrivateAttr",
                    }:
                        class_variable = True
                        break
                    case _:
                        pass
            if class_variable:
                continue
            if _field_has_description(annotation, aliases):
                continue
            if value is not None and _field_has_description(value, aliases):
                continue
            findings.append(
                (
                    field_line,
                    f"add a JSON Schema description for external field {field_name!r}",
                )
            )
    return findings


def _annotation_contains_any(annotation: ast.expr, aliases: ImportAliases) -> bool:
    match annotation:
        case ast.Constant(value=str() as source):
            try:
                annotation = ast.parse(source, mode="eval").body
            except SyntaxError:
                return False
        case _:
            pass
    for node in ast.walk(annotation):
        match node:
            case ast.Name() | ast.Attribute() if canonical_expression_name(
                node, aliases
            ) in {"typing.Any", "typing_extensions.Any"}:
                return True
            case _:
                pass
    return False


def _public_any_lines(
    module: ast.Module, aliases: ImportAliases, models: AbstractSet[str]
) -> list[int]:
    lines: set[int] = set()
    for node in module.body:
        match node:
            case ast.ClassDef(name=name, body=body) if name in models:
                pass
            case _:
                continue
        for statement in body:
            match statement:
                case ast.AnnAssign(
                    target=ast.Name(id=field_name), annotation=annotation
                ) if not field_name.startswith("_"):
                    pass
                case _:
                    continue
            class_variable = False
            for candidate in ast.walk(annotation):
                match candidate:
                    case ast.Name() | ast.Attribute() if canonical_expression_name(
                        candidate, aliases
                    ) in {"typing.ClassVar", "typing_extensions.ClassVar"}:
                        class_variable = True
                        break
                    case _:
                        pass
            if class_variable:
                continue
            if _annotation_contains_any(annotation, aliases):
                lines.add(statement.lineno)
    return sorted(lines)


class _FunctionReturnCollector(ast.NodeVisitor):
    """Collect returns from one function body without entering nested scopes."""

    def __init__(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.function = function
        self.returns: list[ast.Return] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node is self.function:
            for statement in node.body:
                self.visit(statement)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        if node is self.function:
            for statement in node.body:
                self.visit(statement)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Return(self, node: ast.Return) -> None:
        self.returns.append(node)
        self.generic_visit(node)


def _declared_domain_return_dump_lines(
    module: ast.Module,
    contract: PydanticDomainReturnContract,
    aliases: ImportAliases,
) -> list[tuple[int, str]]:
    """Find selected functions returning a dump from their declared model input."""
    selected: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}

    def visit(statements: Sequence[ast.stmt], scope: tuple[str, ...]) -> None:
        for statement in statements:
            match statement:
                case ast.ClassDef(name=name, body=body):
                    visit(body, (*scope, name))
                case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                    key = ".".join((*scope, name))
                    selected.setdefault(key, []).append(statement)
                case _:
                    pass

    visit(module.body, ())
    evidence: set[tuple[int, str]] = set()
    for function in selected.get(contract.function, []):
        if (
            function.returns is None
            or canonical_expression_name(function.returns, aliases) != contract.model
        ):
            continue
        parameters = [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
        parameters.extend(
            parameter
            for parameter in (function.args.vararg, function.args.kwarg)
            if parameter is not None
        )
        model_parameters = {
            parameter.arg
            for parameter in parameters
            if parameter.annotation is not None
            and canonical_expression_name(parameter.annotation, aliases)
            == contract.model
        }
        if not model_parameters:
            continue
        returns = _FunctionReturnCollector(function)
        returns.visit(function)
        for returned in returns.returns:
            match returned.value:
                case ast.Call(
                    func=ast.Attribute(value=ast.Name(id=parameter), attr=method)
                ) if parameter in model_parameters and method in _DUMP_METHODS:
                    evidence.add((returned.lineno, parameter))
                case _:
                    pass
    return sorted(evidence)


_OPAQUE_OUTPUT_NAMES: Final = frozenset(
    {
        "Any",
        "BaseModel",
        "dict",
        "JsonObject",
        "JsonSerializable",
        "JsonValue",
        "Mapping",
        "object",
        "typing.Dict",
        "typing.Any",
        "typing.Mapping",
        "typing_extensions.Any",
        "builtins.object",
        "collections.abc.Mapping",
        "pydantic.BaseModel",
    }
)
_MAPPING_OUTPUT_NAMES: Final = frozenset(
    {
        "dict",
        "typing.Dict",
        "Mapping",
        "typing.Mapping",
        "collections.abc.Mapping",
    }
)
_CONTAINER_OUTPUT_NAMES: Final = frozenset(
    {
        "list",
        "typing.List",
        "Sequence",
        "typing.Sequence",
        "collections.abc.Sequence",
        "tuple",
        "typing.Tuple",
    }
)


def _is_erased_output_annotation(
    annotation: ast.expr, aliases: ImportAliases, *, depth: int = 0
) -> bool:
    """Recognize generic or JSON types that erase a declared output model."""
    if depth >= 8:
        return False
    match annotation:
        case ast.Constant(value=str() as source) if len(source) <= 4096:
            try:
                parsed = ast.parse(source, mode="eval").body
            except (SyntaxError, ValueError, RecursionError):
                return False
            return _is_erased_output_annotation(parsed, aliases, depth=depth + 1)
        case ast.Name() | ast.Attribute():
            name = _annotation_name(annotation, aliases)
            return name in _OPAQUE_OUTPUT_NAMES or (
                name is not None
                and name.rsplit(".", maxsplit=1)[-1]
                in {"JsonObject", "JsonSerializable", "JsonValue"}
            )
        case ast.Subscript(value=container, slice=arguments):
            name = _annotation_name(container, aliases)
            match arguments:
                case ast.Tuple(elts=elements):
                    items = elements
                case _:
                    items = [arguments]
            if name in _MAPPING_OUTPUT_NAMES or name in _CONTAINER_OUTPUT_NAMES:
                return any(
                    _is_erased_output_annotation(item, aliases, depth=depth + 1)
                    for item in items
                )
            return False
        case _:
            return False


def _annotation_name(annotation: ast.expr, aliases: ImportAliases) -> str | None:
    """Resolve imported names, retaining unqualified builtin/type names."""
    name = canonical_expression_name(annotation, aliases)
    if name is not None:
        return name
    if isinstance(annotation, ast.Name):
        return annotation.id
    return None


def _declared_erased_domain_return_lines(
    module: ast.Module,
    contract: PydanticDomainReturnContract,
    aliases: ImportAliases,
) -> list[tuple[int, str]]:
    """Find exact selected APIs whose annotations erase a promised domain result."""
    selected: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}

    def visit(statements: Sequence[ast.stmt], scope: tuple[str, ...]) -> None:
        for statement in statements:
            match statement:
                case ast.ClassDef(name=name, body=body):
                    visit(body, (*scope, name))
                case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                    selected.setdefault(".".join((*scope, name)), []).append(statement)
                case _:
                    pass

    visit(module.body, ())
    evidence: set[tuple[int, str]] = set()
    for function in selected.get(contract.function, []):
        annotation = function.returns
        if annotation is not None and _is_erased_output_annotation(annotation, aliases):
            evidence.add((function.lineno, ast.unparse(annotation)))
    return sorted(evidence)


def _binds_name(node: ast.AST, name: str) -> bool:
    match node:
        case ast.Name(id=bound, ctx=ast.Store() | ast.Del()):
            return bound == name
        case ast.Import(names=items) | ast.ImportFrom(names=items):
            return any(
                item.name == "*" or (item.asname or item.name.split(".")[0]) == name
                for item in items
            )
        case ast.FunctionDef(name=bound) | ast.AsyncFunctionDef(name=bound):
            return bound == name
        case ast.ClassDef(name=bound):
            return bound == name
        case _:
            return False


def _finite_state_selector_lines(
    module: ast.Module, contract: FiniteStateContract, aliases: ImportAliases
) -> list[int]:
    """Find complete raw string decision chains under an explicit closed-set contract."""
    selected: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    def find_functions(statements: Sequence[ast.stmt], scope: tuple[str, ...]) -> None:
        for statement in statements:
            match statement:
                case ast.ClassDef(name=name, body=body):
                    find_functions(body, (*scope, name))
                case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                    if ".".join((*scope, name)) == contract.function:
                        selected.append(statement)
                case _:
                    pass

    find_functions(module.body, ())
    expected = set(contract.values)
    lines: set[int] = set()

    def comparisons(test: ast.expr) -> set[str]:
        match test:
            case ast.Compare(
                left=ast.Name(id=name),
                ops=[ast.Eq()],
                comparators=[ast.Constant(value=str() as value)],
            ) if name == contract.parameter:
                return {value}
            case ast.Compare(
                left=ast.Constant(value=str() as value),
                ops=[ast.Eq()],
                comparators=[ast.Name(id=name)],
            ) if name == contract.parameter:
                return {value}
            case _:
                # Do not collect a nested equality from a compound guard: its
                # other conditions can make the configured values non-exhaustive.
                return set()

    for function in selected:
        parameters = [
            *function.args.posonlyargs,
            *function.args.args,
            *function.args.kwonlyargs,
        ]
        parameter = next(
            (item for item in parameters if item.arg == contract.parameter), None
        )
        if parameter is None or parameter.annotation is None:
            continue
        annotation_name = canonical_expression_name(parameter.annotation, aliases)
        match parameter.annotation:
            case ast.Name(id="str"):
                is_unshadowed_builtin_str = not any(
                    _binds_name(node, "str") for node in ast.walk(module)
                )
            case _:
                is_unshadowed_builtin_str = False
        if annotation_name != "builtins.str" and not is_unshadowed_builtin_str:
            continue
        if any(
            _binds_name(node, contract.parameter)
            for statement in function.body
            for node in ast.walk(statement)
        ):
            continue

        def visit_statements(statements: Sequence[ast.stmt]) -> None:
            for statement in statements:
                match statement:
                    case ast.If():
                        pass
                    case _:
                        continue
                chain = [statement]
                while len(chain[-1].orelse) == 1:
                    match chain[-1].orelse[0]:
                        case ast.If() as elif_statement:
                            chain.append(elif_statement)
                        case _:
                            break
                observed: set[str] = set()
                for item in chain:
                    observed.update(comparisons(item.test))
                if observed == expected:
                    lines.add(chain[-1].lineno)
                for item in chain:
                    visit_statements(item.body)
                    if item is chain[-1]:
                        visit_statements(item.orelse)

        visit_statements(function.body)
    return sorted(lines)


def _known_non_utc_zone(expression: ast.expr, aliases: ImportAliases) -> bool:
    """Recognize only explicit ZoneInfo literals that are plainly non-UTC."""
    match expression:
        case ast.Call(func=func, args=[ast.Constant(value=str() as zone)], keywords=[]):
            name = canonical_expression_name(func, aliases)
            return name in {
                "zoneinfo.ZoneInfo",
                "backports.zoneinfo.ZoneInfo",
            } and zone.upper() not in {
                "UTC",
                "ETC/UTC",
                "GMT",
                "ETC/GMT",
                "ETC/GMT0",
                "ETC/GMT-0",
                "ETC/GMT+0",
                "ETC/UCT",
                "ETC/GREENWICH",
                "GMT0",
                "GMT+0",
                "GMT-0",
                "GREENWICH",
                "UCT",
                "UNIVERSAL",
                "ETC/UNIVERSAL",
                "ZULU",
                "ETC/ZULU",
                "Z",
            }
        case _:
            return False


def _is_known_utc_zone(expression: ast.expr, aliases: ImportAliases) -> bool:
    match expression:
        case ast.Name() | ast.Attribute() if canonical_expression_name(
            expression, aliases
        ) in {
            "datetime.timezone.utc",
            "datetime.UTC",
        }:
            return True
        case ast.Call(func=function, args=[ast.Constant(value=str() as zone)]) if (
            canonical_expression_name(function, aliases)
            in {"zoneinfo.ZoneInfo", "backports.zoneinfo.ZoneInfo"}
        ):
            return zone.upper() in {
                "UTC",
                "ETC/UTC",
                "GMT",
                "ETC/GMT",
                "ETC/GMT0",
                "ETC/GMT-0",
                "ETC/GMT+0",
                "ETC/UCT",
                "ETC/GREENWICH",
                "GMT0",
                "GMT+0",
                "GMT-0",
                "GREENWICH",
                "UCT",
                "UNIVERSAL",
                "ETC/UNIVERSAL",
                "ZULU",
                "ETC/ZULU",
                "Z",
            }
        case _:
            return False


def _contains_utc_astimezone(
    expression: ast.expr, aliases: ImportAliases, target: ast.Call
) -> bool:
    """Recognize UTC only when it is the final explicit timezone conversion."""
    match expression:
        case ast.Call(
            func=ast.Attribute(value=receiver, attr="astimezone"),
            args=args,
            keywords=keywords,
        ):
            zone = (
                args[0]
                if args
                else next((item.value for item in keywords if item.arg == "tz"), None)
            )
            if zone is None:
                return False
            reaches_target = receiver is target or _contains_utc_astimezone(
                receiver, aliases, target
            )
            return reaches_target and _is_known_utc_zone(zone, aliases)
        case _:
            return False


class _SelectedFunctionCallCollector(ast.NodeVisitor):
    """Collect calls in one selected function, skipping nested lexical scopes."""

    def __init__(self, function: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.function = function
        self.calls: list[ast.Call] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        if node is self.function:
            for statement in node.body:
                self.visit(statement)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        if node is self.function:
            for statement in node.body:
                self.visit(statement)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        return

    def visit_Lambda(self, node: ast.Lambda) -> None:
        return

    def visit_Call(self, node: ast.Call) -> None:
        self.calls.append(node)
        self.generic_visit(node)


def _utc_persistence_lines(
    module: ast.Module, contract: UtcPersistenceContract, aliases: ImportAliases
) -> list[int]:
    selected: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    def visit(statements: Sequence[ast.stmt], scope: tuple[str, ...]) -> None:
        for statement in statements:
            match statement:
                case ast.ClassDef(name=name, body=body):
                    visit(body, (*scope, name))
                case ast.FunctionDef(name=name) | ast.AsyncFunctionDef(name=name):
                    if ".".join((*scope, name)) == contract.function:
                        selected.append(statement)
                case _:
                    pass

    visit(module.body, ())
    lines: set[int] = set()
    for function in selected:
        calls = _SelectedFunctionCallCollector(function)
        calls.visit(function)
        for call in calls.calls:
            if (
                canonical_expression_name(call.func, aliases) != contract.call
                and ast.unparse(call.func) != contract.call
            ):
                continue
            argument = next(
                (item.value for item in call.keywords if item.arg == contract.keyword),
                None,
            )
            if argument is None:
                continue
            for capture in ast.walk(argument):
                match capture:
                    case ast.Call(func=function):
                        pass
                    case _:
                        continue
                if canonical_expression_name(function, aliases) not in {
                    "datetime.datetime.now",
                    "datetime.now",
                }:
                    continue
                zone = next(
                    (item.value for item in capture.keywords if item.arg == "tz"),
                    capture.args[0] if capture.args else None,
                )
                if (
                    zone is not None
                    and _known_non_utc_zone(zone, aliases)
                    and not _contains_utc_astimezone(argument, aliases, capture)
                ):
                    lines.add(call.lineno)
    return sorted(lines)


def pydantic_practice_findings(
    source: str, policy: PydanticPracticePolicy, *, path: str = "<source>"
) -> list[Finding]:
    """Report selected Pydantic validation and declaration practices."""
    module = ast.parse(source, filename=path)
    aliases = import_aliases(module)
    models = _model_names(module, aliases)
    findings: list[Finding] = []
    for contract in policy.domain_return_contracts:
        if contract.path != path:
            continue
        model_is_declared = contract.model in models or (
            contract.model.rsplit(".", maxsplit=1)[-1] in policy.external_model_names
        )
        if not model_is_declared:
            continue
        for line, parameter in _declared_domain_return_dump_lines(
            module, contract, aliases
        ):
            findings.append(
                Finding(
                    rule_id=_pydantic_rule_id("model-dump-domain-return"),
                    path=path,
                    line=line,
                    severity=policy.domain_return_severity,
                    message=(
                        f"Selected domain-return contract {contract.function} "
                        f"declares {contract.model}, but returns a dump of the "
                        f"declared model parameter {parameter}. Review whether "
                        "serialization belongs at an I/O boundary; this advisory "
                        "does not prove the conversion is unsafe."
                    ),
                )
            )
        for line, annotation in _declared_erased_domain_return_lines(
            module, contract, aliases
        ):
            findings.append(
                Finding(
                    rule_id=_pydantic_rule_id("erased-domain-output"),
                    path=path,
                    line=line,
                    severity=policy.domain_return_severity,
                    message=(
                        f"Selected domain-output contract {contract.function} "
                        f"names {contract.model}, but its return annotation "
                        f"{annotation} erases that result schema. Return the "
                        "validated domain record through its consumers and "
                        "serialize only at an I/O boundary; this advisory "
                        "depends on the declared contract and does not infer "
                        "external API compatibility."
                    ),
                )
            )
    for contract in policy.finite_state_contracts:
        if contract.path != path:
            continue
        for line in _finite_state_selector_lines(module, contract, aliases):
            findings.append(
                Finding(
                    rule_id=_pydantic_rule_id("finite-state-string-selector"),
                    path=path,
                    line=line,
                    severity="info",
                    message=(
                        f"Selected finite-state contract for {contract.function}"
                        f".{contract.parameter} declares {contract.values!r}, but a"
                        " complete branch chain compares raw strings; consider a"
                        " Literal, Enum/StrEnum, or validated finite type. This"
                        " advisory uses only the declared values and does not infer"
                        " a domain from repeated literals."
                    ),
                )
            )
    for contract in policy.utc_persistence_contracts:
        if contract.path != path:
            continue
        for line in _utc_persistence_lines(module, contract, aliases):
            findings.append(
                Finding(
                    rule_id=_pydantic_rule_id("non-utc-persistence"),
                    path=path,
                    line=line,
                    severity="warning",
                    message=(
                        f"Declared UTC persistence call {contract.call} receives a "
                        "timestamp captured in a known non-UTC zone; normalize the "
                        "aware value with astimezone(timezone.utc) or configure its "
                        "validated boundary."
                    ),
                )
            )
    if policy.report_dump_revalidation:
        findings.extend(
            Finding(
                rule_id=_pydantic_rule_id("dump-revalidation"),
                path=path,
                line=line,
                severity="warning",
                message=(
                    "a model dump appears to be validated again; review whether "
                    "this boundary needs a second validation"
                ),
            )
            for line in _dump_revalidation_lines(module)
        )
    if policy.require_explicit_frozen:
        findings.extend(
            Finding(
                rule_id=_pydantic_rule_id("implicit-mutability"),
                path=path,
                line=line,
                severity="warning",
                message="declare frozen=True or frozen=False on this Pydantic model",
            )
            for line in _implicit_mutability_lines(module)
        )
    optional_rules: tuple[_OptionalFindingRule, ...] = (
        _OptionalFindingRule(
            policy.report_deprecated_v1_apis,
            "deprecated-v1-api",
            _deprecated_v1_lines(module, aliases, models),
            "review this Pydantic v1 API before migrating to v2",
        ),
        _OptionalFindingRule(
            policy.report_unvalidated_construct,
            "unvalidated-construct",
            _new_api_lines(module, models, "model_construct"),
            "model_construct bypasses validation; use only with trusted, prevalidated data",
        ),
        _OptionalFindingRule(
            policy.report_unvalidated_copy_update,
            "unvalidated-copy-update",
            _new_api_lines(module, models, "model_copy"),
            "model_copy(update=...) does not validate updated values",
        ),
        _OptionalFindingRule(
            policy.report_validator_fallthrough,
            "validator-fallthrough",
            _validator_fallthrough_lines(module, aliases),
            "this Pydantic validator may reach its end without returning a value",
        ),
        _OptionalFindingRule(
            policy.report_field_positional_default,
            "field-positional-default",
            _field_positional_lines(module, aliases, models),
            "use Field(default=...) to make the field default explicit",
        ),
        _OptionalFindingRule(
            policy.prefer_static_mutable_defaults,
            "static-mutable-default-factory",
            _static_mutable_default_factory_lines(module, aliases, models),
            (
                "prefer a direct static list or dict default here; Pydantic copies "
                "unhashable defaults per model instance, so a factory is not required "
                "for isolation"
            ),
        ),
        _OptionalFindingRule(
            policy.report_custom_init,
            "custom-init",
            manual_model_validation_lines(module, models),
            (
                "review this custom Pydantic initializer; use a validator or "
                "model_post_init when possible"
            ),
        ),
    )
    for rule in optional_rules:
        if rule.enabled:
            findings.extend(
                Finding(
                    rule_id=_pydantic_rule_id(rule.complaint),
                    path=path,
                    line=line,
                    severity="info"
                    if rule.complaint
                    in {
                        "field-positional-default",
                        "static-mutable-default-factory",
                        "custom-init",
                    }
                    else "warning",
                    message=rule.message,
                )
                for line in rule.lines
            )
    if policy.report_unconstrained_any and any(
        matches_path(path, pattern) for pattern in policy.public_model_paths
    ):
        findings.extend(
            Finding(
                rule_id=_pydantic_rule_id("public-unconstrained-any"),
                path=path,
                line=line,
                severity="warning",
                message=(
                    "replace or explicitly review Any in this designated public "
                    "Pydantic field"
                ),
            )
            for line in _public_any_lines(module, aliases, models)
        )
    if policy.report_external_model_docs:
        findings.extend(
            Finding(
                rule_id=_pydantic_rule_id("external-schema-documentation"),
                path=path,
                line=line,
                severity="info",
                message=message,
            )
            for line, message in _external_model_doc_lines(
                module, aliases, models, set(policy.external_model_names)
            )
        )
    return sorted(findings, key=lambda finding: (finding.line or 0, finding.rule_id))


def check_pydantic_practices(
    root: Path, paths: Iterable[Path], policy: PydanticPracticePolicy
) -> list[Finding]:
    """Analyze only Python files selected by the caller's repository policy."""
    checkout = root.resolve(strict=True)
    findings: list[Finding] = []
    for relative in sorted(paths):
        name = relative.as_posix()
        if relative.suffix not in policy.extensions or any(
            matches_path(name, pattern) for pattern in policy.exclude
        ):
            continue
        source = read_python_source(checkout / relative)
        findings.extend(pydantic_practice_findings(source, policy, path=name))
    return findings


def run_pydantic_practices_rule(
    root: Path, paths: Sequence[Path], config: QualityGateConfig
) -> list[Finding]:
    """Adapt the feature-owned policy to the built-in runner contract."""
    return check_pydantic_practices(
        root,
        paths,
        require_policy(config.checks.pydantic_practices, "pydantic_practices"),
    )


def resolve_pydantic_practices_policy(
    config: QualityGateConfig,
) -> PydanticPracticePolicy:
    """Resolve the strict pydantic practices policy from validated config."""
    return require_policy(config.checks.pydantic_practices, "pydantic_practices")


def run_pydantic_practices_feature(
    root: Path, paths: Sequence[Path], policy: PydanticPracticePolicy
) -> list[Finding]:
    """Run this framework review with its feature-owned policy type."""
    return check_pydantic_practices(root, paths, policy)


ALPHUS_FEATURE: Final = FindingBuiltinFeature(
    definition=ALPHUS_CHECK,
    morphology=ALPHUS_MORPHOLOGY,
    runner=run_pydantic_practices_feature,
    policy_resolver=resolve_pydantic_practices_policy,
)
