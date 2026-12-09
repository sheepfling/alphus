# Alphus documentation map

Start with [installation and first use](../README.md#install), then choose the
path that matches the repository being checked.

| Need                                                      | Read                                        |
| --------------------------------------------------------- | ------------------------------------------- |
| Built-in check architecture | [0.0.3 migration plan](BUILTIN-CHECK-ARCHITECTURE.md) |
| Understand rule morphology and evidence maturity      | [Rule morphology](MORPHOLOGY.md)             |
| Choose language bundles and configure one profile         | [Consumer profiles](CONSUMER-PROFILES.md)   |
| Understand installed native tools and their configuration | [Subtools](SUBTOOLS.md)                     |
| Plan and apply available fixes                            | [Fixes](FIXES.md)                           |
| Run independent quality checks concurrently               | [Parallel execution](PARALLEL-EXECUTION.md) |
| Analyze gate history across repositories                   | [History analytics](QUALITY-HISTORY-ANALYTICS.md) |
| Export profile evidence and inspect early failures          | [Profile reporting](REPORTING.md)            |
| Check Python stubs in an isolated target                  | [Stub package CI](STUB-PACKAGE-CI.md)       |
| Suggest explicitly mapped third-party typing stubs        | [Typing stub suggestions](TYPING-STUB-SUGGESTIONS.md) |
| Reuse CI integrations across providers                    | [CI integrations](CI-INTEGRATIONS.md)       |
| Check C++ source, builds, and artifacts                   | [C++ quality](CPP-QUALITY.md)               |
| Check one generated PDF's structure                        | [PDF structural check](PDF-QUALITY.md)       |
| Check Git ignores or historical repository artifacts      | [Repository hygiene](REPOSITORY-HYGIENE.md) |
| Understand shared text and file-size measurements          | [Source hygiene](SOURCE-HYGIENE.md)         |
| Review Python source and framework checks                | [Review guides](review/README.md)            |
| Review semantic patchwork advisories and their evidence  | [Semantic patchwork](review/semantic-patchwork/README.md) |
| Review test, input, source-family, and framework checks   | [Review checks](review/README.md)            |
| Audit declared source-to-test execution evidence             | [Coverage contracts](review/SOURCE-TEST-COVERAGE.md) |
| Review test, input, source-family, and framework checks   | [Review checks](review/README.md)           |
| Audit consumer-selected lint suppression reasons          | [Lint suppressions](LINT-SUPPRESSIONS.md)   |
| Review one handwritten matrix-product pattern             | [Numerical reuse](NUMERICAL-REUSE.md)         |
| Review shell labels in Markdown examples                  | [Markdown shell fences](MARKDOWN-SHELL-FENCES.md) |
| Detect docs/default drift                                   | [Docs/config drift](DOCUMENTATION-CONFIG-COUPLING.md) |
| Separate machine CLI contracts from presentation policy     | [Python CLI policy](CLI-POLICY.md)                    |
| Gate cyclomatic complexity across Python, C/C++, and JS    | [Cyclomatic complexity](CYCLOMATIC-COMPLEXITY.md) |
| Review checkout-dependent pyproject paths | [Configuration paths](CONFIG-PATHS.md) |
| Select native pytest-style checks on test files           | [Pytest-style review](PYTEST-STYLE.md)          |
| Review positional argument interfaces                      | [Positional interfaces](POSITIONAL-INTERFACES.md) |
| Add FastAPI-specific static checks                        | [FastAPI quality](FASTAPI-QUALITY.md)        |
| Map common lint intents to native rules                   | [Common lint intents](COMMON-LINT-INTENTS.md) |
| Verify Alphus with its own policy                         | [Self-check](SELF-CHECK.md)                 |

## How the pieces fit

[Architecture](ARCHITECTURE.md) defines current package ownership and runtime
boundaries. The [built-in check architecture](BUILTIN-CHECK-ARCHITECTURE.md)
is the design entry point for the 0.0.3 registration and compatibility
migration. [Extensibility](EXTENSIBILITY.md) explains current extension
contracts. [Version support](VERSION-SUPPORT.md)
lists the supported Python and dependency ranges. [Installability](INSTALLABILITY.md)
records wheel and editable-install checks.

The root [`quality-gates.toml`](../quality-gates.toml) configures Alphus's
own self-check. Files named `quality-gates.toml` under `examples/` are
consumer starting points; tests load some of them as fixtures. They are
not part of the root self-check configuration.

The C++ checker implementations ship in `src/alphus/gates/cpp/`. Their
detailed evidence contracts live in [the C++ guide index](cpp/README.md),
and sample JSON policy inputs live under
[`examples/cpp/policies/`](../examples/cpp/policies/).

- [Environment propagation review](ENVIRONMENT-BOUNDARY.md) and its
  [synthetic regression recipe](ENVIRONMENT-BOUNDARY-RECIPE.md).
