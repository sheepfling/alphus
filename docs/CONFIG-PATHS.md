# Review filesystem paths in pyproject.toml

A path such as `../other-checkout/src` in Pyright's `extraPaths` can make
type-checking depend on files that a fresh checkout doesn't have. It can
also make Pyright see a dependency API that the installed package lacks.
`config-paths` is an opt-in, report-only Alphus check for specific filesystem
fields. It doesn't use the Python and JavaScript `path-discovery` heuristic.

## Run it

Copy or adapt the
[consumer policy](../examples/consumer/config-paths/quality-gates.toml):

```shell
alphus --root . --config quality-gates.toml --rule config-paths --json
```

The check uses the selected Git inventory. Include all relevant pyprojects
if nested package ownership matters. Its boundary is the inventory root by
default; `workspace_root = "python"` narrows inspection and containment to
that repository-relative directory. Nothing outside the inventory root can
be added to this boundary. The directory containing each `pyproject.toml`
is its package directory. An inventoried nested pyproject establishes
another package within its parent.

| Configuration | Inspected paths |
| --- | --- |
| Pyright paths | `extraPaths`, `extends`, `stubPath`, `typeshedPath`, and `venvPath` |
| Pyright environments | `executionEnvironments[].root` and `executionEnvironments[].extraPaths` |
| pytest | `pythonpath` in either `[tool.pytest.ini_options]` or `[tool.pytest]` |
| Setuptools | Values in `package-dir`, and `packages.find.where` |
| Hatch | `build.targets.wheel.packages` under `tool.hatch` |
| Dependencies | Local direct references in project, optional, and dependency groups, including uv's legacy dev list |
| Tool sources | Explicit path sources in uv and Poetry, including Poetry groups |
| uv workspaces | Workspace member paths and path-valued `workspace` sources; Boolean `workspace = true` is not a path |

Both Pyright execution-environment fields are relative to the pyproject
directory, not to the execution environment's `root`. The check uses the
normal project/config directory as the base for each tool. It doesn't
simulate command-line config overrides, tool config inheritance, or glob
matches. Relative `file:` URIs are malformed and not interpreted as paths;
use explicit relative path settings where the package tool supports them.

## Interpret and fix warnings

- **Host-bound path:** Absolute POSIX and Windows paths, UNC paths,
  drive-relative Windows paths such as `C:src`, Windows-rooted paths such as
  `\src`, and home-relative paths depend on the host. Use a checkout-relative
  path or an installed dependency.
- **Workspace escape:** Normalized paths must stay in the selected workspace.
  Parent steps that stay inside the workspace are allowed. The check does not
  require the referenced path to exist.
- **Cross-package import or package discovery:** An import search path or
  build discovery setting shouldn't silently substitute another package's
  checkout. Scope package discovery to its own tree. Declare and install a
  dependency instead of adding its `src/` path. For a monorepo, use the
  package manager's workspace support or a declared in-workspace path
  dependency. A Pyright execution-environment `root` may select another
  package within the workspace; its extra import paths are still checked.
- **Undeclared uv path source:** `tool.uv.sources` configures how to resolve a
  name; it does not add that dependency. Declare the name in a dependency
  list as well. Sources in a uv workspace root can be inherited by its
  members. At that root, the check reviews each path's containment but
  doesn't assume the dependency must also appear in the root manifest.

For example, from `apps/client/pyproject.toml`, `src/../generated` stays in
the package. `../shared/src` in `extraPaths` crosses a package boundary even
if both are in the same checkout. A declared local dependency can
legitimately use `../shared` within the workspace. Check the resulting setup
by running type checks and imports against an installed package in a fresh
checkout without the neighboring source tree or a custom `PYTHONPATH`.

Warnings identify the exact TOML key (and array index, where applicable)
and the value. The structured parser doesn't expose source spans for parsed
values, so the finding's line is unset. Malformed/unreadable manifests
receive a separate advisory. Default warning severity does not fail the
default error threshold. The rule analyzes declared path strings lexically,
recognizing POSIX and Windows separators on either host. It doesn't expand
variables or globs, follow target symlinks, prove installability, rewrite
files, or validate unrelated TOML strings and remote URLs.

References: [Pyright configuration][pyright], [pytest configuration][pytest],
[uv dependency sources][uv], [Poetry dependency specification][poetry],
[Setuptools package discovery][setuptools], and [Hatch build config][hatch].

[pyright]: https://github.com/microsoft/pyright/blob/main/docs/configuration.md
[pytest]: https://docs.pytest.org/en/stable/reference/customize.html
[uv]: https://docs.astral.sh/uv/concepts/projects/dependencies/
[poetry]: https://python-poetry.org/docs/dependency-specification/
[setuptools]: https://setuptools.pypa.io/en/latest/userguide/package_discovery.html
[hatch]: https://hatch.pypa.io/latest/config/build/
