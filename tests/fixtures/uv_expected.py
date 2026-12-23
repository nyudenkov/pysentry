"""Writes expected.json next to a fixture's uv.lock: the package sets uv itself derives from it.

    python3 tests/fixtures/uv_expected.py tests/fixtures/per-group-scope tests/fixtures/uv-workspace/*/

The tests compare PySentry with these sets instead of with hand-written ones. `cargo test` reads
only expected.json, so uv is needed just to regenerate it. The metadata command is a uv preview
feature: checked with uv 0.14.0. Its raw output holds absolute paths, so it is not stored.
"""

import json
import subprocess
import sys
from pathlib import Path

LOCAL_SOURCES = {"virtual", "editable", "directory"}


def load(project):
    command = ["uv", "workspace", "metadata", "--frozen", "--offline"]
    command += ["--output-version", "preview", "--preview-features", "workspace-metadata"]
    result = subprocess.run(command, cwd=project, check=True, capture_output=True, text=True)
    return json.loads(result.stdout)


def closure(graph, start):
    seen, stack = set(), list(start)
    while stack:
        node = stack.pop()
        if node not in seen:
            seen.add(node)
            stack += dependencies(graph, node)
    return seen


def dependencies(graph, node):
    return [dependency["id"] for dependency in graph[node]["dependencies"]]


def third_party(graph, nodes):
    """`name==version` of the packages that are not local to the workspace.

    A dependency with an extra points at a node of its own, which stands for the package too.
    """
    kinds = ((graph[node], graph[node]["kind"]) for node in nodes)
    packages = [node for node, kind in kinds if kind == "package" or "extra" in kind]
    return sorted(
        {
            f"{package['name']}=={package['version']}"
            for package in packages
            if not (isinstance(package["source"], dict) and LOCAL_SOURCES & set(package["source"]))
        }
    )


def expected(metadata):
    graph = metadata["resolution"]
    roots = {member["id"] for member in metadata.get("members", [])} | {metadata["workspace"]["id"]}
    roots &= set(graph)
    groups, extras = {}, set()
    for root in roots:
        for group in graph[root].get("dependency_groups", []):
            groups.setdefault(group["name"], set()).add(group["id"])
        extras |= {extra["id"] for extra in graph[root].get("optional_dependencies", [])}
    declaring = roots.union(extras, *groups.values())
    return {
        "all": third_party(graph, graph),
        "production": third_party(graph, closure(graph, roots)),
        "direct": third_party(graph, {d for node in declaring for d in dependencies(graph, node)}),
        "groups": {
            name: third_party(graph, closure(graph, nodes))
            for name, nodes in sorted(groups.items())
        },
    }


for project in map(Path, sys.argv[1:]):
    text = json.dumps(expected(load(project)), indent=2)
    (project / "expected.json").write_text(text + "\n")
