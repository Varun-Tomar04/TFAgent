"""
Graph Blast-Radius Scanner
==========================
Builds a directed dependency graph from a Terraform plan's `configuration`
block and computes transitive blast radius for resources being destroyed
or force-replaced.

Per-resource scanners (Checkov, tfsec, etc.) cannot produce these findings —
"this resource has 12 transitive dependents that will break" requires graph
traversal, not config inspection. That gap is what this scanner fills.

The scanner is also exposed to the agent layer via `compute_blast_radius()`
so the agent can inspect the dependency graph for any specific resource
during its investigation.
"""

from collections import defaultdict, deque
from typing import Iterable


class GraphScanner:

    SEVERITY_THRESHOLDS = [
        # (rule_id, min_dependents, severity, title_template)
        ("GRAPH-001", 20, "critical", "Destroy of {address} cascades to {count} transitive dependents"),
        ("GRAPH-002", 10, "high",     "Destroy of {address} cascades to {count} transitive dependents"),
        ("GRAPH-003", 5,  "medium",   "Destroy of {address} cascades to {count} transitive dependents"),
    ]
    REPLACE_HIGH_THRESHOLD = 10  # GRAPH-004

    # ------------------------------------------------------------------ #
    #  Public API                                                          #
    # ------------------------------------------------------------------ #

    def scan(self, plan: dict) -> list:
        """Run the scanner across the full plan and emit findings."""
        graph = self._build_dependency_graph(plan)
        if not graph["nodes"]:
            return []

        findings = []
        for change in plan.get("resource_changes", []):
            address = change.get("address")
            if not address:
                continue
            actions = change.get("change", {}).get("actions", [])
            is_destroy = ("delete" in actions) and ("create" not in actions)
            is_replace = ("delete" in actions) and ("create" in actions)
            if not (is_destroy or is_replace):
                continue

            radius = self._compute_radius_from_graph(graph, address)
            count = radius["dependent_count"]

            if is_destroy:
                rule = self._pick_destroy_rule(count)
                if rule is None:
                    continue
                rule_id, severity, title_tpl = rule
                findings.append(self._build_finding(
                    rule_id=rule_id,
                    severity=severity,
                    title=title_tpl.format(address=address, count=count),
                    description=self._describe_destroy(address, radius),
                    address=address,
                    radius=radius,
                    rule_name="reduce_blast_radius",
                ))
            elif is_replace and count >= self.REPLACE_HIGH_THRESHOLD:
                findings.append(self._build_finding(
                    rule_id="GRAPH-004",
                    severity="high",
                    title=f"Force-replacement of {address} risks {count} transitive dependents",
                    description=self._describe_replace(address, radius),
                    address=address,
                    radius=radius,
                    rule_name="use_create_before_destroy",
                ))

        return findings

    def compute_blast_radius(self, plan: dict, address: str) -> dict:
        """
        Public tool exposed to the agent: return the blast radius for a
        single resource address. Always returns a dict (never raises) so
        the agent gets a clean response even when the address is unknown.
        """
        graph = self._build_dependency_graph(plan)
        if address not in graph["nodes"]:
            return {
                "address": address,
                "found":   False,
                "error":   "address not present in dependency graph",
                "direct_dependents":     [],
                "transitive_dependents": [],
                "depth":                 0,
                "dependent_count":       0,
            }
        radius = self._compute_radius_from_graph(graph, address)
        radius["found"] = True
        return radius

    # ------------------------------------------------------------------ #
    #  Graph construction                                                  #
    # ------------------------------------------------------------------ #

    def _build_dependency_graph(self, plan: dict) -> dict:
        """
        Build a reverse-edge graph: dependents[A] = set of nodes that depend
        on A. Walking dependents from a node X gives the blast radius of
        destroying X.

        Sources of edges:
          1. configuration.root_module.resources[].expressions (and nested
             objects) — `references` arrays naming other resources.
          2. configuration.root_module.module_calls (recursive into child
             modules).

        Each resource address from `resource_changes` is added as a node so
        the graph captures the full plan even when configuration data is
        partial.
        """
        nodes = set()
        dependents = defaultdict(set)  # reverse edges: target -> set of dependents

        for change in plan.get("resource_changes", []):
            addr = change.get("address")
            if addr:
                nodes.add(addr)

        config = plan.get("configuration", {}) or {}
        root = config.get("root_module", {}) or {}

        self._walk_module(root, prefix="", nodes=nodes, dependents=dependents)

        return {"nodes": nodes, "dependents": dependents}

    def _walk_module(self, module: dict, prefix: str, nodes: set, dependents: dict) -> None:
        for resource in module.get("resources", []) or []:
            address = self._resource_address(resource, prefix)
            if not address:
                continue
            nodes.add(address)
            for ref in self._extract_references(resource.get("expressions", {}) or {}):
                resolved = self._resolve_reference(ref, prefix)
                if not resolved or resolved == address:
                    continue
                nodes.add(resolved)
                dependents[resolved].add(address)

        for call_name, call in (module.get("module_calls", {}) or {}).items():
            child_prefix = f"{prefix}module.{call_name}." if not prefix else f"{prefix}module.{call_name}."
            for ref in self._extract_references(call.get("expressions", {}) or {}):
                resolved = self._resolve_reference(ref, prefix)
                if resolved:
                    nodes.add(resolved)
            child = call.get("module", {}) or {}
            self._walk_module(child, prefix=child_prefix, nodes=nodes, dependents=dependents)

    def _resource_address(self, resource: dict, prefix: str) -> str:
        """Build the fully-qualified address for a resource inside a module."""
        addr = resource.get("address")
        if addr:
            return f"{prefix}{addr}" if prefix else addr
        rtype = resource.get("type")
        rname = resource.get("name")
        if rtype and rname:
            base = f"{rtype}.{rname}"
            return f"{prefix}{base}" if prefix else base
        return ""

    def _extract_references(self, node) -> Iterable[str]:
        """Recursively yield every string in any `references` array within a config tree."""
        if isinstance(node, dict):
            refs = node.get("references")
            if isinstance(refs, list):
                for r in refs:
                    if isinstance(r, str):
                        yield r
            for k, v in node.items():
                if k == "references":
                    continue
                yield from self._extract_references(v)
        elif isinstance(node, list):
            for item in node:
                yield from self._extract_references(item)

    def _resolve_reference(self, ref: str, prefix: str) -> str:
        """
        Convert a Terraform reference token into a normalized resource address.
        Strips attribute suffixes (e.g. `aws_s3_bucket.data.id` -> `aws_s3_bucket.data`),
        ignores variable/local/data references, and applies the module prefix.
        """
        if not isinstance(ref, str):
            return ""
        head = ref.split(".")
        if len(head) < 2:
            return ""
        if head[0] in ("var", "local", "each", "count", "path", "terraform"):
            return ""
        if head[0] == "data":
            if len(head) < 3:
                return ""
            base = ".".join(head[:3])
        elif head[0] == "module":
            if len(head) < 3:
                return ""
            base = ".".join(head[:3])
        else:
            base = ".".join(head[:2])
        return f"{prefix}{base}" if prefix else base

    # ------------------------------------------------------------------ #
    #  Traversal                                                           #
    # ------------------------------------------------------------------ #

    def _compute_radius_from_graph(self, graph: dict, address: str) -> dict:
        dependents = graph["dependents"]
        direct = sorted(dependents.get(address, set()))

        visited = {address}
        depth_of = {address: 0}
        order = []
        queue = deque([address])
        while queue:
            current = queue.popleft()
            for dep in dependents.get(current, ()):  # cycle-safe via visited
                if dep in visited:
                    continue
                visited.add(dep)
                depth_of[dep] = depth_of[current] + 1
                order.append(dep)
                queue.append(dep)

        max_depth = max(depth_of.values()) if depth_of else 0
        return {
            "address":               address,
            "direct_dependents":     direct,
            "transitive_dependents": order,
            "depth":                 max_depth,
            "dependent_count":       len(order),
        }

    # ------------------------------------------------------------------ #
    #  Finding helpers                                                     #
    # ------------------------------------------------------------------ #

    def _pick_destroy_rule(self, count: int):
        for rule_id, threshold, severity, title_tpl in self.SEVERITY_THRESHOLDS:
            if count >= threshold:
                return rule_id, severity, title_tpl
        return None

    def _build_finding(self, rule_id, severity, title, description, address, radius, rule_name):
        return {
            "id":          rule_id,
            "scanner":     "graph",
            "severity":    severity,
            "title":       title,
            "description": description,
            "resource":    address,
            "rule":        rule_name,
            "detail": {
                "direct_dependents":     radius["direct_dependents"],
                "transitive_dependents": radius["transitive_dependents"],
                "depth":                 radius["depth"],
                "dependent_count":       radius["dependent_count"],
            },
        }

    def _describe_destroy(self, address: str, radius: dict) -> str:
        sample = ", ".join(radius["transitive_dependents"][:5])
        more = "" if radius["dependent_count"] <= 5 else f" (and {radius['dependent_count'] - 5} more)"
        return (
            f"Destroying `{address}` will transitively impact {radius['dependent_count']} "
            f"resource(s) at up to depth {radius['depth']}: {sample}{more}. "
            "Consider splitting into a multi-stage apply, adding a `prevent_destroy` "
            "lifecycle rule, or migrating dependents first."
        )

    def _describe_replace(self, address: str, radius: dict) -> str:
        sample = ", ".join(radius["transitive_dependents"][:5])
        more = "" if radius["dependent_count"] <= 5 else f" (and {radius['dependent_count'] - 5} more)"
        return (
            f"`{address}` is being force-replaced. {radius['dependent_count']} dependent "
            f"resource(s) may break during the replace window: {sample}{more}. "
            "Use a `create_before_destroy` lifecycle block or migrate dependents in advance."
        )
