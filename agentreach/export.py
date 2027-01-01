"""Render an analysis as a graph: networkx, Mermaid, Neo4j Cypher, JSON."""
from __future__ import annotations

import hashlib
import json
import re

import networkx as nx

from .analyze import _short

CATEGORY_ICON = {"destroy": "🔥", "secrets": "🔑", "privesc": "⬆", "read": "📄", "write": "✏",
                 "exposure": "🌐", "persistence": "⚓", "code_exec": "⚙", "defense_evasion": "🙈", "recon": "🔍"}


def build_graph(report: dict, reach_kind: str = "tool_reach") -> nx.DiGraph:
    g = nx.DiGraph()
    for a in report["agents"]:
        agent_id = f"agent:{a['name']}"
        g.add_node(agent_id, kind="agent", label=a["name"])
        for t in a["tools"]:
            tid = f"tool:{a['name']}/{t['name']}"
            g.add_node(tid, kind="tool", label=t["name"], untrusted=t["untrusted_output"])
            if t["untrusted_output"]:
                src = f"input:{a['name']}/{t['name']}"
                g.add_node(src, kind="input", label=f"untrusted content via {t['name']}")
                g.add_edge(src, agent_id, kind="injects")
            g.add_edge(agent_id, tid, kind="calls")
            principal = t.get("principal") or a.get("principal")
            if principal:
                g.add_node(f"principal:{principal}", kind="principal", label=_short(principal))
                g.add_edge(tid, f"principal:{principal}", kind="runs_as",
                           actions=",".join(t["actions"][:6]))
        for ident in a["identities"]:
            r = ident[reach_kind]
            for path in r["paths"]:
                for hop in path:
                    dst = hop["to"]
                    dst_id = f"principal:{dst.replace(' (policy rewritten)', '')}"
                    g.add_node(f"principal:{hop['from']}", kind="principal", label=_short(hop["from"]))
                    g.add_node(dst_id, kind="principal", label=_short(dst_id.split(":", 1)[1]))
                    if dst.endswith("(policy rewritten)"):
                        g.nodes[dst_id]["rewritable"] = True
                    g.add_edge(f"principal:{hop['from']}", dst_id, kind="escalates", technique=hop["technique"])
            via_principal = {}
            for gr in r["grant_list"]:
                holder = gr["via"].replace("escalated:", "")
                via_principal.setdefault((holder, gr["resource"]), set()).add(gr["category"])
            for (holder, res), cats in via_principal.items():
                if res == "*" or not (cats - {"recon"}):
                    continue
                rid = f"resource:{res}"
                g.add_node(rid, kind="resource", label=_short(res))
                g.add_edge(f"principal:{holder}", rid, kind="can", categories=",".join(sorted(cats)))
    return g


def _mid(node: str) -> str:
    kind, _, rest = node.partition(":")
    slug = re.sub(r"[^A-Za-z0-9]", "_", rest)[-24:]
    return f"{kind[:3]}_{hashlib.sha1(node.encode()).hexdigest()[:8]}_{slug}"


def to_mermaid(g: nx.DiGraph, max_resources: int = 25) -> str:
    shapes = {"input": ('[/', '/]'), "agent": ('([', '])'), "tool": ('[', ']'),
              "principal": ('{{', '}}'), "resource": ('[(', ')]')}
    lines = ["flowchart LR"]
    res_nodes = [n for n, d in g.nodes(data=True) if d["kind"] == "resource"][:max_resources]
    keep = {n for n, d in g.nodes(data=True) if d["kind"] != "resource"} | set(res_nodes)
    for n, d in g.nodes(data=True):
        if n not in keep:
            continue
        o, c = shapes[d["kind"]]
        label = d["label"].replace('"', "'")
        if d.get("rewritable"):
            label += " ⚠ policy rewritable"
        lines.append(f'  {_mid(n)}{o}"{label}"{c}')
    for u, v, d in g.edges(data=True):
        if u not in keep or v not in keep:
            continue
        if d["kind"] == "escalates":
            lines.append(f'  {_mid(u)} == "{d["technique"]}" ==> {_mid(v)}')
        elif d["kind"] == "can":
            cats = " ".join(CATEGORY_ICON.get(c, c) + c for c in d["categories"].split(",") if c != "recon")
            lines.append(f'  {_mid(u)} -. "{cats}" .-> {_mid(v)}')
        elif d["kind"] == "injects":
            lines.append(f'  {_mid(u)} -- "prompt injection" --> {_mid(v)}')
        else:
            lines.append(f"  {_mid(u)} --> {_mid(v)}")
    lines += ["  classDef input fill:#fde2e1,stroke:#c0392b", "  classDef principal fill:#fff4d6,stroke:#b7791f",
              "  classDef resource fill:#e3f2fd,stroke:#1565c0"]
    for kind in ("input", "principal", "resource"):
        ids = [_mid(n) for n, d in g.nodes(data=True) if d["kind"] == kind and n in keep]
        if ids:
            lines.append(f"  class {','.join(ids)} {kind}")
    return "\n".join(lines)


def to_cypher(g: nx.DiGraph) -> str:
    def esc(s: str) -> str:
        return str(s).replace("\\", "\\\\").replace("'", "\\'")

    out = []
    for n, d in g.nodes(data=True):
        label = d["kind"].capitalize()
        props = ", ".join(f"{k}: '{esc(v)}'" for k, v in {**d, "id": n}.items() if k != "kind")
        out.append(f"MERGE (:{label} {{{props}}});")
    for u, v, d in g.edges(data=True):
        rel = d["kind"].upper()
        props = ", ".join(f"{k}: '{esc(val)}'" for k, val in d.items() if k != "kind")
        out.append(f"MATCH (a {{id: '{esc(u)}'}}), (b {{id: '{esc(v)}'}}) MERGE (a)-[:{rel} {{{props}}}]->(b);")
    return "\n".join(out)


def to_json(g: nx.DiGraph) -> str:
    return json.dumps(nx.node_link_data(g, edges="links"), indent=2)
