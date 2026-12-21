"""
graph_builder.py — Builds streamlit-agraph Nodes, Edges and Config
from a scan result dict produced by urlscan_pivot.py.

Layout is computed once in Python (networkx) and handed to the browser as
fixed x/y coordinates with physics switched off, so the graph never moves
when you click, queue or inspect nodes. Filters hide nodes without
re-laying-out the rest.

Node visual key:
  Red ellipse            — origin domain
  Orange diamond         — SHA256 hash (only when "show hashes" is on)
  Blue ellipse           — related site
  Orange-border ellipse  — high-confidence cluster member
  Green ellipse          — site currently in the selection queue
  Coloured fill          — group (ASN or HC cluster) when grouping is on
"""

import math
from collections import Counter, defaultdict
from itertools import combinations

import networkx as nx
from streamlit_agraph import Node, Edge, Config

from webgraph.urlscan_pivot import HIGH_CONF_THRESHOLD

GROUP_OPTIONS = ["None", "ASN", "HC cluster"]

# Light fills for group colouring (border still shows HC / queued status).
GROUP_PALETTE = [
    "#dbeafe", "#fce7f3", "#dcfce7", "#fef9c3",
    "#ede9fe", "#ffedd5", "#cffafe", "#fee2e2",
]
OTHER_COLOR = "#f1f5f9"
MAX_GROUPS  = len(GROUP_PALETTE)

# Canvas half-extents (px) that a ~250-node graph is scaled to; larger
# graphs are spread out proportionally so density stays readable.
_HALF_W, _HALF_H, _BASE_NODES = 520, 320, 250
_SEED = 7
MAX_LINKS_PER_SITE = 3   # strongest site-to-site links drawn per site


# ─────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────

def _origin_variants(origin: str) -> set[str]:
    return {origin, f"www.{origin}", origin.removeprefix("www.")}


def _sites(data: dict) -> dict:
    """Related sites, excluding origin variants."""
    origin = data["domain"].lower().strip()
    skip = _origin_variants(origin)
    return {d: m for d, m in data["domain_meta"].items()
            if d.lower().strip() not in skip}


def max_shared(data: dict) -> int:
    """Largest number of shared hashes on any site (upper bound for the filter slider)."""
    sites = _sites(data)
    return max((len(m.get("shared_hashes", [])) for m in sites.values()), default=1)


def _site_pairs(sites: dict) -> Counter:
    """Count shared hashes for every pair of sites (via an inverted index)."""
    by_hash: dict[str, list[str]] = defaultdict(list)
    for dom, meta in sites.items():
        for h in meta.get("shared_hashes", []):
            by_hash[h].append(dom)
    pairs: Counter = Counter()
    for doms in by_hash.values():
        for a, b in combinations(sorted(doms), 2):
            pairs[(a, b)] += 1
    return pairs


def group_sites(data: dict, group_by: str) -> tuple[dict, dict]:
    """
    Assign every related site to a group.

    Returns (site_group, palette):
      site_group: { domain → group label }
      palette:    { group label → colour } for the largest groups; anything
                  else is labelled "Other" and uses OTHER_COLOR.
    """
    sites = _sites(data)
    if group_by == "ASN":
        raw = {d: (m.get("asn") or "unknown") for d, m in sites.items()}
    elif group_by == "HC cluster":
        # Connected components of high-confidence sites that share >= threshold hashes
        parent = {d: d for d, m in sites.items() if m.get("high_confidence")}

        def find(x):
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x

        for (a, b), n in _site_pairs(sites).items():
            if n >= HIGH_CONF_THRESHOLD and a in parent and b in parent:
                parent[find(a)] = find(b)
        roots = {d: find(d) for d in parent}
        sizes = Counter(roots.values())
        order = {r: i + 1 for i, (r, _) in enumerate(sizes.most_common())}
        raw = {d: (f"Cluster {order[roots[d]]}" if d in roots else "Unclustered")
               for d in sites}
    else:
        return {}, {}

    counts = Counter(g for g in raw.values() if g not in ("unknown", "Unclustered"))
    top = [g for g, _ in counts.most_common(MAX_GROUPS)]
    palette = {g: GROUP_PALETTE[i] for i, g in enumerate(top)}
    site_group = {d: (g if g in palette else "Other") for d, g in raw.items()}
    palette["Other"] = OTHER_COLOR
    return site_group, palette


# ─────────────────────────────────────────────────────────────────
# LAYOUT (computed once, cached by the caller)
# ─────────────────────────────────────────────────────────────────

def _layout_graph(data: dict, show_hashes: bool) -> nx.Graph:
    sites = _sites(data)
    origin_id = f"origin::{data['domain'].lower().strip()}"
    G = nx.Graph()
    G.add_node(origin_id)
    for dom in sites:
        G.add_node(f"site::{dom}")
    if show_hashes:
        for h in data["hashes"]:
            G.add_node(f"hash::{h}")
            G.add_edge(origin_id, f"hash::{h}", weight=1.0)
        for dom, meta in sites.items():
            for h in meta.get("shared_hashes", []):
                if h in data["hashes"]:
                    G.add_edge(f"hash::{h}", f"site::{dom}", weight=1.0)
    else:
        for dom, meta in sites.items():
            n = len(meta.get("shared_hashes", []))
            G.add_edge(origin_id, f"site::{dom}", weight=0.3 + 0.2 * n)
        for (a, b), n in _site_pairs(sites).items():
            if n >= 2:
                G.add_edge(f"site::{a}", f"site::{b}", weight=float(n))
    return G


def compute_layout(data: dict, group_by: str, show_hashes: bool) -> dict:
    """Deterministic { node_id → (x, y) } in pixels for the FULL graph."""
    G = _layout_graph(data, show_hashes)
    origin_id = f"origin::{data['domain'].lower().strip()}"
    n = G.number_of_nodes()

    if group_by == "None" or n < 3:
        pos = nx.spring_layout(G, weight="weight", seed=_SEED,
                               iterations=200, k=1.6 / math.sqrt(n))
    else:
        site_group, _ = group_sites(data, group_by)
        groups: dict[str, list[str]] = defaultdict(list)
        for node in G.nodes:
            if node.startswith("site::"):
                groups[site_group.get(node[6:], "Other")].append(node)
        if show_hashes:  # a hash joins the group most of its sites are in
            for node in G.nodes:
                if node.startswith("hash::"):
                    gs = Counter(site_group.get(s[6:], "Other")
                                 for s in G.neighbors(node) if s.startswith("site::"))
                    groups[gs.most_common(1)[0][0] if gs else "Other"].append(node)
        names = sorted(groups, key=lambda g: (-len(groups[g]), g))
        total = sum(len(v) for v in groups.values()) or 1
        radius = 1.0 + 0.12 * len(names)
        pos = {origin_id: (0.0, 0.0)}
        for i, g in enumerate(names):
            members = groups[g]
            ang = 2 * math.pi * i / len(names)
            cx, cy = radius * math.cos(ang), radius * math.sin(ang)
            r = 0.2 + 0.6 * math.sqrt(len(members) / total)
            sub = G.subgraph(members)
            if len(members) == 1:
                local = {members[0]: (0.0, 0.0)}
            else:
                local = nx.spring_layout(sub, weight="weight", seed=_SEED,
                                         iterations=150, k=1.6 / math.sqrt(len(members)))
            for node, (x, y) in local.items():
                pos[node] = (cx + r * x, cy + r * y)

    # Scale to canvas, spreading big graphs out so density stays constant
    xs = [p[0] for p in pos.values()]; ys = [p[1] for p in pos.values()]
    span_x = (max(xs) - min(xs)) or 1.0; span_y = (max(ys) - min(ys)) or 1.0
    mid_x = (max(xs) + min(xs)) / 2;     mid_y = (max(ys) + min(ys)) / 2
    spread = max(1.0, math.sqrt(n / _BASE_NODES))
    return {
        node: (round((x - mid_x) / span_x * 2 * _HALF_W * spread, 1),
               round((y - mid_y) / span_y * 2 * _HALF_H * spread, 1))
        for node, (x, y) in pos.items()
    }


def get_layout(data: dict, group_by: str, show_hashes: bool, cache: dict) -> dict:
    """Cached wrapper around compute_layout. `cache` is a dict the caller keeps alive."""
    key = (data["domain"], len(data["domain_meta"]), len(data["hashes"]),
           group_by, show_hashes)
    if key not in cache:
        cache[key] = compute_layout(data, group_by, show_hashes)
    return cache[key]


# ─────────────────────────────────────────────────────────────────
# VISIBILITY (filters + focus)
# ─────────────────────────────────────────────────────────────────

def visible_sites(data: dict, min_shared: int, focus_node: str | None,
                  show_hashes: bool) -> set[str]:
    """Domains that pass the strength filter and (optionally) the focus filter."""
    sites = _sites(data)
    vis = {d for d, m in sites.items() if len(m.get("shared_hashes", [])) >= min_shared}
    if focus_node and focus_node.startswith("site::"):
        dom = focus_node[6:]
        mine = set(sites.get(dom, {}).get("shared_hashes", []))
        near = {d for d, m in sites.items() if mine & set(m.get("shared_hashes", []))}
        vis = (vis & near) | ({dom} if dom in sites else set())
    elif focus_node and focus_node.startswith("hash::"):
        h = focus_node[6:]
        vis &= {d for d, m in sites.items() if h in m.get("shared_hashes", [])}
    return vis


# ─────────────────────────────────────────────────────────────────
# GRAPH
# ─────────────────────────────────────────────────────────────────

def build_agraph(
    data: dict,
    selected_domains: set | None = None,
    *,
    positions: dict,
    show_hashes: bool = False,
    min_shared: int = 1,
    group_by: str = "None",
    focus_node: str | None = None,
) -> tuple[list, list, Config]:
    """
    Convert a scan result dict → (nodes, edges, config) for agraph().

    positions:   fixed layout from get_layout() for the FULL graph
    show_hashes: include hash diamonds (otherwise sites link directly,
                 weighted by how many hashes they share)
    min_shared:  hide sites with fewer shared hashes than this
    group_by:    "None", "ASN" or "HC cluster" — tints site fills by group
    focus_node:  node id; show only it and its neighbours
    """
    selected_domains = selected_domains or set()
    nodes: list[Node] = []
    edges: list[Edge] = []

    sites         = _sites(data)
    origin_domain = data["domain"].lower().strip()
    origin_id     = f"origin::{origin_domain}"
    vis_sites     = visible_sites(data, min_shared, focus_node, show_hashes)
    site_group, palette = group_sites(data, group_by)

    def xy(node_id: str) -> dict:
        x, y = positions.get(node_id, (0.0, 0.0))
        return {"x": x, "y": y}

    # ── Origin ────────────────────────────────────────────────────
    origin_queued = origin_domain in selected_domains
    if origin_queued:
        origin_color = {"background": "#f0fdf4", "border": "#16a34a",
                        "highlight": {"background": "#dcfce7", "border": "#15803d"}}
        origin_font  = {"color": "#15803d", "size": 14, "bold": True}
        origin_label = f"> [ {origin_domain} ]"
    else:
        origin_color = {"background": "#d92b2b", "border": "#a01f1f",
                        "highlight": {"background": "#ff4444", "border": "#d92b2b"}}
        origin_font  = {"color": "#ffffff", "size": 14, "bold": True}
        origin_label = f"[ {origin_domain} ]"
    nodes.append(Node(
        id=origin_id, label=origin_label, size=30, color=origin_color,
        shape="ellipse", font=origin_font,
        title=f"// ORIGIN: {origin_domain}", **xy(origin_id),
    ))

    # ── Hash nodes (optional) ─────────────────────────────────────
    vis_hashes: set[str] = set()
    if show_hashes:
        for h in data["hashes"]:
            linked = [d for d in vis_sites
                      if h in sites[d].get("shared_hashes", [])]
            if not linked and (min_shared > 1 or focus_node):
                continue   # hide hashes that no visible site connects to
            vis_hashes.add(h)
            queued_via = any(d in selected_domains for d in linked)
            hid = f"hash::{h}"
            nodes.append(Node(
                id=hid, label=h[:12] + "…", size=12, shape="diamond",
                color={"background": "#f59e0b",
                       "border": "#22c55e" if queued_via else "#b45309",
                       "highlight": {"background": "#fbbf24", "border": "#f59e0b"}},
                title=f"HASH: {h[:20]}…  |  {len(linked)} visible site(s)",
                font={"color": "#1a1f2e", "size": 10}, **xy(hid),
            ))
            edges.append(Edge(source=origin_id, target=hid,
                              color="#d4a843", width=1.0))

    # ── Site nodes ────────────────────────────────────────────────
    for dom in sorted(vis_sites):
        meta     = sites[dom]
        is_hc    = meta.get("high_confidence", False)
        in_queue = dom in selected_domains
        n_shared = len(meta.get("shared_hashes", []))
        sid      = f"site::{dom}"
        group    = site_group.get(dom)
        fill     = palette.get(group) if group else None

        if in_queue:
            bg, border, fcolor, size, pfx = "#f0fdf4", "#16a34a", "#15803d", 20 if is_hc else 14, "[ Q ] "
        elif is_hc:
            bg, border, fcolor, size, pfx = fill or "#fff7ed", "#c2410c", "#c2410c", 18, "[ HC ] "
        else:
            bg, border, fcolor, size, pfx = fill or "#eff6ff", "#1d4ed8", "#1d4ed8", 11, ""

        group_txt = f"  |  {group_by}: {group}" if group else ""
        nodes.append(Node(
            id=sid, label=("> " if in_queue else "") + dom[:30], size=size,
            shape="ellipse",
            color={"background": bg, "border": border,
                   "highlight": {"background": bg, "border": border}},
            title=f"{pfx}{dom}  |  {n_shared} shared hash(es)  |  "
                  f"{meta.get('asn', '')} {meta.get('ip', '')}{group_txt}",
            font={"color": fcolor, "size": 10}, **xy(sid),
        ))

        if show_hashes:
            for h in meta.get("shared_hashes", []):
                if h in vis_hashes:
                    edges.append(Edge(
                        source=f"hash::{h}", target=sid,
                        color="#16a34a" if in_queue else ("#c2410c" if is_hc else "#93c5fd"),
                        width=2 if (is_hc or in_queue) else 1,
                    ))
        else:
            edges.append(Edge(source=origin_id, target=sid,
                              color="#e5e7eb", width=0.5))

    if not show_hashes:
        # Dense kits would otherwise draw thousands of edges: keep each
        # site's strongest few links (a pair survives if either end keeps it).
        pairs = {k: n for k, n in
                 _site_pairs({d: sites[d] for d in vis_sites}).items() if n >= 2}
        per_site: dict[str, list] = defaultdict(list)
        for (a, b), n in pairs.items():
            per_site[a].append((n, b, a)); per_site[b].append((n, a, b))
        keep: set = set()
        for dom, links in per_site.items():
            for n, other, _ in sorted(links, reverse=True)[:MAX_LINKS_PER_SITE]:
                keep.add(tuple(sorted((dom, other))))
        for (a, b) in sorted(keep):
            n = pairs[(a, b)]
            edges.append(Edge(
                source=f"site::{a}", target=f"site::{b}",
                color="#c2410c" if n >= HIGH_CONF_THRESHOLD else "#60a5fa",
                width=min(1 + 0.8 * n, 6),
                title=f"{n} shared hashes",
            ))

    # ── Config: fixed layout, no physics ──────────────────────────
    config = Config(
        width="100%", height=700, directed=False,
        physics=False, hierarchical=False,
        nodeHighlightBehavior=True, highlightColor="#f0f0f0", collapsible=False,
        node={"labelProperty": "label"},
        interaction={"dragNodes": False, "hover": True, "zoomView": True,
                     "dragView": True, "tooltipDelay": 120},
        nodes={"scaling": {"label": {"drawThreshold": 8}}},   # hide labels when zoomed out
        edges={"smooth": False, "arrows": "none"},
    )
    return nodes, edges, config
