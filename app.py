"""
app.py — WebGraph · Streamlit entry point
Run with:  streamlit run app.py

Tabs:
  1. Investigate — scan a domain, explore the infrastructure graph, queue sites
  2. Queue       — review queued sites, run evidence capture
  3. Evidence    — forensic screenshot grid

Layout:
  app.py                    this file (UI wiring)
  webgraph/urlscan_pivot.py     urlscan.io scan + hash-pivot backend
  webgraph/graph_builder.py     agraph node/edge construction
  webgraph/components.py        UI components
  webgraph/evidence_capture.py  runs the Playwright capture worker
  webgraph/capture_worker.py    Playwright subprocess (screenshots + RDAP/ASN)
  assets/styles.css             theme
"""

import os
import csv
import io
import time
from pathlib import Path
from datetime import datetime, timezone

import streamlit as st
from streamlit_agraph import agraph

# ── Local modules ────────────────────────────────────────────────
try:
    from webgraph import urlscan_pivot as backend
except ImportError as e:
    st.error(f"❌ Could not import webgraph.urlscan_pivot: {e}")
    st.stop()

from webgraph.graph_builder import (
    build_agraph, get_layout, group_sites, max_shared, GROUP_OPTIONS,
)
from webgraph.components import (
    load_css, render_legend, render_node_inspector,
    render_empty_state, render_domain_switcher,
    render_hash_preview, render_evidence_grid,
    render_list_view,
)
from webgraph.evidence_capture import capture_all as run_evidence_capture

# ─────────────────────────────────────────────────────────────────
# PAGE CONFIG
# ─────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="WebGraph",
    page_icon="◈",
    layout="wide",
    initial_sidebar_state="expanded",
)
load_css(Path(__file__).parent / "assets" / "styles.css")


# ─────────────────────────────────────────────────────────────────
# SESSION STATE
# ─────────────────────────────────────────────────────────────────
def init_state():
    defaults = {
        # Scan
        "scan_results":   {},     # { domain → result dict }
        "active_domain":  None,
        "selected_node":  None,
        "log_entries":    [],
        "api_key":        os.environ.get("URLSCAN_API_KEY", ""),
        # Queue & selection
        "queue":          set(),  # selected domain strings
        "queue_preview":  None,   # pending hash bulk-select preview
        # Evidence
        "evidence_results": {},   # { domain → evidence dict }
        "pivot_domain":    None,  # domain queued for pivot scan from node inspector

        "investigate_view": "graph",  # "graph" or "list"
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v

init_state()


# ─────────────────────────────────────────────────────────────────
# HELPERS
# ─────────────────────────────────────────────────────────────────

def set_api_key(key: str):
    backend.API_KEY = key
    os.environ["URLSCAN_API_KEY"] = key


def run_scan(domain: str, output_dir: Path) -> dict | None:
    try:
        uuid, result, age_hours, reused = backend.get_scan(domain)
        hashes, total_hashes = backend.extract_hashes(result)

        if not hashes:
            st.warning(f"⚠️ No suspicious hashes found for {domain}.")
            return None

        hash_to_domains, domain_meta = backend.run_pivot(
            hashes, origin_domain=domain
        )
        screenshot_map = backend.build_screenshot_map(uuid, domain_meta)
        hc_count = sum(1 for m in domain_meta.values() if m.get("high_confidence"))

        logger = backend.ScanLogger(str(output_dir / backend.LOG_FILE))
        logger.log(domain, uuid, age_hours, reused,
                   total_hashes, len(hashes), len(domain_meta),
                   hc_count, "", "success")

        st.session_state.log_entries.append({
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "domain": domain, "uuid": uuid, "reused": reused,
            "hashes": len(hashes), "sites": len(domain_meta),
            "clusters": hc_count, "status": "✅ success",
        })
        return {
            "domain": domain, "scan_uuid": uuid,
            "hashes": hashes, "hash_to_domains": hash_to_domains,
            "domain_meta": domain_meta, "screenshot_map": screenshot_map,
            "orig_img":  screenshot_map.get("__origin__",
                                            backend.urlscan_screenshot(uuid)),
            "orig_link": backend.urlscan_report(uuid),
        }
    except Exception as e:
        st.error(f"❌ Error scanning {domain}: {e}")
        st.session_state.log_entries.append({
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "domain": domain, "uuid": "", "reused": False,
            "hashes": 0, "sites": 0, "clusters": 0, "status": f"❌ {e}",
        })
        return None


# ─────────────────────────────────────────────────────────────────
# SIDEBAR
# ─────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown('<div class="pivot-title">// WEBGRAPH</div>', unsafe_allow_html=True)
    st.markdown("<br>", unsafe_allow_html=True)

    # API Key
    with st.expander("[ API KEY ]", expanded=not st.session_state.api_key):
        key_input = st.text_input(
            "urlscan.io API Key", value=st.session_state.api_key,
            type="password", placeholder="Paste your API key here",
            label_visibility="collapsed",
        )
        if key_input:
            st.session_state.api_key = key_input
            set_api_key(key_input)

    st.divider()

    output_dir = Path(st.text_input(
        "Output directory", value="./reports",
        help="Where to save screenshots and scan log",
    ))

    # Queue badge
    q_count = len(st.session_state.queue)
    if q_count:
        st.markdown(
            f'<div style="display:inline-block;background:#16a34a;color:#fff;'
            f'font-size:11px;font-weight:700;padding:2px 10px;border-radius:12px;'
            f'margin-top:4px;">[ {q_count} QUEUED ]</div>',
            unsafe_allow_html=True,
        )
        st.markdown("<br>", unsafe_allow_html=True)

    mode = st.radio("Input", ["Single Domain", "CSV Upload"],
                    horizontal=True, label_visibility="collapsed")

    if mode == "Single Domain":
        domain_input    = st.text_input("Domain", placeholder="e.g. suspicious-example.com")
        domains_to_scan = [domain_input.strip()] if domain_input.strip() else []
    else:
        uploaded        = st.file_uploader("Upload CSV (one domain per row)", type=["csv"])
        domains_to_scan = []
        if uploaded:
            csv_content = uploaded.read().decode("utf-8-sig")
            reader  = csv.reader(io.StringIO(csv_content))
            _rows = [r for r in reader if r and r[0].strip()]
            domains_to_scan = [r[0].strip() for r in _rows]
            st.caption(f"≡ {len(domains_to_scan)} domain(s) loaded")
            for d in domains_to_scan[:5]:
                st.markdown(f"<div class='hash-chip'>{d}</div>",
                            unsafe_allow_html=True)
            if len(domains_to_scan) > 5:
                st.caption(f"…and {len(domains_to_scan)-5} more")

    scan_btn = st.button(
        ">> RUN SCAN",
        disabled=not domains_to_scan or not st.session_state.api_key,
    )
    if not st.session_state.api_key:
        st.warning("-- ENTER API KEY TO INITIALISE --")

    st.divider()

    # Domain switcher
    if st.session_state.scan_results:
        switched = render_domain_switcher(
            st.session_state.scan_results,
            st.session_state.active_domain,
        )
        if switched:
            st.session_state.active_domain = switched
            st.session_state.selected_node = None
            st.rerun()
        st.divider()

    # Node inspector
    st.markdown("### // NODE INSPECTOR")
    active_data = st.session_state.scan_results.get(st.session_state.active_domain)
    if st.session_state.selected_node and active_data:
        render_node_inspector(
            st.session_state.selected_node, active_data, backend,
        )
    else:
        st.caption("Click any node in the graph to inspect it.")




# ─────────────────────────────────────────────────────────────────
# MAIN AREA
# ─────────────────────────────────────────────────────────────────
q_label = f"[ QUEUE : {q_count} ]" if q_count else "[ QUEUE ]"

tab1, tab2, tab3 = st.tabs([
    "[ INVESTIGATE ]",
    q_label,
    "[ EVIDENCE ]",
])


# ══════════════════════════════════════════════════════════════════
# TAB 1 — INVESTIGATE
# ══════════════════════════════════════════════════════════════════
with tab1:

    # ── Pivot scan triggered from node inspector ─────────────────
    if st.session_state.pivot_domain:
        pivot_dom = st.session_state.pivot_domain
        st.session_state.pivot_domain = None   # clear immediately to prevent loop
        set_api_key(st.session_state.api_key)
        output_dir.mkdir(parents=True, exist_ok=True)
        with st.spinner(f"Scanning {pivot_dom}…"):
            result = run_scan(pivot_dom, output_dir)
            if result:
                st.session_state.scan_results[pivot_dom] = result
                st.session_state.active_domain  = pivot_dom
                st.session_state.selected_node  = None
        st.rerun()

    # Scan execution
    if scan_btn and domains_to_scan:
        set_api_key(st.session_state.api_key)
        output_dir.mkdir(parents=True, exist_ok=True)
        progress = st.progress(0, text="INITIALISING...")
        total    = len(domains_to_scan)
        for i, domain in enumerate(domains_to_scan):
            progress.progress(i / total,
                              text=f"SCANNING {domain} [ {i+1}/{total} ]")
            with st.spinner(f"Processing {domain}…"):
                result = run_scan(domain, output_dir)
                if result:
                    st.session_state.scan_results[domain] = result
            if i < total - 1:
                for cd in range(int(backend.SLEEP_BETWEEN_DOMAINS), 0, -1):
                    progress.progress(
                        (i + 0.5) / total,
                        text=f"STANDBY... {cd}s",
                    )
                    time.sleep(1)
        progress.progress(1.0, text="SCAN COMPLETE.")
        st.session_state.selected_node = None
        if st.session_state.scan_results:
            if st.session_state.active_domain not in st.session_state.scan_results:
                st.session_state.active_domain = next(
                    iter(st.session_state.scan_results)
                )
        time.sleep(0.5)
        st.rerun()

    # Graph display / empty state
    if st.session_state.scan_results and st.session_state.active_domain:
        data = st.session_state.scan_results[st.session_state.active_domain]

        hc_count = sum(1 for m in data["domain_meta"].values()
                       if m.get("high_confidence"))

        # ── Metrics + view toggle ─────────────────────────────────
        c1, c2, c3, c4, c5, c_toggle = st.columns([2, 1, 1, 1, 1, 1.2])
        c1.metric("◈ TARGET",  data["domain"])
        c2.metric("◆ HASHES", len(data["hashes"]))
        c3.metric("● SITES",  len(data["domain_meta"]))
        c4.metric("▲ HC CLUSTERS",    hc_count)
        c5.metric("▣ QUEUED",         q_count)
        with c_toggle:
            st.markdown("<div style='padding-top:8px;'>", unsafe_allow_html=True)
            cur_view = st.session_state.investigate_view
            toggle_label = "⊞ LIST VIEW" if cur_view == "graph" else "◎ GRAPH VIEW"
            if st.button(toggle_label, key="view_toggle", use_container_width=True):
                st.session_state.investigate_view = (
                    "list" if cur_view == "graph" else "graph"
                )
                st.rerun()
            st.markdown("</div>", unsafe_allow_html=True)

        # ── Render active view ────────────────────────────────────
        if st.session_state.investigate_view == "list":
            render_list_view(data, backend)
        else:
            # Hash preview modal
            if st.session_state.queue_preview:
                render_hash_preview(data)
            else:
                # ── Graph controls ────────────────────────────────
                ctl_hash, ctl_group, ctl_min, ctl_focus = st.columns([1, 1, 1.4, 1.4])
                with ctl_hash:
                    show_hashes = st.toggle(
                        "Show hashes", value=False, key="gv_show_hashes",
                        help="Off: sites link directly, weighted by shared hashes. "
                             "On: hash nodes sit between origin and sites.",
                    )
                with ctl_group:
                    group_by = st.selectbox(
                        "Group by", GROUP_OPTIONS, key="gv_group_by",
                        help="Tint and cluster sites by hosting ASN or high-confidence cluster.",
                    )
                with ctl_min:
                    top = max_shared(data)
                    if top > 1:
                        min_shared = st.slider(
                            "Min shared hashes", 1, top, 1, key="gv_min_shared",
                            help="Hide sites that share fewer hashes than this.",
                        )
                    else:
                        min_shared = 1
                        st.caption("All sites share 1 hash — strength filter n/a.")
                sel = st.session_state.selected_node
                can_focus = bool(sel) and sel.startswith(("site::", "hash::"))
                with ctl_focus:
                    focus_on = st.toggle(
                        "Focus selected node", value=False, key="gv_focus",
                        disabled=not can_focus,
                        help="Click a site or hash, then turn this on to show only "
                             "it and its neighbours.",
                    )
                focus_node = sel if (focus_on and can_focus) else None

                positions = get_layout(
                    data, group_by, show_hashes,
                    st.session_state.setdefault("_layout_cache", {}),
                )
                _, palette = group_sites(data, group_by)
                render_legend(show_hashes=show_hashes, group_palette=palette)
                nodes, edges, config = build_agraph(
                    data,
                    selected_domains=st.session_state.queue,
                    positions=positions,
                    show_hashes=show_hashes,
                    min_shared=min_shared,
                    group_by=group_by,
                    focus_node=focus_node,
                )
                st.caption(
                    f"Showing {sum(1 for n in nodes if n.id.startswith('site::'))} of "
                    f"{len(data['domain_meta'])} sites · scroll to zoom, drag to pan · "
                    "layout is fixed."
                )
                clicked = agraph(nodes=nodes, edges=edges, config=config)

                if clicked and clicked != st.session_state.selected_node:
                    st.session_state.selected_node = clicked
                    st.rerun()

    else:
        render_empty_state()

    # Scan log
    if st.session_state.log_entries:
        st.markdown("<br>", unsafe_allow_html=True)
        import pandas as pd
        with st.expander(
            f"// SCAN LOG [ {len(st.session_state.log_entries)} entries ]",
            expanded=False,
        ):
            df = pd.DataFrame(st.session_state.log_entries)
            st.dataframe(df, use_container_width=True, hide_index=True)
            csv_buf = io.StringIO()
            df.to_csv(csv_buf, index=False)
            st.download_button(
                "↓ DOWNLOAD SCAN LOG",
                data=csv_buf.getvalue(),
                file_name="scan_log.csv",
                mime="text/csv",
            )


# ══════════════════════════════════════════════════════════════════
# TAB 2 — QUEUE
# ══════════════════════════════════════════════════════════════════
with tab2:
    st.markdown(
        '<div class="pivot-title" style="font-size:16px">// SELECTION QUEUE</div>',
        unsafe_allow_html=True,
    )
    st.caption("Review queued sites, then capture live-page screenshots with forensic metadata.")
    st.markdown("<br>", unsafe_allow_html=True)

    if not st.session_state.queue:
        st.info(
            "No sites selected yet. Go to the **Investigate** tab and:\n"
            "- Click a **domain node** to add it directly\n"
            "- Click a **hash node** → 'Preview & Queue All Connected Sites' to bulk-add"
        )
    else:
        # Merge meta from all scan results, including origin domain info
        merged_meta = {}
        for res in st.session_state.scan_results.values():
            merged_meta.update(res.get("domain_meta", {}))
            # Origin domain is not in domain_meta — add it separately
            origin_dom = res.get("domain", "")
            if origin_dom and origin_dom not in merged_meta:
                merged_meta[origin_dom] = {
                    "ip":          "—",
                    "country":     "—",
                    "asn":         "—",
                    "shared_hashes": res.get("hashes", []),
                    "uuid":        res.get("scan_uuid", ""),
                }

        col_hdr = st.columns([3, 1.5, 1, 1, 1, 0.8])
        for h, txt in zip(col_hdr, ["Domain", "IP", "Country", "ASN", "Hashes", ""]):
            h.markdown(f"**{txt}**")
        st.divider()

        to_remove = []
        for dom in sorted(st.session_state.queue):
            meta = merged_meta.get(dom, {})
            cols = st.columns([3, 1.5, 1, 1, 1, 0.8])
            cols[0].markdown(f"**{dom}**")
            cols[1].markdown(meta.get("ip", "—"))
            cols[2].markdown(meta.get("country", "—"))
            cols[3].markdown(meta.get("asn", "—"))
            cols[4].markdown(str(len(meta.get("shared_hashes", []))))
            if cols[5].button("✖", key=f"rm_{dom}"):
                to_remove.append(dom)

        for d in to_remove:
            st.session_state.queue.discard(d)
        if to_remove:
            st.rerun()

        st.divider()
        col_a, col_b = st.columns(2)

        with col_a:
            if st.button("✕ CLEAR QUEUE", use_container_width=True):
                st.session_state.queue.clear()
                st.rerun()

        with col_b:
            if st.button(">> RUN EVIDENCE CAPTURE",
                         type="primary", use_container_width=True):
                output_dir.mkdir(parents=True, exist_ok=True)
                ev_progress = st.progress(0, text="INITIALISING CAPTURES...")
                ev_status   = st.empty()
                total_q     = len(st.session_state.queue)
                completed   = [0]

                def on_progress(done, total, domain, result):
                    completed[0] = done
                    ev_progress.progress(
                        done / total,
                        text=f"Capturing {domain} ({done}/{total})…",
                    )
                    status_icon = "✅" if not result.get("error") else "❌"
                    ev_status.markdown(
                        f"{status_icon} `{domain}` — "
                        f"{result.get('ip','—')} "
                        f"{result.get('flag','')} {result.get('country','—')}"
                    )

                with st.spinner("CAPTURING..."):
                    results = run_evidence_capture(
                        domains=list(st.session_state.queue),
                        domain_meta=merged_meta,
                        output_dir=output_dir / "evidence",
                        concurrency=5,
                        progress_callback=on_progress,
                    )

                # Merge evidence metadata back into domain_meta
                for dom, ev in results.items():
                    for res in st.session_state.scan_results.values():
                        if dom in res["domain_meta"]:
                            raw_path = ev.get("screenshot", "")
                            res["domain_meta"][dom]["evidence_screenshot"] = (
                                str(Path(raw_path).resolve()) if raw_path else ""
                            )
                            res["domain_meta"][dom]["evidence_ts"] = \
                                ev.get("timestamp", "")

                st.session_state.evidence_results = results
                ev_progress.progress(1.0, text="CAPTURE COMPLETE.")
                ev_status.empty()
                st.success(
                    f"✅ {sum(1 for r in results.values() if not r.get('error'))} "
                    f"captures succeeded. View in the Evidence tab."
                )


# ══════════════════════════════════════════════════════════════════
# TAB 3 — EVIDENCE
# ══════════════════════════════════════════════════════════════════
with tab3:
    st.markdown(
        '<div class="pivot-title" style="font-size:16px">// FORENSIC EVIDENCE</div>',
        unsafe_allow_html=True,
    )
    st.caption(
        "Full-page screenshots with injected forensic bar showing "
        "URL · IP · Timestamp · ASN/ISP · Country."
    )
    st.markdown("<br>", unsafe_allow_html=True)

    # Build merged domain_meta for urlscan report links
    _ev_merged_meta = {}
    for _res in st.session_state.scan_results.values():
        _ev_merged_meta.update(_res.get("domain_meta", {}))
    render_evidence_grid(st.session_state.evidence_results, _ev_merged_meta)
