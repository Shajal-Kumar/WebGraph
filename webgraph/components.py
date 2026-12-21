"""
components.py — Reusable Streamlit UI components

  load_css()                — inject the theme stylesheet
  render_legend()           — graph colour legend
  render_node_inspector()   — sidebar detail panel for a clicked node
  render_hash_preview()     — bulk-select preview when a hash node is clicked
  render_domain_switcher()  — switch between scanned domains
  render_evidence_grid()    — screenshot grid for the evidence tab
  render_list_view()        — list alternative to the graph view
"""

from pathlib import Path
import streamlit as st


# ─────────────────────────────────────────────────────────────────
# CSS LOADER
# ─────────────────────────────────────────────────────────────────

def load_css(css_path: str | Path):
    p = Path(css_path)
    if not p.exists():
        st.warning(f"⚠️ CSS file not found: {css_path}")
        return
    st.markdown(f"<style>{p.read_text(encoding='utf-8')}</style>",
                unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────
# LEGEND
# ─────────────────────────────────────────────────────────────────

def render_legend(show_hashes: bool = False, group_palette: dict | None = None):
    item = ('<div style="display:flex;align-items:center;gap:5px;font-size:11px;color:{c}">'
            '<div style="width:14px;height:14px;border-radius:50%;background:{bg};'
            'border:2px solid {bd}"></div><span>{t}</span></div>')
    parts = [
        item.format(c="#6b7280", bg="#d92b2b", bd="#a01f1f", t="[ ORIGIN ]"),
        item.format(c="#6b7280", bg="#eff6ff", bd="#1d4ed8", t="[ SITE ] -- click to inspect"),
        item.format(c="#6b7280", bg="#fff7ed", bd="#c2410c", t="[ HC CLUSTER ]"),
        item.format(c="#16a34a", bg="#f0fdf4", bd="#16a34a", t="[ QUEUED ]"),
    ]
    if show_hashes:
        parts.insert(1,
            '<div style="display:flex;align-items:center;gap:5px;font-size:11px;color:#6b7280">'
            '<div style="width:12px;height:12px;transform:rotate(45deg);background:#f59e0b;'
            'border:2px solid #b45309"></div><span>[ HASH ] -- click to bulk-select</span></div>')
    chips = ""
    if group_palette:
        chips = ('<div style="display:flex;gap:10px;flex-wrap:wrap;padding:2px 0 6px;">'
                 + "".join(item.format(c="#6b7280", bg=col, bd="#94a3b8", t=name)
                           for name, col in group_palette.items())
                 + "</div>")
    st.markdown(
        '<div style="display:flex;gap:16px;align-items:center;padding:8px 0;'
        'margin-bottom:4px;flex-wrap:wrap;">' + "".join(parts) + "</div>" + chips,
        unsafe_allow_html=True,
    )


# ─────────────────────────────────────────────────────────────────
# NODE INSPECTOR
# ─────────────────────────────────────────────────────────────────

def render_node_inspector(node_id: str, data: dict, backend):
    if node_id.startswith("origin::"):
        _render_origin(node_id, data)
    elif node_id.startswith("hash::"):
        _render_hash_inspector(node_id, data)
    elif node_id.startswith("site::"):
        _render_site(node_id, data, backend)


def _render_origin(node_id: str, data: dict):
    domain = node_id.replace("origin::", "")
    st.markdown('<span class="badge badge-origin">// ORIGIN</span>',
                unsafe_allow_html=True)
    st.markdown(f"**{domain}**")
    img_src = data.get("orig_img", "")
    if img_src:
        if img_src.startswith("http"):
            st.image(img_src, caption="URLSCAN CAPTURE", use_container_width=True)
        else:
            p = Path(img_src)
            if p.exists():
                st.image(str(p), caption="LOCAL CAPTURE", use_container_width=True)
    uuid = data.get("scan_uuid", "")
    link = data.get("orig_link", "#")
    hc   = sum(1 for m in data["domain_meta"].values() if m.get("high_confidence"))
    st.markdown(f"""
    <div class="inspector-card">
      <div class="info-row"><span class="info-key">Scan UUID</span>
        <span class="info-val">{uuid}</span></div>
      <div class="info-row"><span class="info-key">Hashes pivoted</span>
        <span class="info-val">{len(data['hashes'])}</span></div>
      <div class="info-row"><span class="info-key">Related sites</span>
        <span class="info-val">{len(data['domain_meta'])}</span></div>
      <div class="info-row"><span class="info-key">HC clusters</span>
        <span class="info-val" style="color:#b84c1a">{hc}</span></div>
    </div>""", unsafe_allow_html=True)
    st.link_button(">> URLSCAN REPORT", link, use_container_width=True)

    # Re-scan origin — useful to refresh stale results
    st.divider()
    if st.button(f"◈ RE-SCAN THIS DOMAIN", key=f"pivot_origin_{domain}",
                 use_container_width=True):
        st.session_state.pivot_domain  = domain
        st.session_state.selected_node = None
        st.rerun()

    # Origin can also be queued for evidence capture
    in_q = domain in st.session_state.get("queue", set())
    if in_q:
        if st.button("- REMOVE FROM QUEUE", key=f"deq_origin_{domain}",
                     use_container_width=True):
            st.session_state.queue.discard(domain)
            st.session_state.selected_node = None
            st.rerun()
    else:
        if st.button("+ ADD TO QUEUE", key=f"enq_origin_{domain}",
                     use_container_width=True, type="primary"):
            st.session_state.queue.add(domain)
            st.rerun()


def _render_hash_inspector(node_id: str, data: dict):
    """Hash node inspector — shows details + queue action button."""
    h     = node_id.replace("hash::", "")
    sites = [d for d, m in data["domain_meta"].items()
             if h in m.get("shared_hashes", [])]

    st.markdown('<span class="badge badge-hash">// HASH</span>',
                unsafe_allow_html=True)
    st.code(h, language=None)

    st.markdown(f"**Connected to {len(sites)} site(s)**")
    st.caption("-- CLICK PREVIEW TO BULK-SELECT --")

    if st.button("+ PREVIEW & QUEUE ALL",
                 key=f"preview_{h}", use_container_width=True):
        # Store preview state — app.py will render the preview modal
        st.session_state.queue_preview = {
            "hash_id":  node_id,
            "hash":     h,
            "domains":  sites,
            "selected": set(sites),   # all pre-checked
        }
        st.rerun()

    st.link_button(">> SEARCH URLSCAN",
                   f"https://urlscan.io/search/#hash:{h}",
                   use_container_width=True)
    st.link_button(">> VIRUSTOTAL",
                   f"https://www.virustotal.com/gui/file/{h}",
                   use_container_width=True)


def _render_site(node_id: str, data: dict, backend):
    dom   = node_id.replace("site::", "")
    meta  = data["domain_meta"].get(dom, {})
    is_hc = meta.get("high_confidence", False)
    in_q  = dom in st.session_state.get("queue", set())

    badge_cls   = "badge-hc"   if is_hc else "badge-site"
    badge_label = "// HIGH-CONFIDENCE" if is_hc else "// SITE"
    st.markdown(f'<span class="badge {badge_cls}">{badge_label}</span>',
                unsafe_allow_html=True)
    st.markdown(f"**{dom}**")

    # Screenshot
    uuid    = meta.get("uuid", "")
    img_src = data["screenshot_map"].get(dom, backend.urlscan_screenshot(uuid))
    if img_src:
        if img_src.startswith("http"):
            st.image(img_src, caption="URLSCAN CAPTURE", use_container_width=True)
        else:
            p = Path(img_src)
            if p.exists():
                st.image(str(p), caption="LOCAL CAPTURE", use_container_width=True)

    shared  = meta.get("shared_hashes", [])
    st.markdown(f"""
    <div class="inspector-card">
      <div class="info-row"><span class="info-key">IP</span>
        <span class="info-val">{meta.get('ip','—')}</span></div>
      <div class="info-row"><span class="info-key">Country</span>
        <span class="info-val">{meta.get('country','—')}</span></div>
      <div class="info-row"><span class="info-key">ASN</span>
        <span class="info-val">{meta.get('asn','—')}</span></div>
      <div class="info-row"><span class="info-key">ISP</span>
        <span class="info-val">{meta.get('isp','—')}</span></div>
      <div class="info-row"><span class="info-key">Page Title</span>
        <span class="info-val">{meta.get('title','—')}</span></div>
      <div class="info-row"><span class="info-key">Shared Hashes</span>
        <span class="info-val" style="color:#c47000">{len(shared)}</span></div>
    </div>""", unsafe_allow_html=True)

    # Queue toggle button
    if in_q:
        if st.button(f"- REMOVE FROM QUEUE", key=f"deq_{dom}",
                     use_container_width=True):
            st.session_state.queue.discard(dom)
            st.session_state.selected_node = None
            st.rerun()
    else:
        if st.button(f"+ ADD TO QUEUE", key=f"enq_{dom}",
                     use_container_width=True, type="primary"):
            st.session_state.queue.add(dom)
            st.rerun()

    if uuid:
        st.link_button(">> URLSCAN REPORT",
                       backend.urlscan_report(uuid), use_container_width=True, type="secondary")

    # Pivot scan button — scans this site as a new origin
    st.divider()
    if st.button(f"◈ SCAN THIS DOMAIN", key=f"pivot_{dom}",
                 use_container_width=True, type="primary"):
        st.session_state.pivot_domain   = dom
        st.session_state.selected_node  = None
        st.rerun()

    if shared:
        st.markdown("**Linked via hashes:**")
        for hh in shared[:5]:
            st.markdown(f"<div class='hash-chip'>{hh}</div>",
                        unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────
# HASH PREVIEW MODAL (shown in main area)
# ─────────────────────────────────────────────────────────────────

def render_hash_preview(data: dict):
    """
    Shown in the main area when a hash node triggers a bulk-select preview.
    Lists all connected domains with checkboxes (all pre-checked).
    User removes unwanted ones then confirms to add to queue.
    """
    preview = st.session_state.queue_preview
    if not preview:
        return

    h       = preview["hash"]
    domains = preview["domains"]

    st.markdown(f"""
    <div style="background:#fffbeb;border:2px solid #f59e0b;border-radius:8px;
                padding:16px;margin-bottom:16px;">
        <div style="font-family:'Syne',sans-serif;font-size:16px;font-weight:700;
                    color:#92400e;margin-bottom:4px;">
            // BULK SELECT
        </div>
        <div style="font-size:12px;color:#78350f;">
            Hash: <code style="background:#fef3c7;padding:2px 6px;
                               border-radius:3px;">{h[:20]}…</code>
            &nbsp;·&nbsp; {len(domains)} connected site(s) found
            &nbsp;·&nbsp; Uncheck any you want to exclude, then confirm.
        </div>
    </div>
    """, unsafe_allow_html=True)

    # Checkboxes — track which are selected
    new_selected = set()
    cols = st.columns(2)
    for i, dom in enumerate(sorted(domains)):
        already_queued = dom in st.session_state.queue
        checked = st.session_state.queue_preview["selected"]
        with cols[i % 2]:
            label = f"{'✅ ' if already_queued else ''}{dom}"
            val = st.checkbox(label, value=(dom in checked or already_queued),
                              key=f"prev_{dom}")
            if val:
                new_selected.add(dom)

    # Keep selection in sync
    st.session_state.queue_preview["selected"] = new_selected

    col1, col2 = st.columns(2)
    with col1:
        if st.button(
            f"+ ADD {len(new_selected)} SITE(S)",
            type="primary", use_container_width=True,
            disabled=len(new_selected) == 0,
        ):
            st.session_state.queue.update(new_selected)
            st.session_state.queue_preview = None
            st.rerun()
    with col2:
        if st.button("✕ CANCEL", use_container_width=True):
            st.session_state.queue_preview = None
            st.rerun()


# ─────────────────────────────────────────────────────────────────
# DOMAIN SWITCHER
# ─────────────────────────────────────────────────────────────────

def render_domain_switcher(scan_results: dict, active_domain: str | None) -> str | None:
    if not scan_results:
        return None
    st.markdown("### // DOMAINS")
    for dom, res in scan_results.items():
        is_active = dom == active_domain
        hc = sum(1 for m in res["domain_meta"].values() if m.get("high_confidence"))
        col_btn, col_info = st.columns([3, 1])
        with col_btn:
            if st.button(
                f"{'▶ ' if is_active else ''}{dom}",
                key=f"switch_{dom}", use_container_width=True,
                type="primary" if is_active else "secondary",
            ):
                return dom
        with col_info:
            hc_str = f" · ⚠{hc}" if hc else ""
            st.markdown(
                f"<div style='font-size:10px;color:#6b7280;padding-top:8px;"
                f"text-align:right'>{len(res['hashes'])}h · "
                f"{len(res['domain_meta'])}s{hc_str}</div>",
                unsafe_allow_html=True,
            )
    return None


# ─────────────────────────────────────────────────────────────────
# EMPTY STATE
# ─────────────────────────────────────────────────────────────────

def render_empty_state():
    st.markdown("""
    <div style="display:flex;flex-direction:column;align-items:center;
                justify-content:center;height:420px;gap:12px;
                border:2px dashed #dde1e9;border-radius:8px;
                color:#6b7280;text-align:center;background:#ffffff;">
        <div style="font-family:Orbitron,monospace;font-size:36px;opacity:.3;color:#00ff9f;letter-spacing:4px">// NULL //</div>
        <div style="font-family:'Syne',sans-serif;font-size:16px;font-weight:700">
            NO SCAN DATA
        </div>
        <div style="font-size:12px;line-height:1.7">
            ENTER A DOMAIN OR UPLOAD A CSV<br>
            AND HIT <b>>> RUN SCAN</b> TO MAP.
        </div>
    </div>
    """, unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────
# EVIDENCE GRID (Tab 3)
# ─────────────────────────────────────────────────────────────────

def _site_card(dom: str, r: dict, meta: dict, failed: bool = False):
    """Render a single evidence card — shared between ok and failed captures."""
    # For failed captures the result dict is mostly empty — backfill from meta
    flag = r.get("flag", r.get("country_flag", "")) or _flag(meta.get("country", ""))
    uuid = meta.get("uuid", "")
    url  = r.get("url", "") or meta.get("url", f"https://{dom}")
    ip   = r.get("ip", "")   or meta.get("ip", "—")
    asn  = r.get("asn", "")  or meta.get("asn", "—")
    isp  = r.get("isp", "")  or meta.get("asnname", "") or meta.get("isp", "—")
    country = r.get("country", "") or meta.get("country", "—")
    reg  = r.get("registrar", "") or meta.get("registrar", "")

    # Card border colour — red for failed, normal for ok
    border_color = "#ff2d78" if failed else "#1e1e3f"
    st.markdown(
        f'<div style="border:1px solid {border_color};border-radius:4px;'
        f'padding:10px 12px;margin-bottom:4px;background:#0d0d1f;">',
        unsafe_allow_html=True,
    )

    # Header
    if failed:
        st.markdown(
            f'<div style="color:#ff2d78;font-weight:700;font-size:11px;'
            f'letter-spacing:1px;margin-bottom:4px;">✕ CAPTURE FAILED</div>',
            unsafe_allow_html=True,
        )
    st.markdown(f"**{dom}**")
    st.caption(
        f"IP: {ip}  ·  "
        f"{flag} {country}  ·  "
        f"ASN: {asn}  ·  "
        f"ISP: {isp}"
    )
    if reg:
        st.markdown(
            f'<div style="background:rgba(0,255,159,0.07);'
            f'border:1px solid rgba(0,255,159,0.3);'
            f'border-radius:3px;padding:4px 10px;'
            f'font-size:11px;margin:4px 0;color:#00ff9f;">'
            f'Registrar: <b>{reg}</b></div>',
            unsafe_allow_html=True,
        )
    else:
        st.caption("Registrar: — (RDAP lookup failed)")

    if failed:
        # Show cleaned error — strip verbose Playwright call log
        error = r.get("error", "unknown error")
        short = error.split("Call log:")[0].strip()
        st.caption(f"Error: {short}")
    else:
        st.caption(f">> {r.get('timestamp','—')}")

    st.markdown('</div>', unsafe_allow_html=True)

    # Screenshot or placeholder
    path = r.get("screenshot", "")
    if path and Path(path).exists():
        st.image(path, use_container_width=True)
    else:
        st.markdown(
            '<div style="background:#0d0d1f;border:1px dashed #1e1e3f;'
            'border-radius:4px;padding:20px;text-align:center;'
            'color:#4a5a6e;font-size:11px;margin:4px 0;">'
            '// SCREENSHOT NOT AVAILABLE //</div>',
            unsafe_allow_html=True,
        )

    # Buttons
    if uuid:
        st.link_button(
            ">> VIEW URLSCAN REPORT",
            f"https://urlscan.io/result/{uuid}/",
            use_container_width=True,
        )
    elif url:
        st.link_button(
            ">> OPEN URL",
            url if url.startswith("http") else f"https://{url}",
            use_container_width=True,
        )
    st.divider()


def _flag(iso: str) -> str:
    if not iso or len(iso) != 2:
        return "◉"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in iso.upper())


def render_evidence_grid(evidence_results: dict, domain_meta: dict | None = None):
    """Display forensic screenshots in a 2-column grid, including failed captures."""
    if not evidence_results:
        st.info("NO CAPTURES YET -- RUN FROM QUEUE TAB.")
        return

    domain_meta = domain_meta or {}
    ok     = {d: r for d, r in evidence_results.items() if not r.get("error")}
    failed = {d: r for d, r in evidence_results.items() if r.get("error")}

    st.markdown(
        f"**{len(ok)} captured**"
        + (f"  ·  **{len(failed)} failed**" if failed else ""),
    )
    st.markdown("<br>", unsafe_allow_html=True)

    # ── Successful captures ───────────────────────────────────────
    if ok:
        domains = list(ok.keys())
        for i in range(0, len(domains), 2):
            cols = st.columns(2)
            for j, dom in enumerate(domains[i:i+2]):
                with cols[j]:
                    _site_card(dom, ok[dom], domain_meta.get(dom, {}))

    # ── Failed captures ───────────────────────────────────────────
    if failed:
        st.markdown(
            '<div style="color:#ff2d78;font-family:Share Tech Mono,monospace;'
            'font-size:13px;letter-spacing:2px;margin:16px 0 8px;">'
            '// FAILED CAPTURES</div>',
            unsafe_allow_html=True,
        )
        domains_f = list(failed.keys())
        for i in range(0, len(domains_f), 2):
            cols = st.columns(2)
            for j, dom in enumerate(domains_f[i:i+2]):
                with cols[j]:
                    _site_card(dom, failed[dom],
                               domain_meta.get(dom, {}), failed=True)


# ─────────────────────────────────────────────────────────────────
# LIST VIEW (Tab 1 — Investigate)
#
# Checkbox state strategy:
#   - Each checkbox uses a stable key  "lv_chk_<domain>"
#   - Keys are pre-initialised in session_state ONCE (origin=True)
#   - No `value=` is passed to st.checkbox — Streamlit owns the state
#   - "Add To Queue" reads all lv_chk_* keys to collect selections
#   - "Select All" / "Clear" write directly to those keys
# ─────────────────────────────────────────────────────────────────

def _lv_key(domain: str) -> str:
    return f"lv_chk_{domain}"


def _lv_hkey(h: str, domain: str) -> str:
    return f"lv_hchk_{h[:12]}_{domain}"


def _init_lv_keys(origin: str, domain_meta: dict, hashes: list, hash_to_domains: dict):
    """
    Pre-initialise all list-view checkbox keys in session_state exactly once.
    Called at the top of render_list_view before any widgets are drawn.
    """
    # Origin — checked by default
    k = _lv_key(origin)
    if k not in st.session_state:
        st.session_state[k] = True

    # Related sites
    for dom in domain_meta:
        k = _lv_key(dom)
        if k not in st.session_state:
            st.session_state[k] = False

    # Hash sub-rows
    for h in hashes:
        for dom in hash_to_domains.get(h, []):
            k = _lv_hkey(h, dom)
            if k not in st.session_state:
                st.session_state[k] = False


def _lv_get_selected(origin: str, domain_meta: dict,
                     hashes: list, hash_to_domains: dict) -> set:
    """Collect all domains whose checkbox key is True."""
    selected = set()
    for dom in [origin] + list(domain_meta.keys()):
        if st.session_state.get(_lv_key(dom), False):
            selected.add(dom)
    for h in hashes:
        for dom in hash_to_domains.get(h, []):
            if st.session_state.get(_lv_hkey(h, dom), False):
                selected.add(dom)
    return selected


def _lv_set_all(origin: str, domain_meta: dict,
                hashes: list, hash_to_domains: dict, value: bool):
    """Set every list-view checkbox key to value."""
    for dom in [origin] + list(domain_meta.keys()):
        st.session_state[_lv_key(dom)] = value
    for h in hashes:
        for dom in hash_to_domains.get(h, []):
            st.session_state[_lv_hkey(h, dom)] = value


def _list_site_card(domain: str, meta: dict, screenshot_map: dict,
                    evidence_results: dict, backend, is_origin: bool = False,
                    chk_key: str = ""):
    """Render one site card. Checkbox state managed entirely by Streamlit via chk_key."""
    uuid    = meta.get("uuid", "")
    ip      = meta.get("ip", "—")
    country = meta.get("country", "—")
    flag    = "".join(chr(0x1F1E6 + ord(c) - ord("A"))
                      for c in country.upper()) if len(country) == 2 else "🌐"
    asn     = meta.get("asn", "—")
    isp     = meta.get("asnname", "") or meta.get("isp", "—")
    server  = meta.get("server", "—") or "—"
    hashes  = meta.get("shared_hashes", [])
    is_hc   = meta.get("high_confidence", False)
    ev      = evidence_results.get(domain, {})
    ev_ts   = ev.get("timestamp", "") or meta.get("evidence_ts", "")

    if is_origin:
        border    = "2px solid var(--sky)"
        badge     = "// ORIGIN"
        badge_cls = "badge-origin"
        glow      = "box-shadow:0 2px 12px rgba(72,191,227,0.18);"
    elif is_hc:
        border    = "2px solid var(--aqua)"
        badge     = "// HC"
        badge_cls = "badge-hc"
        glow      = "box-shadow:0 2px 12px rgba(100,223,223,0.18);"
    else:
        border    = "1px solid var(--border-bright)"
        badge     = "// SITE"
        badge_cls = "badge-site"
        glow      = ""

    col_chk, col_body, col_img = st.columns([0.4, 4.2, 1.4])

    with col_chk:
        st.markdown("<div style='padding-top:10px;'>", unsafe_allow_html=True)
        # No value= — Streamlit owns this state via chk_key
        st.checkbox("", key=chk_key, label_visibility="collapsed")
        st.markdown("</div>", unsafe_allow_html=True)

    with col_body:
        st.markdown(
            f'<div style="border:{border};border-radius:4px;'
            f'padding:12px 16px;background:var(--card);margin-bottom:2px;{glow}">'
            f'<span class="badge {badge_cls}">{badge}</span>'
            f'<div style="font-size:13px;font-weight:700;color:var(--text);'
            f'margin:6px 0 10px;letter-spacing:0.5px;">{domain}</div>'
            f'<div style="font-size:11px;color:var(--text-dim);line-height:2;">'
            f'<span style="color:var(--aqua);">IP:</span>&nbsp;{ip}&emsp;{flag}&nbsp;{country}'
            + (f'<br><span style="color:var(--text-dim);">Captured:</span>&nbsp;{ev_ts}' if ev_ts else '')
            + f'<br><span style="color:var(--aqua);">ISP:</span>&nbsp;{isp}'
            f'<br><span style="color:var(--aqua);">Hosting:</span>&nbsp;{server}'
            f'<br><span style="color:var(--aqua);">ASN:</span>&nbsp;{asn}'
            f'<br><span style="color:var(--aqua);">Hashes:</span>&nbsp;'
            f'<span style="color:var(--primary);font-weight:700;">{len(hashes)}</span>'
            f'</div></div>',
            unsafe_allow_html=True,
        )
        if uuid:
            st.link_button(">> URLSCAN REPORT", backend.urlscan_report(uuid),
                           use_container_width=True)

    with col_img:
        shot = ev.get("screenshot", "") or screenshot_map.get(domain, "")
        if not shot and uuid:
            shot = backend.urlscan_screenshot(uuid)

        _wrap_style = (
            f"border:{border};border-radius:5px;"
            f"overflow:hidden;{glow}"
        )

        if shot and isinstance(shot, str) and shot.startswith("http"):
            st.markdown(f'<div style="{_wrap_style}">', unsafe_allow_html=True)
            st.image(shot, use_container_width=True)
            st.markdown('</div>', unsafe_allow_html=True)
        elif shot and isinstance(shot, str) and Path(shot).exists():
            st.markdown(f'<div style="{_wrap_style}">', unsafe_allow_html=True)
            st.image(shot, use_container_width=True)
            st.markdown('</div>', unsafe_allow_html=True)
        else:
            st.markdown(
                f'<div style="border:1px dashed var(--border);border-radius:5px;'
                f'padding:24px 0;text-align:center;">'
                f'<span style="font-size:9px;color:var(--text-dim);">NO SHOT</span>'
                f'</div>',
                unsafe_allow_html=True,
            )


def _list_hash_card(h: str, related_domains: list, domain_meta: dict, backend):
    """Collapsible hash card with per-domain checkboxes."""
    is_hc = any(domain_meta.get(d, {}).get("high_confidence", False)
                for d in related_domains)
    label = (f"◆  {h[:20]}…{h[-8:]}  ·  {len(related_domains)} site(s)"
             + ("   ⚡ HC" if is_hc else ""))

    with st.expander(label, expanded=False):
        st.markdown(
            f'<div style="font-size:9px;letter-spacing:1px;color:var(--text-dim);'
            f'word-break:break-all;margin-bottom:10px;padding:6px 8px;'
            f'background:var(--card2);border-radius:3px;">{h}</div>',
            unsafe_allow_html=True,
        )
        for dom in related_domains:
            m      = domain_meta.get(dom, {})
            ip     = m.get("ip", "—")
            flag_c = m.get("country", "")
            flag   = "".join(chr(0x1F1E6 + ord(c) - ord("A"))
                             for c in flag_c.upper()) if len(flag_c) == 2 else "🌐"
            hc_tag = " ⚡" if m.get("high_confidence") else ""

            col_chk, col_info = st.columns([0.4, 5])
            with col_chk:
                # No value= here either
                st.checkbox("", key=_lv_hkey(h, dom), label_visibility="collapsed")
            with col_info:
                st.markdown(
                    f'<div style="padding:4px 0;font-size:12px;">'
                    f'<span style="color:var(--text);font-weight:600;">{dom}{hc_tag}</span>'
                    f'&nbsp;&nbsp;<code style="font-size:10px;">{ip}</code>'
                    f'&nbsp;{flag}&nbsp;{flag_c}</div>',
                    unsafe_allow_html=True,
                )
            st.divider()


def render_list_view(data: dict, backend):
    """
    List view — origin first, related sites, then hash cards.
    Checkboxes are state-managed by Streamlit (no value= override).
    Add To Queue commits selected domains to st.session_state.queue.
    """
    origin          = data["domain"]
    domain_meta     = data["domain_meta"]
    screenshot_map  = data.get("screenshot_map", {})
    hash_to_domains = data.get("hash_to_domains", {})
    hashes          = data.get("hashes", [])
    evidence        = st.session_state.get("evidence_results", {})

    # ── STEP 1: pre-init all checkbox keys (runs once per scan) ──
    _init_lv_keys(origin, domain_meta, hashes, hash_to_domains)

    # ── STEP 2: count current selections for the button label ────
    selected = _lv_get_selected(origin, domain_meta, hashes, hash_to_domains)
    n_sel    = len(selected)

    # ── STEP 3: action bar ────────────────────────────────────────
    col_all, col_none, col_sp, col_add = st.columns([1, 1, 4, 1.5])

    with col_all:
        if st.button("+ SELECT ALL", key="lv_all", use_container_width=True):
            _lv_set_all(origin, domain_meta, hashes, hash_to_domains, True)
            st.rerun()

    with col_none:
        if st.button("✕ CLEAR", key="lv_none", use_container_width=True):
            _lv_set_all(origin, domain_meta, hashes, hash_to_domains, False)
            st.rerun()

    with col_sp:
        if n_sel:
            st.markdown(
                f'<div style="padding-top:10px;font-size:11px;color:var(--text-dim);">'
                f'{n_sel} selected</div>',
                unsafe_allow_html=True,
            )

    with col_add:
        if st.button(
            f">> ADD TO QUEUE",
            key="lv_add_queue",
            type="primary",
            use_container_width=True,
            disabled=n_sel == 0,
        ):
            st.session_state.queue |= selected
            st.rerun()

    st.divider()

    # ── STEP 4: origin card ───────────────────────────────────────
    st.markdown(
        '<div style="font-size:10px;letter-spacing:3px;color:var(--orange);'
        'margin-bottom:8px;">// ORIGIN</div>',
        unsafe_allow_html=True,
    )
    origin_meta = {
        "uuid": data.get("scan_uuid", ""),
        "ip": "—", "country": "—", "asn": "—",
        "asnname": "—", "server": "—",
        "shared_hashes": hashes, "high_confidence": False,
    }
    _list_site_card(origin, origin_meta, screenshot_map, evidence, backend,
                    is_origin=True, chk_key=_lv_key(origin))

    # ── STEP 5: related sites ─────────────────────────────────────
    if domain_meta:
        st.markdown(
            '<div style="font-size:10px;letter-spacing:3px;color:var(--cobalt);'
            'margin:18px 0 8px;">// RELATED SITES</div>',
            unsafe_allow_html=True,
        )
        sorted_domains = sorted(
            domain_meta.items(),
            key=lambda x: (not x[1].get("high_confidence", False), x[0])
        )
        for dom, meta in sorted_domains:
            _list_site_card(dom, meta, screenshot_map, evidence, backend,
                            chk_key=_lv_key(dom))

    # ── STEP 6: hash cards ────────────────────────────────────────
    if hashes:
        st.divider()
        st.markdown(
            '<div style="font-size:10px;letter-spacing:3px;color:var(--pink);'
            'margin:18px 0 8px;">// SHARED HASHES — expand to select sites</div>',
            unsafe_allow_html=True,
        )
        for h in hashes:
            related = hash_to_domains.get(h, [])
            if related:
                _list_hash_card(h, related, domain_meta, backend)