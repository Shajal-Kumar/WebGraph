![WebGraph banner](assets/Webgraph.png)

# WebGraph

**Map phishing infrastructure from a single urlscan.io scan.** Give WebGraph one suspicious domain and it pivots on shared resource hashes to find other sites built from the same kit, then draws the result as an interactive graph you can explore and capture evidence from.

> **Status: early (v0.1).** It works, it's rough, and it's being rebuilt in the open. See the [roadmap](#roadmap) for where it's going and [what it can't do yet](#limitations).

![WebGraph demo](assets/Webgraph%20Demo.gif)

## What it does

```
[ Scan domain ] → [ Pivot on resource hashes ] → [ Infrastructure graph ]
                                                         ↓
                                          [ Queue sites you care about ]
                                                         ↓
                                  [ Capture live-page evidence (optional) ]
```

- **Hash pivoting.** Pulls the SHA256 hashes of resources a page loaded, then asks urlscan.io which other scanned pages loaded the same ones.
- **Interactive graph with a fixed layout.** Positions are computed once, so the graph doesn't drift when you click around. Sites link directly (weighted by shared hashes) or through hash nodes you can toggle on. A list view is available too.
- **Tools for big graphs.** Filter by minimum shared hashes, group and tint by hosting ASN or high-confidence cluster, and focus on a node to see only it and its neighbours.
- **High-confidence clusters.** Domains that share three or more hashes with each other are flagged, since a single shared hash is often just a common library.
- **Evidence capture (optional).** Full-page screenshots of the live site in headless Chromium, with a metadata bar burned in: URL, IP, ASN, ISP, registrar, country and timestamp. Registrar data comes from RDAP, with `tldextract` handling multi-part TLDs like `.co.uk`.
- **Scan log.** Every scan is appended to `reports/scan_log.csv`.

## Quick start

You need a [urlscan.io API key](https://urlscan.io/user/signup).

### Docker (includes the evidence-capture browser)

```bash
git clone https://github.com/Shajal-Kumar/webgraph.git
cd webgraph
cp .env.example .env        # then put your key in .env (or paste it in the sidebar)
docker compose up --build
```

Open <http://localhost:8501>. The first build takes a few minutes (it pulls the Playwright base image). Output is written to `./reports`.

The port is bound to `127.0.0.1` on purpose: WebGraph has no authentication, so don't expose it to a network you don't trust.

### Local Python

```bash
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
playwright install chromium                           # only needed for evidence capture
export URLSCAN_API_KEY=your_key_here                  # or paste it in the sidebar
streamlit run app.py
```

## Using it

1. **Investigate.** Enter a domain (or upload a CSV, one domain per row) and run the scan. Reuses any urlscan scan from the last 24 hours before spending a new one.
2. Click a node to inspect it and queue it. Use the controls above the graph: **Show hashes**, **Group by** (ASN or HC cluster), **Min shared hashes**, and **Focus selected node**. Scroll to zoom and drag to pan; labels appear as you zoom in. Turn on **Show hashes** and click a hash to preview and queue everything connected to it.
3. **Queue.** Review what you selected and run evidence capture.
4. **Evidence.** Browse the screenshots.

## Project layout

```
webgraph/
├── app.py                      Streamlit entry point
├── webgraph/
│   ├── urlscan_pivot.py        urlscan.io scan + hash-pivot backend
│   ├── graph_builder.py        graph node/edge construction
│   ├── components.py           UI components
│   ├── evidence_capture.py     launches the capture worker
│   └── capture_worker.py       Playwright subprocess (screenshots, RDAP, ASN)
├── assets/styles.css           theme
├── .streamlit/config.toml
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

Playwright runs in its own subprocess (`capture_worker.py`) because it can't launch Chromium from the non-main threads Streamlit uses to run your code, notably on Windows with Python 3.12+.

## Safety notes

- **Evidence capture visits the live site from your machine.** That exposes your IP to the operator of a malicious site and loads whatever they serve. Run it in the Docker container or a throwaway VM, ideally behind a network you're happy to burn. Skip the capture step if you only need the graph; urlscan's own screenshots are shown without it.
- Capture and enrichment make requests to third parties: the sites themselves, RDAP servers, and [ipinfo.io](https://ipinfo.io) for ASN/ISP.
- Your API key stays on your machine and is only sent to urlscan.io. It is held in the Streamlit session, and the app also sets it as an environment variable for its own process.
- Scans use urlscan.io's search and scan APIs. Check their terms and rate limits for your account tier.

## Limitations

- **Hash noise.** The built-in hash allowlist is empty. Common libraries (jQuery, Bootstrap, analytics snippets) can connect unrelated sites, so treat single-hash links with suspicion. Fixing this properly is the first roadmap item.
- **Public scans only.** You see what has been scanned on urlscan.io, which is a sample of the web, not all of it.
- **Pivot depth is capped** at the first 10 results per hash.
- **Big graphs are still being tuned.** With hashes hidden, each site shows only its three strongest links to other sites. Very large graphs (hundreds of sites) may need zooming; the initial view is not auto-fitted.
- **No persistence.** The graph lives in your browser session; only the scan log and screenshots are saved.
- Not yet tested at scale or across many platforms. Expect bugs and please file them.


## Contributing

Issues and pull requests are welcome. If you're reporting a bug, include what you scanned (defanged, please: `example[.]com`) and what you expected. Please don't paste live victim data or credentials into issues.

## License

Apache 2.0. See [LICENSE](LICENSE).
