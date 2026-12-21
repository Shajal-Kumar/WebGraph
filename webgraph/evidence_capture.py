"""
evidence_capture.py — Forensic screenshot engine
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Launches capture_worker.py as a subprocess so Playwright
runs in a fresh process with its own main thread.

WHY A SUBPROCESS:
  Playwright internally uses asyncio.create_subprocess_exec() to launch
  Chromium. On Windows (Python 3.12+), this call raises NotImplementedError
  when made from any non-main thread — which is exactly where Streamlit
  runs user code. No amount of event loop policy switching fixes this.

  The only reliable solution is to spawn a completely separate Python
  process (capture_worker.py). That process has its own main thread,
  its own event loop, and Playwright works correctly inside it.

  This approach also works correctly on Linux (GitHub Codespaces) and
  macOS — the subprocess is simply a clean Python process on all platforms.

TEMP FILE LOCATION:
  Temp files are written into the capture output directory rather than /tmp.
  In some sandboxes (e.g. GitHub Codespaces) /tmp can sit on a different
  filesystem mount that the subprocess cannot reliably access.

STDERR HANDLING:
  stderr=subprocess.STDOUT merges stderr into stdout. Using separate
  stderr=subprocess.PIPE can deadlock if stderr fills the OS pipe buffer
  (~65KB) while the main process is blocked reading stdout.

PROGRESS:
  The worker prints "OK domain" or "ERR domain: reason" for each capture.
  These are parsed here to drive the Streamlit progress bar without needing
  a shared queue or threading.
"""

import sys
import json
import subprocess
from pathlib import Path
from typing import Callable


def capture_all(
    domains: list[str],
    domain_meta: dict,
    output_dir: Path,
    concurrency: int = 3,           # kept for API compatibility; worker is sequential
    progress_callback: Callable | None = None,
) -> dict[str, dict]:
    """
    Capture forensic screenshots for all domains.

    Spawns capture_worker.py as a subprocess. Playwright runs inside
    that process's main thread — the only approach that works on both
    Windows (Python 3.12+) and GitHub Codespaces (Linux).

    Args:
        domains:           list of domain strings to capture
        domain_meta:       { domain → meta dict } from urlscan pivot
        output_dir:        folder to save PNG files
        concurrency:       accepted for API compat, currently unused
                           (worker runs sequentially for stability)
        progress_callback: fn(completed, total, domain, result_dict)
                           called after each domain finishes

    Returns:
        { domain → result_dict } where result_dict contains:
            domain, url, ip, asn, isp, registrar, country, flag,
            timestamp, screenshot (path), error (str, empty if ok)

    Raises:
        FileNotFoundError: if capture_worker.py is not in the same folder
        RuntimeError:      if the worker exits without producing output
    """
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # ── Locate worker script ──────────────────────────────────────
    worker = Path(__file__).parent / "capture_worker.py"
    if not worker.exists():
        raise FileNotFoundError(
            f"capture_worker.py not found at {worker}. "
            "It should sit next to evidence_capture.py."
        )

    # ── Write input/output temp files next to the captures ────────
    # (the output dir is always writable; the package dir may not be)
    input_path  = str(output_dir / ".capture_input.json")
    output_path = str(output_dir / ".capture_output.json")

    Path(input_path).write_text(
        json.dumps({
            "domains":     domains,
            "domain_meta": domain_meta,
            "output_dir":  str(output_dir),
            "timeout_ms":  20000,
            "concurrency": concurrency,
        }, ensure_ascii=False),
        encoding="utf-8",
    )

    total     = len(domains)
    completed = [0]

    # Log the exact command for debugging
    cmd = [sys.executable, str(worker), input_path, output_path]
    print(f"[capture] launching: {' '.join(cmd)}", flush=True)

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,   # merged — avoids pipe buffer deadlock
            text=True,
            encoding="utf-8",
            errors="replace",
        )

        # ── Stream worker output ──────────────────────────────────
        all_lines = []
        for line in proc.stdout:
            line = line.rstrip()
            if not line:
                continue
            all_lines.append(line)
            print(line, flush=True)   # echo to Streamlit terminal

            # Worker prints "OK domain" or "ERR domain: reason"
            if line.startswith("OK ") or line.startswith("ERR "):
                completed[0] += 1
                domain = line.split(" ", 1)[1].split(":")[0].strip()
                error  = line.split(":", 1)[1].strip() if line.startswith("ERR ") else ""

                # Build a minimal result for the progress callback
                # (full result comes from the output JSON after completion)
                pseudo_result = {
                    "domain":     domain,
                    "error":      error,
                    "ip":         domain_meta.get(domain, {}).get("ip", ""),
                    "country":    domain_meta.get(domain, {}).get("country", ""),
                    "flag":       _flag(domain_meta.get(domain, {}).get("country", "")),
                    "asn":        domain_meta.get(domain, {}).get("asn", ""),
                    "isp":        domain_meta.get(domain, {}).get("asnname", ""),
                    "registrar":  domain_meta.get(domain, {}).get("registrar", ""),
                    "timestamp":  "",
                    "screenshot": "",
                }
                if progress_callback:
                    progress_callback(completed[0], total, domain, pseudo_result)

        proc.wait()

        # ── Read results ──────────────────────────────────────────
        if not Path(output_path).exists():
            detail = "\n".join(all_lines[-20:]) if all_lines else "Worker produced no output."
            raise RuntimeError(
                f"Worker exited (code {proc.returncode}) without producing results.\n\n"
                f"Command: {' '.join(cmd)}\n\n"
                f"Output:\n{detail}"
            )

        return json.loads(Path(output_path).read_text(encoding="utf-8"))

    finally:
        # Always clean up temp files even if an exception occurred
        for p in (input_path, output_path):
            try:
                Path(p).unlink(missing_ok=True)
            except Exception:
                pass


# ── Helpers ───────────────────────────────────────────────────────

def _flag(iso: str) -> str:
    """Convert ISO 3166-1 alpha-2 country code to emoji flag."""
    if not iso or len(iso) != 2:
        return "◉"
    return "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in iso.upper())