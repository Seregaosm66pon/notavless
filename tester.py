"""
Nota Vless - Ultimate High-Speed Proxy Health Checker & Latency Benchmark.
Cyberpunk / Rich-powered terminal UI with real-time animated stats,
multi-sample jitter calculations, genuine TLS 1.3 SNI ClientHello DPI probes,
dual-core (sing-box + Xray) end-to-end HTTP tunneling, bandwidth speedtests,
and one-click clipboard export.
"""

from __future__ import annotations

import argparse
import asyncio
import html as html_lib
import json
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

# Ensure UTF-8 output on Windows consoles
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from checker import (
    NodeCheckResult,
    _hardcore_stress_one_sync,
    benchmark_nodes,
    build_full_client_configs,
    build_health_report,
    build_sing_box_outbound,
    build_tls_client_hello,
    build_xray_outbound,
    check_node_advanced,
    compute_node_grade,
    detect_country_info,
    enrich_results_geoip,
    find_sing_box_executable,
    find_xray_executable,
    get_security_tag,
    is_whitelist_asn,
    make_sparkline,
    measure_node_speed,
    probe_direct_baseline,
    probe_nodes_http_batch,
    probe_proxy_exit_ip,
    probe_proxy_http,
    probe_sni_dpi_bypass,
    run_hardcore_stress_batch,
)
from config import (
    HYSTERIA2_SUBSCRIPTION_OUTPUT,
    MEGA_FASTEST_OUTPUT,
    MEGA_FASTEST_URL,
    MEGA_SUBSCRIPTION_OUTPUT,
    MEGA_SUBSCRIPTION_URL,
    REPO_ROOT,
    TROJAN_SUBSCRIPTION_OUTPUT,
    VPN_SUBSCRIPTION_OUTPUT,
    VPN_SUBSCRIPTION_OUTPUT_LTE,
    VPN_SUBSCRIPTION_OUTPUT_WIFI,
)
from protocols import (
    ParsedConfig,
    decrypt_or_extract_target,
    is_encrypted_sub_or_wrapper,
    parse_any_proxy_url,
)
from refresh_vless_repo import normalize_urls, write_base64_file, write_output_file

console = Console()

SOURCE_ALIASES: dict[str, Path] = {
    "mega": REPO_ROOT / MEGA_SUBSCRIPTION_OUTPUT,
    "fastest": REPO_ROOT / MEGA_FASTEST_OUTPUT,
    "all": REPO_ROOT / VPN_SUBSCRIPTION_OUTPUT,
    "lte": REPO_ROOT / VPN_SUBSCRIPTION_OUTPUT_LTE,
    "wifi": REPO_ROOT / VPN_SUBSCRIPTION_OUTPUT_WIFI,
    "trojan": REPO_ROOT / TROJAN_SUBSCRIPTION_OUTPUT,
    "hy2": REPO_ROOT / HYSTERIA2_SUBSCRIPTION_OUTPUT,
    "local": REPO_ROOT / "local_fastest.txt",
}


def copy_to_clipboard(text: str) -> bool:
    """Copy text to OS clipboard (Windows clip, macOS pbcopy, Linux wl-copy/xclip/xsel)."""
    try:
        if sys.platform == "win32":
            p = subprocess.Popen(["clip"], stdin=subprocess.PIPE)
            p.communicate(text.encode("utf-16le"))
            return p.returncode == 0
        if sys.platform == "darwin":
            p = subprocess.Popen(["pbcopy"], stdin=subprocess.PIPE)
            p.communicate(text.encode("utf-8"))
            return p.returncode == 0
        for cmd in (["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]):
            try:
                p = subprocess.Popen(cmd, stdin=subprocess.PIPE)
                p.communicate(text.encode("utf-8"))
                if p.returncode == 0:
                    return True
            except FileNotFoundError:
                continue
    except Exception:
        pass
    return False


def _resolve_source_file(source: str) -> Path:
    key = (source or "mega").strip().lower()
    if key in SOURCE_ALIASES:
        return SOURCE_ALIASES[key]
    cand = Path(source)
    if cand.is_absolute():
        return cand
    return REPO_ROOT / cand


def _filter_configs(
    configs: list[ParsedConfig],
    country: str = "",
    proto: str = "",
) -> list[ParsedConfig]:
    filtered = configs
    c_filter = (country or "").strip().lower()
    if c_filter:
        out: list[ParsedConfig] = []
        for cfg in filtered:
            code, _, ru_name = detect_country_info(cfg.remark, cfg.host, cfg.sni)
            if c_filter == code.lower() or c_filter in ru_name.lower() or c_filter in cfg.remark.lower():
                out.append(cfg)
        filtered = out

    p_filter = (proto or "").strip().lower()
    if p_filter:
        if p_filter == "reality":
            filtered = [c for c in filtered if c.security.lower() == "reality"]
        elif p_filter in ("hy2", "hysteria2"):
            filtered = [c for c in filtered if c.protocol.lower() == "hysteria2"]
        elif p_filter in ("xhttp", "ws", "grpc", "tcp"):
            filtered = [c for c in filtered if (c.network_type or "tcp").lower() == p_filter]
        else:
            filtered = [c for c in filtered if c.protocol.lower() == p_filter]
    return filtered


def get_hero_banner() -> Panel:
    """Return stylized cyberpunk ASCII hero banner with active engine badges."""
    ascii_art = r"""
 ███╗   ██╗ ██████╗ ████████╗ █████╗     ██╗   ██╗██╗     ███████╗███████╗
 ████╗  ██║██╔═══██╗╚══██╔══╝██╔══██╗    ██║   ██║██║     ██╔════╝██╔════╝
 ██╔██╗ ██║██║   ██║   ██║   ███████║    ██║   ██║██║     █████╗  ███████╗
 ██║╚██╗██║██║   ██║   ██║   ██╔══██║    ╚██╗ ██╔╝██║     ██╔══╝  ╚════██║
 ██║ ╚████║╚██████╔╝   ██║   ██║  ██║     ╚████╔╝ ███████╗███████╗███████║
 ╚═╝  ╚═══╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝      ╚═══╝  ╚══════╝╚══════╝╚══════╝
    ⚡ ULTIMATE MULTI-PROTOCOL SPEED BENCHMARK & DPI HEALTH ENGINE ⚡"""

    banner_text = Text(ascii_art, style="bold cyan")
    sub = Text(
        "VLESS (Reality / Vision / WS / gRPC / xHTTP) • Trojan TLS 1.3 • Hysteria 2 • TSPU Audit",
        style="bold magenta",
    )
    elements = [Align.center(banner_text), Align.center(sub)]
    sb_bin = find_sing_box_executable()
    xray_bin = find_xray_executable()
    if sb_bin and xray_bin:
        elements.append(
            Align.center(
                Text(
                    "⚡ Dual-Core Active: sing-box (HTTPS 204) + Xray (xHTTP/Reality Tunnel + Speedtest)",
                    style="bold green",
                )
            )
        )
    elif sb_bin:
        elements.append(
            Align.center(Text("⚡ Core: sing-box (HTTPS 204 Real HTTP Tunnel Active)", style="bold green"))
        )
    elif xray_bin:
        elements.append(
            Align.center(Text("⚡ Core: Xray (Multi-Inbound HTTP Tunnel + Speedtest Active)", style="bold green"))
        )
    else:
        elements.append(
            Align.center(Text("Xray и sing-box не найдены. Подтвердить туннели невозможно.", style="yellow"))
        )
    return Panel(
        Group(*elements),
        border_style="bright_blue",
        box=box.ROUNDED,
        padding=(0, 1),
    )


def make_stat_card(title: str, value: str, color: str, subtitle: str = "") -> Panel:
    """Render a compact glowing metric card."""
    t = Text()
    t.append(f"{value}\n", style=f"bold {color}")
    if subtitle:
        t.append(f"{subtitle}", style="dim")
    return Panel(
        Align.center(t),
        title=f"[bold {color}]{title}[/]",
        border_style=color,
        box=box.ROUNDED,
        padding=(0, 1),
    )


def render_distribution_bar(rep: dict) -> Text:
    """Create a proportional colored visual bar for latency tiers."""
    total = rep["total"] or 1
    tiers = rep["tiers"]

    bar_len = 44
    u_len = int(round(tiers["ultra"] / total * bar_len))
    f_len = int(round(tiers["fast"] / total * bar_len))
    n_len = int(round(tiers["normal"] / total * bar_len))
    s_len = int(round(tiers["slow"] / total * bar_len))
    d_len = int(round(rep["dead"] / total * bar_len))
    pending = int(round(rep["untested"] / total * bar_len))

    bar = Text()
    bar.append("█" * u_len, style="bold cyan")
    bar.append("█" * f_len, style="bold green")
    bar.append("█" * n_len, style="bold yellow")
    bar.append("█" * s_len, style="bold red")
    bar.append("█" * d_len, style="dim red")
    bar.append("░" * pending, style="dim")
    return bar


class BenchmarkSessionUI:
    """Interactive live benchmark coordinator with throttled Rich Live display."""

    def __init__(self, configs: list[ParsedConfig], concurrency: int = 48, label: str = "mega_sub.txt") -> None:
        self.configs = configs
        self.concurrency = concurrency
        self.label = label
        self.total = len(configs)
        self.completed = 0
        self.results: list[NodeCheckResult] = []
        self.recent_events: list[NodeCheckResult] = []
        self.start_time = time.time()

        # Running counts
        self.c_ultra = 0
        self.c_fast = 0
        self.c_normal = 0
        self.c_slow = 0
        self.c_dead = 0
        self.c_tls_ok = 0
        self.live_pings: list[float] = []

    def on_node_done(self, done: int, total: int, res: NodeCheckResult) -> None:
        self.completed = done
        self.results.append(res)
        self.recent_events.append(res)
        if len(self.recent_events) > 8:
            self.recent_events.pop(0)

        if res.alive and res.config.protocol != "hysteria2":
            self.live_pings.append(res.latency_ms)
            if res.tls_ok:
                self.c_tls_ok += 1
            if res.quality_tier == "⚡ ULTRA":
                self.c_ultra += 1
            elif res.quality_tier == "🟢 FAST":
                self.c_fast += 1
            elif res.quality_tier == "🟡 NORMAL":
                self.c_normal += 1
            else:
                self.c_slow += 1
        elif not res.alive:
            self.c_dead += 1

    def make_live_renderable(self) -> Group:
        elapsed = time.time() - self.start_time
        speed = self.completed / elapsed if elapsed > 0.05 else 0.0
        pct = (self.completed / self.total * 100.0) if self.total else 0.0
        rem_sec = (self.total - self.completed) / speed if speed > 0.1 else 0.0

        # 1. Header Progress Bar
        bar_width = 34
        filled = int(bar_width * (self.completed / self.total)) if self.total else 0
        progress_bar = f"[bold cyan]{'━' * filled}[/][bright_black]{'━' * (bar_width - filled)}[/]"

        prog_text = Text()
        prog_text.append(f"[{self.label}] {self.completed}/{self.total} ({pct:>5.1f}%) ", style="bold white")
        prog_text.append(f" • {speed:.1f} узлов/сек ", style="bold yellow")
        prog_text.append(f" • {elapsed:.1f}s (осталось ~{rem_sec:.0f}s)", style="dim")

        header_panel = Panel(
            Group(
                Align.center(prog_text),
                Align.center(Text.from_markup(progress_bar)),
            ),
            title="[bold cyan]Предварительная проверка адресов и портов[/]",
            border_style="cyan",
            box=box.ROUNDED,
            padding=(0, 1),
        )

        # 2. Metric Counters Cards
        success_rate = (len(self.live_pings) / self.completed * 100.0) if self.completed else 0.0
        avg_ping = (sum(self.live_pings) / len(self.live_pings)) if self.live_pings else 0.0
        best_ping = min(self.live_pings) if self.live_pings else 0.0

        cards = Columns(
            [
                make_stat_card("⚡ УЛЬТРА", str(self.c_ultra), "cyan", "< 85ms"),
                make_stat_card("🟢 БЫСТРЫЕ", str(self.c_fast), "green", "85-180ms"),
                make_stat_card("🟡 НОРМА", str(self.c_normal), "yellow", "180-350ms"),
                make_stat_card("🔴 МЕДЛЕН", str(self.c_slow), "red", "> 350ms"),
                make_stat_card("💀 МЕРТВЫЕ", str(self.c_dead), "bright_black", "RST/Drop"),
                make_stat_card("🔒 TLS/SNI", str(self.c_tls_ok), "bright_green", f"Успех {success_rate:.0f}%"),
                make_stat_card("⚡ ЛУЧШИЙ", f"{best_ping:.0f} ms", "bright_white", f"Сред: {avg_ping:.0f}ms"),
            ],
            expand=True,
        )

        # 3. Rolling Live Events Table (responsive for 80-col and wide consoles)
        compact = console.width < 110
        feed_table = Table(
            box=box.SIMPLE_HEAD,
            expand=True,
            show_header=True,
            header_style="bold magenta",
            padding=(0, 1),
        )
        feed_table.add_column("Статус", min_width=8, no_wrap=True)
        feed_table.add_column("Фл", width=3, justify="center", no_wrap=True)
        feed_table.add_column("Протокол", ratio=2, min_width=12)
        feed_table.add_column("Сервер:Порт", ratio=2, min_width=14)
        feed_table.add_column("RTT / ±Jit", min_width=10, justify="right", no_wrap=True)
        if not compact:
            feed_table.add_column("Тренд", width=6, justify="center", no_wrap=True)
        feed_table.add_column("SNI / Диагностика", ratio=2, min_width=15)

        for res in self.recent_events[-8:]:
            flag = res.country_flag or "🌐"
            cfg = res.config
            sec_disp = res.security_tag or cfg.security.upper()
            proto_disp = f"[bold cyan]{cfg.protocol.upper()}[/] [dim]{sec_disp}[/]"
            host_disp = f"{cfg.host}:{cfg.port}"
            if len(host_disp) > 22:
                host_disp = f"{cfg.host[:14]}..:{cfg.port}"
            sni_disp = cfg.sni or "-"

            if res.alive:
                tier_color = (
                    "cyan" if "ULTRA" in res.quality_tier
                    else "green" if "FAST" in res.quality_tier
                    else "yellow" if "NORMAL" in res.quality_tier
                    else "red"
                )
                status_txt = "[dim]DNS[/]" if cfg.protocol == "hysteria2" else "[cyan]TCP[/]"
                rtt_jit_txt = f"[bold {tier_color}]{res.latency_ms:.0f}ms[/] [dim]±{res.jitter_ms:.0f}[/]"
                if cfg.protocol == "hysteria2":
                    rtt_jit_txt = "—"
                spark_txt = f"[{tier_color}]{res.sparkline}[/]"
                if res.tls_ok:
                    sni_disp = f"[green]✔[/] {sni_disp[:20]}"
                else:
                    sni_disp = f"[yellow]⚠[/] {res.tls_detail or sni_disp[:20]}"
            else:
                status_txt = "[dim red]💀 DEAD[/]"
                rtt_jit_txt = "[dim]--[/]"
                spark_txt = "[dim red]───[/]"
                sni_disp = f"[dim red]{res.error_msg or 'Timeout'}[/]"

            row = [status_txt, flag, proto_disp, host_disp, rtt_jit_txt]
            if not compact:
                row.append(spark_txt)
            row.append(sni_disp)
            feed_table.add_row(*row)

        events_panel = Panel(
            feed_table,
            title="[bold magenta]Проверка сети • туннели ещё не подтверждены[/]",
            border_style="magenta",
            box=box.ROUNDED,
            padding=(0, 1),
        )

        return Group(header_panel, cards, events_panel)


def _pick_verified_pool(results: list[NodeCheckResult]) -> list[NodeCheckResult]:
    """Only proven tunnels may enter rankings, clipboard or subscriptions."""
    return [r for r in results if r.verified]


def _save_local_fastest(
    alive_nodes: list[NodeCheckResult],
    latencies_map: dict[tuple[str, str, int], float],
) -> tuple[Path, int, bool]:
    """Leave the previous export intact when the current audit has no winners."""
    pool = _pick_verified_pool(alive_nodes)
    local_path = REPO_ROOT / "local_fastest.txt"
    if not pool:
        return local_path, 0, False
    urls = normalize_urls([r.config for r in pool[:100]], latencies_map)
    write_output_file(urls, local_path, "Nota Vless Local Fastest")
    write_base64_file(urls, REPO_ROOT / "local_fastest_base64.txt")
    return local_path, len(urls), True


def _format_unblock_pills(unblock_map: dict[str, bool]) -> str:
    if not unblock_map:
        return ""
    parts = []
    for key in ("CF", "YT", "DC", "TG", "GH"):
        if key in unblock_map:
            parts.append(f"[bright_green]{key}✓[/]" if unblock_map[key] else f"[red]{key}✗[/]")
    return " ".join(parts)


def export_json_report(
    results: list[NodeCheckResult],
    rep: dict,
    output_path: Path,
    source_label: str = "mega_sub.txt",
    direct_baseline: dict[str, bool] | None = None,
) -> Path:
    """Export full structured audit metrics to JSON."""
    export_data = {
        "timestamp": datetime.now().isoformat(),
        "source": source_label,
        "direct_baseline": dict(direct_baseline) if direct_baseline else {},
        "summary": rep,
        "all_nodes": [
            {
                "host": r.config.host,
                "port": r.config.port,
                "protocol": r.config.protocol,
                "network": r.config.network_type,
                "security": r.security_tag,
                "alive": r.verified,
                "precheck_passed": r.alive,
                "status": r.status,
                "http_probe_msg": r.http_probe_msg,
                "tls_ok": r.tls_ok,
                "tls_detail": r.tls_detail,
                "latency_ms": r.latency_ms,
                "jitter_ms": r.jitter_ms,
                "country": r.country_name,
                "flag": r.country_flag,
                "tier": r.quality_tier if r.verified else None,
                "grade": compute_node_grade(r),
                "http_ok": r.http_ok,
                "http_delay_ms": r.http_delay_ms,
                "http_loss_pct": r.http_loss_pct,
                "http_jitter_ms": r.http_jitter_ms,
                "multi_ok": r.multi_ok,
                "multi_total": r.multi_total,
                "unblock_map": dict(r.unblock_map),
                "bypass_verdict": r.bypass_verdict,
                "core_used": r.core_used,
                "speed_mbps": r.speed_mbps,
                "exit_ip": r.exit_ip,
                "exit_country": r.exit_country,
                "isp": r.isp,
                "wl_asn": r.wl_asn,
                "raw_url": r.config.raw_url,
            }
            for r in results
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(export_data, ensure_ascii=False, indent=2), encoding="utf-8")
    return output_path


def export_html_report(
    results: list[NodeCheckResult],
    rep: dict,
    output_path: Path,
    source_label: str = "mega_sub.txt",
    direct_baseline: dict[str, bool] | None = None,
) -> Path:
    """Generate a self-contained cyberpunk interactive HTML benchmark dashboard."""
    export_pool = _pick_verified_pool(results)
    top_urls_js = json.dumps([r.config.raw_url for r in export_pool[:10]], ensure_ascii=False)
    sub_urls_js = json.dumps([r.config.raw_url for r in export_pool[:100]], ensure_ascii=False)
    rows_html: list[str] = []

    for idx, r in enumerate(results[:200], 1):
        grade = compute_node_grade(r)
        is_http = "1" if r.verified else "0"
        is_wl = "1" if r.wl_asn else "0"
        is_s = "1" if ("S+" in grade or "🔥 S" in grade) else "0"
        is_reality = "1" if (r.config.security or "").lower() == "reality" else "0"
        is_full = "1" if (r.verified and r.multi_total > 0 and r.multi_ok == r.multi_total) else "0"
        pills = []
        for k in ("CF", "YT", "DC", "TG", "GH"):
            if k in r.unblock_map:
                cls = "pill-ok" if r.unblock_map[k] else "pill-fail"
                mark = "✓" if r.unblock_map[k] else "✗"
                pills.append(f'<span class="pill {cls}">{k}{mark}</span>')
        pills_html = "".join(pills) or '<span class="pill pill-dim">TCP/TLS</span>'
        spd_html = f'<div class="spd">{r.speed_mbps:.1f} Mbps</div>' if r.speed_mbps > 0 else '<span class="muted">—</span>'
        http_html = (
            f'<span class="ok">{r.http_delay_ms:.0f}ms</span> <span class="muted">({r.http_loss_pct:.0f}% loss)</span>'
            if r.verified
            else f'<span class="warn">{html_lib.escape(r.http_probe_msg or r.error_msg or "Не проверен")}</span>'
        )
        wl_tag = '<span class="wl-badge">WL</span>' if r.wl_asn else ""
        core_tag = f'<span class="muted">[{html_lib.escape(r.core_used)}]</span>' if r.core_used else ""
        exit_info = f'<div class="muted">↳ {html_lib.escape(r.exit_ip)} {html_lib.escape(r.exit_country)}</div>' if r.exit_ip else ""
        isp_info = f'<div class="muted">{html_lib.escape(r.isp[:28])}</div>' if r.isp else ""
        copy_button = ""
        if r.verified:
            raw_attr = html_lib.escape(r.config.raw_url, quote=True)
            copy_button = f'<button class="btn-copy" data-url="{raw_attr}" onclick="copyNode(this)">Copy</button>'
        search_blob = html_lib.escape(
            f"{r.country_name} {r.config.host} {r.config.protocol} {r.security_tag} {r.isp} {r.exit_ip} {r.exit_country}".lower(),
            quote=True,
        )
        rows_html.append(
            f'<tr data-http="{is_http}" data-wl="{is_wl}" data-s="{is_s}" data-reality="{is_reality}" data-full="{is_full}" data-q="{search_blob}">'
            f'<td>#{idx}</td>'
            f'<td>{html_lib.escape(r.country_flag)} {html_lib.escape(r.country_name)} {wl_tag}{isp_info}</td>'
            f'<td><span class="proto">{html_lib.escape(r.config.protocol.upper())}</span> <span class="muted">{html_lib.escape(r.security_tag)}</span> {core_tag}</td>'
            f'<td><code>{html_lib.escape(r.config.host)}:{r.config.port}</code>{exit_info}</td>'
            f'<td><b>{r.latency_ms:.1f}ms</b> <span class="muted">±{r.jitter_ms:.0f}</span></td>'
            f'<td>{http_html}</td>'
            f'<td>{spd_html}</td>'
            f'<td>{pills_html}</td>'
            f'<td><b>{html_lib.escape(grade)}</b></td>'
            f'<td>{copy_button}</td>'
            f'</tr>'
        )

    baseline_html = ""
    if direct_baseline:
        b_pills = []
        for k in ("CF", "YT", "DC", "TG", "GH"):
            if k in direct_baseline:
                cls = "pill-ok" if direct_baseline[k] else "pill-fail"
                mark = "✓" if direct_baseline[k] else "✗ ТСПУ"
                b_pills.append(f'<span class="pill {cls}">{k} {mark}</span>')
        baseline_html = f'<div class="muted" style="margin-top:6px">Прямая сеть (без VPN): {"".join(b_pills)}</div>'

    html_doc = f"""<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Nota Vless — Audit Dashboard ({html_lib.escape(source_label)})</title>
<style>
:root {{ --bg:#070b14; --card:#0f172a; --border:#1e293b; --cyan:#22d3ee; --green:#34d399; --red:#f87171; --gold:#fbbf24; --text:#e2e8f0; --muted:#94a3b8; }}
* {{ box-sizing:border-box; font-family:ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; }}
body {{ margin:0; background:radial-gradient(circle at top,#0e1b33,#070b14 60%); color:var(--text); padding:24px; }}
.wrap {{ max-width:1360px; margin:0 auto; }}
.hdr {{ display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; border:1px solid #1d4ed8; background:rgba(15,23,42,.9); padding:18px 22px; border-radius:14px; margin-bottom:18px; }}
.hdr h1 {{ margin:0; font-size:22px; color:var(--cyan); letter-spacing:.5px; }}
.hdr-actions {{ display:flex; gap:8px; flex-wrap:wrap; }}
.cards {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(160px,1fr)); gap:12px; margin-bottom:18px; }}
.card {{ background:var(--card); border:1px solid var(--border); border-radius:12px; padding:14px; text-align:center; }}
.card .v {{ font-size:24px; font-weight:800; color:var(--cyan); }}
.card .l {{ font-size:12px; color:var(--muted); margin-top:4px; }}
.toolbar {{ display:flex; flex-wrap:wrap; gap:8px; margin-bottom:14px; align-items:center; }}
.btn {{ background:#111827; color:var(--text); border:1px solid #334155; padding:8px 14px; border-radius:8px; cursor:pointer; font-size:13px; }}
.btn.active,.btn:hover {{ border-color:var(--cyan); color:var(--cyan); }}
.btn-top {{ background:linear-gradient(90deg,#0891b2,#059669); border:none; color:#fff; font-weight:700; }}
.btn-sub {{ background:#1e293b; border:1px solid #38bdf8; color:#38bdf8; font-weight:700; }}
input#search {{ background:#0f172a; color:var(--text); border:1px solid #334155; border-radius:8px; padding:8px 12px; min-width:230px; margin-left:auto; }}
table {{ width:100%; border-collapse:collapse; background:var(--card); border-radius:12px; overflow:hidden; font-size:13px; }}
th {{ text-align:left; background:#111c33; color:var(--cyan); padding:11px 10px; border-bottom:1px solid var(--border); }}
td {{ padding:10px; border-bottom:1px solid #162033; vertical-align:middle; }}
tr:hover {{ background:#131f38; }}
.proto {{ color:var(--cyan); font-weight:700; }}
.muted {{ color:var(--muted); font-size:11px; }}
.ok {{ color:var(--green); font-weight:700; }}
.warn {{ color:var(--gold); }}
.spd {{ color:#38bdf8; font-weight:700; }}
.wl-badge {{ background:#064e3b; color:#34d399; border:1px solid #10b981; border-radius:4px; padding:1px 5px; font-size:10px; font-weight:700; }}
.pill {{ display:inline-block; padding:2px 6px; border-radius:5px; font-size:11px; font-weight:700; margin-right:3px; }}
.pill-ok {{ background:#064e3b; color:#34d399; }}
.pill-fail {{ background:#3f1d24; color:#f87171; }}
.pill-dim {{ background:#1e293b; color:#94a3b8; }}
.btn-copy {{ background:#1e293b; color:#e2e8f0; border:1px solid #334155; border-radius:6px; padding:5px 10px; cursor:pointer; }}
.btn-copy:hover {{ border-color:var(--green); color:var(--green); }}
code {{ font-family:ui-monospace,Consolas,monospace; font-size:12px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>⚡ NOTA VLESS — SPEED &amp; DPI BYPASS REPORT</h1>
      <div class="muted">Источник: {html_lib.escape(source_label)} • Сгенерировано: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</div>
      {baseline_html}
    </div>
    <div class="hdr-actions">
      <button class="btn btn-sub" onclick="downloadSub()">💾 Скачать Sub (.txt)</button>
      <button class="btn btn-top" onclick="copyTop10()">📦 Скопировать ТОП-{len(export_pool[:10])}</button>
    </div>
  </div>
  <div class="cards">
    <div class="card"><div class="v">{rep['total']}</div><div class="l">Проверено узлов</div></div>
    <div class="card"><div class="v" style="color:var(--green)">{rep['alive']} ({rep['success_rate_pct']}%)</div><div class="l">Подтверждено HTTPS 204</div></div>
    <div class="card"><div class="v" style="color:#4ade80">{rep['untested']}</div><div class="l">Не проверено</div></div>
    <div class="card"><div class="v" style="color:var(--gold)">{rep.get('max_speed_mbps', 0):.1f} Mbps</div><div class="l">Макс. скорость</div></div>
    <div class="card"><div class="v" style="color:#a78bfa">{rep.get('s_plus_count', 0)}</div><div class="l">Ранг 🏆 S+</div></div>
    <div class="card"><div class="v" style="color:#2dd4bf">{rep.get('wl_count', 0)}</div><div class="l">RKP Whitelist [WL]</div></div>
  </div>
  <div class="toolbar">
    <button class="btn active" onclick="setFilter('all',this)">Все ({len(results[:200])})</button>
    <button class="btn" onclick="setFilter('http',this)">Только HTTP ✔</button>
    <button class="btn" onclick="setFilter('full',this)">Полный обход 5/5</button>
    <button class="btn" onclick="setFilter('s',this)">Только 🏆 S+ / 🔥 S</button>
    <button class="btn" onclick="setFilter('wl',this)">Только RKP [WL]</button>
    <button class="btn" onclick="setFilter('reality',this)">VLESS Reality</button>
    <input id="search" type="search" placeholder="Поиск по стране, IP, ISP..." oninput="applyFilters()">
  </div>
  <table>
    <thead>
      <tr><th>№</th><th>Страна &amp; Провайдер</th><th>Протокол</th><th>Сервер / Exit IP</th><th>RTT / Jit</th><th>Туннель</th><th>Скорость</th><th>Сервисы</th><th>Ранг</th><th>Действие</th></tr>
    </thead>
    <tbody id="rows">
      {''.join(rows_html) if rows_html else '<tr><td colspan="10" style="text-align:center;color:var(--muted)">Живых узлов не найдено</td></tr>'}
    </tbody>
  </table>
</div>
<script>
const TOP10 = {top_urls_js};
const SUB_URLS = {sub_urls_js};
let currentFilter = 'all';
function setFilter(f, btn) {{
  currentFilter = f;
  document.querySelectorAll('.toolbar .btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}}
function applyFilters() {{
  const q = (document.getElementById('search').value || '').toLowerCase();
  document.querySelectorAll('#rows tr[data-q]').forEach(tr => {{
    let ok = true;
    if (currentFilter === 'http') ok = tr.dataset.http === '1';
    else if (currentFilter === 'full') ok = tr.dataset.full === '1';
    else if (currentFilter === 'wl') ok = tr.dataset.wl === '1';
    else if (currentFilter === 's') ok = tr.dataset.s === '1';
    else if (currentFilter === 'reality') ok = tr.dataset.reality === '1';
    if (ok && q) ok = tr.dataset.q.includes(q);
    tr.style.display = ok ? '' : 'none';
  }});
}}
function copyNode(btn) {{
  navigator.clipboard.writeText(btn.dataset.url).then(() => {{
    const orig = btn.textContent; btn.textContent = '✔'; setTimeout(() => btn.textContent = orig, 1200);
  }});
}}
function copyTop10() {{
  if (!TOP10.length) return alert("Нет подтверждённых туннелей");
  navigator.clipboard.writeText(TOP10.join('\\n')).then(() => alert('Скопировано рабочих конфигов: ' + TOP10.length));
}}
function downloadSub() {{
  if (!SUB_URLS.length) return alert("Нет подтверждённых туннелей");
  const hdr = '#profile-title: Nota Vless Tested\\n#profile-update-interval: 30\\n';
  const blob = new Blob([hdr + SUB_URLS.join('\\n') + '\\n'], {{type:'text/plain;charset=utf-8'}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'notavless_tested.txt';
  a.click();
}}
</script>
</body>
</html>"""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html_doc, encoding="utf-8")
    return output_path


def display_results_dashboard(
    rep: dict,
    results: list[NodeCheckResult],
    source_label: str = "mega_sub.txt",
    direct_baseline: dict[str, bool] | None = None,
) -> None:
    """Render the ultimate showstopper results screen."""
    console.print()
    console.print(get_hero_banner())

    alive_nodes = _pick_verified_pool(results)
    total = rep["total"]
    alive = rep["alive"]
    dead = rep["dead"]
    pct = rep["success_rate_pct"]
    untested = rep["untested"]
    precheck = rep["precheck_passed"]
    max_spd = rep.get("max_speed_mbps", 0.0)
    wl_cnt = rep.get("wl_count", 0)

    # 1. Global Metrics Summary (responsive grid)
    summary_table = Table.grid(expand=True, padding=(0, 1))
    cols = 3 if console.width < 105 else 6
    for _ in range(cols):
        summary_table.add_column(justify="center")

    cards_data = [
        Panel(f"[bold cyan]{total}[/]\n[dim]Проверено ({source_label})[/]", box=box.ROUNDED, border_style="cyan"),
        Panel(f"[bold green]{alive}[/] [dim]({pct}%)[/]\n[dim]Подтверждено HTTPS 204[/]", box=box.ROUNDED, border_style="green"),
        Panel(f"[bold bright_cyan]{precheck}[/]\n[dim]Прошли первый этап[/]", box=box.ROUNDED, border_style="bright_cyan"),
        Panel(f"[bold yellow]{untested}[/]\n[dim]Не проверены[/]", box=box.ROUNDED, border_style="yellow"),
        Panel(
            f"[bold yellow]{max_spd:.1f}M[/]\n[dim]Макс. Mbps (WL:{wl_cnt})[/]"
            if max_spd > 0
            else f"[bold yellow]{rep['avg_ping_ms']:.1f} ms[/]\n[dim]Средний пинг[/]",
            box=box.ROUNDED,
            border_style="yellow",
        ),
        Panel(f"[bold red]{dead}[/]\n[dim]Не прошли[/]", box=box.ROUNDED, border_style="red"),
    ]
    if cols == 3:
        summary_table.add_row(*cards_data[:3])
        summary_table.add_row(*cards_data[3:])
    else:
        summary_table.add_row(*cards_data)

    # 2. Latency Spectrum & Protocol Breakdown Bar
    dist_bar = render_distribution_bar(rep)
    protos = rep.get("protocols", {})
    sec = rep.get("security", {})
    dist_legend = Text.from_markup(
        f"[bold cyan]⚡ {rep['tiers']['ultra']} Ультра[/] • "
        f"[bold green]🟢 {rep['tiers']['fast']} Быстрых[/] • "
        f"[bold yellow]🟡 {rep['tiers']['normal']} Норма[/] • "
        f"[bold red]🔴 {rep['tiers']['slow']} Медл[/] • "
        f"[dim red]💀 {rep['dead']} Не прошли[/] • [dim]{untested} Не проверены[/]\n"
        f"[dim]Протоколы: VLESS={protos.get('vless', 0)} (Reality={sec.get('reality', 0)}, TLS={sec.get('tls', 0)}) • "
        f"Trojan={protos.get('trojan', 0)} • Hysteria2={protos.get('hysteria2', 0)} • Лучший={rep['min_ping_ms']:.1f}ms[/]"
    )

    spectrum_panel = Panel(
        Group(
            Align.center(dist_bar),
            Text(),
            Align.center(dist_legend),
        ),
        title="[bold bright_white]📊 СПЕКТР ЗАДЕРЖЕК И СОСТАВ ПУЛА[/]",
        border_style="bright_blue",
        box=box.ROUNDED,
        padding=(0, 1),
    )

    console.print(summary_table)
    console.print(spectrum_panel)

    if direct_baseline:
        base_pills = _format_unblock_pills(direct_baseline)
        blocked_direct = [k for k, ok in direct_baseline.items() if not ok]
        top_unblocked = []
        if alive_nodes and alive_nodes[0].unblock_map:
            top_unblocked = [k for k in blocked_direct if alive_nodes[0].unblock_map.get(k)]
        bypass_note = (
            f"  |  [bold bright_green]🚀 Туннель #1 пробил: {', '.join(top_unblocked)} ✔[/]"
            if top_unblocked
            else ""
        )
        console.print(
            Panel(
                Align.center(Text.from_markup(f"[bold white]🌐 Прямая сеть (без VPN):[/] {base_pills}{bypass_note}")),
                border_style="magenta",
                box=box.ROUNDED,
                padding=(0, 1),
            )
        )

    # 3. Top 15 Fastest Servers Leaderboard Table (cleanly fits 80-col and wide screens)
    compact = console.width < 115
    top_table = Table(
        title="🏆 ТОП-15 САМЫХ БЫСТРЫХ И НАДЕЖНЫХ СЕРВЕРОВ ДЛЯ РФ",
        title_style="bold gold1",
        box=box.ROUNDED,
        expand=True,
        header_style="bold cyan",
        border_style="bright_blue",
        padding=(0, 1),
    )
    top_table.add_column("№", justify="center", min_width=4, no_wrap=True)
    top_table.add_column("Страна & Провайдер", min_width=13, ratio=2)
    top_table.add_column("Протокол", min_width=12, ratio=2)
    top_table.add_column("Сервер / Exit IP", min_width=15, ratio=2)
    top_table.add_column("RTT / ±Jit", justify="right", min_width=9, no_wrap=True)
    if not compact:
        top_table.add_column("Тренд", justify="center", width=6, min_width=5, no_wrap=True)
    top_table.add_column("Туннель & Сервисы", justify="center", min_width=17, ratio=2)
    top_table.add_column("Ранг", justify="center", min_width=6, no_wrap=True)

    medals = ["🥇#1", "🥈#2", "🥉#3"]
    for idx, node in enumerate(rep["fastest_nodes"][:15], 1):
        rank_str = medals[idx - 1] if idx <= 3 else f"{idx:02d}"
        wl_badge = " [bold bright_green][WL][/]" if node.get("wl_asn") else ""
        isp_short = f"\n[dim]{node['isp'][:16]}[/]" if node.get("isp") else ""
        flag_country = f"{node['flag']} {node['country_name']}{wl_badge}{isp_short}"

        sec_str = f"[bold cyan]{node['protocol']}[/] [bright_cyan]{node['security']}[/]"
        host_str = f"{node['host']}:{node['port']}"
        if len(host_str) > 21:
            host_str = f"{node['host'][:14]}..:{node['port']}"
        if node.get("exit_ip") and node.get("exit_ip") != node["host"]:
            exit_c = f" {node['exit_country']}" if node.get("exit_country") else ""
            host_str += f"\n[dim]↳ {node['exit_ip']}{exit_c[:12]}[/]"

        ping_val = node["latency_ms"]
        ping_color = "bright_green" if ping_val < 60 else "green" if ping_val < 100 else "yellow" if ping_val < 200 else "red"
        ping_jit_str = f"[bold {ping_color}]{ping_val:.0f}ms[/]\n[dim]±{node['jitter_ms']:.0f}ms[/]"
        spark_str = f"[{ping_color}]{node['sparkline']}[/]"
        tier_str = node.get("grade") or f"[bold {ping_color}]{node['tier']}[/]"

        spd = node.get("speed_mbps", 0.0)
        if node.get("http_ok"):
            loss_txt = f" [dim]({node.get('http_loss_pct', 0):.0f}%L)[/]" if node.get("http_loss_pct", 0) > 0 else ""
            spd_part = f" [bold cyan]⚡{spd:.1f}M[/]" if spd > 0 else ""
            pills = _format_unblock_pills(node.get("unblock_map") or {})
            pills_line = f"\n{pills}" if pills else ""
            if node.get("multi_total", 0) > 0:
                http_disp = f"[bold bright_green]✔ {node['multi_ok']}/{node['multi_total']} {node.get('http_delay_ms', 0):.0f}ms[/]{loss_txt}{spd_part}{pills_line}"
            else:
                http_disp = f"[bold bright_green]✔ {node.get('http_delay_ms', 0):.0f}ms[/]{spd_part}{pills_line}"
        elif node.get("http_probe_msg"):
            http_disp = f"[dim red]✗ {node.get('http_probe_msg')[:20]}[/]"
        elif node.get("tls_ok"):
            http_disp = f"[bright_cyan]⚡ {node.get('tls_detail') or 'TLS Pass'}[/]"
        else:
            http_disp = f"[yellow]⚠ {node.get('tls_detail') or 'No TLS'}[/]"

        row = [rank_str, flag_country, sec_str, host_str, ping_jit_str]
        if not compact:
            row.append(spark_str)
        row.extend([http_disp, tier_str])
        top_table.add_row(*row)

    console.print(top_table)

    # 4. Top Countries Breakdown Table
    if rep["top_countries"]:
        c_table = Table(
            title="🌍 ГЕОГРАФИЯ И ЛУЧШИЕ ЛОКАЦИИ ПО СКОРОСТИ",
            title_style="bold green",
            box=box.ROUNDED,
            expand=True,
            header_style="bold magenta",
            border_style="green",
            padding=(0, 1),
        )
        c_table.add_column("Флаг и Локация", ratio=2, min_width=18)
        c_table.add_column("Рабочих", justify="center", min_width=10)
        c_table.add_column("Средний пинг", justify="right", min_width=12)
        c_table.add_column("Лучший пинг", justify="right", min_width=12)
        c_table.add_column("Рейтинг", justify="center", min_width=10)

        for c in rep["top_countries"]:
            rating = (
                "⭐⭐⭐⭐⭐" if c["avg_latency"] < 70
                else "⭐⭐⭐⭐" if c["avg_latency"] < 130
                else "⭐⭐⭐" if c["avg_latency"] < 220
                else "⭐⭐"
            )
            c_table.add_row(
                f"{c['flag']} {c['name']} ({c['code']})",
                f"[bold cyan]{c['count']}[/] шт.",
                f"[bold yellow]{c['avg_latency']:.1f} ms[/]",
                f"[bold green]{c['min_latency']:.1f} ms[/]",
                rating,
            )

        console.print(c_table)

    # Save local tested fastest results without overwriting git-tracked mega_sub_fastest.txt
    if alive_nodes:
        lat_map = {(r.config.protocol, r.config.host, r.config.port): r.latency_ms for r in alive_nodes}
        saved_path, saved_cnt, _ = _save_local_fastest(alive_nodes, lat_map)
        console.print(
            Panel(
                f"[bold green]✔ Топ-{saved_cnt} подтверждённых узлов для вашего провайдера сохранены в {saved_path.name} (+ {saved_path.stem}_base64.txt)![/]\n"
                f"[dim]Подписка GitHub (облако): {MEGA_FASTEST_URL}[/]",
                border_style="green",
                box=box.ROUNDED,
            )
        )
    else:
        console.print("[yellow]Нет подтверждённых туннелей. Файлы local_fastest не обновлялись.[/]")


def _diversify_configs_round_robin(buckets: list[list[ParsedConfig]]) -> list[ParsedConfig]:
    """Interleave configs across source files and /24 subnets so pool slices cover maximum variety."""
    if not buckets:
        return []
    out: list[ParsedConfig] = []
    # First interleave per-source lists
    max_len = max((len(b) for b in buckets), default=0)
    interleaved: list[ParsedConfig] = []
    for i in range(max_len):
        for b in buckets:
            if i < len(b):
                interleaved.append(b[i])
    # Spread /24 subnet clusters into round-robin rounds (max 2 per subnet per pass)
    primary: list[ParsedConfig] = []
    overflow: list[ParsedConfig] = []
    subnet_counts: dict[str, int] = {}
    for c in interleaved:
        parts = c.host.split(".")
        subnet = ".".join(parts[:3]) if len(parts) == 4 and all(p.isdigit() for p in parts) else c.host.lower()
        cnt = subnet_counts.get(subnet, 0)
        if cnt < 2:
            primary.append(c)
            subnet_counts[subnet] = cnt + 1
        else:
            overflow.append(c)
    out.extend(primary)
    out.extend(overflow)
    return out


def _diversify_results_by_subnet(items: list[NodeCheckResult]) -> list[NodeCheckResult]:
    """Spread alive results across /24 subnets so wave #1 tests diverse servers."""
    primary: list[NodeCheckResult] = []
    overflow: list[NodeCheckResult] = []
    subnet_counts: dict[str, int] = {}
    for r in items:
        parts = r.config.host.split(".")
        subnet = ".".join(parts[:3]) if len(parts) == 4 and all(p.isdigit() for p in parts) else r.config.host.lower()
        cnt = subnet_counts.get(subnet, 0)
        if cnt < 2:
            primary.append(r)
            subnet_counts[subnet] = cnt + 1
        else:
            overflow.append(r)
    return primary + overflow


async def run_single_node_diagnostic(
    target: str,
    interactive: bool = True,
    html_out: str = "",
    json_out: str = "",
    auto_copy: bool = False,
) -> None:
    """Perform a deep 7-stage DPI, SNI-bypass, unblock matrix, burst loss, speed, and exit IP diagnostic."""
    console.print()
    console.print(get_hero_banner())
    console.print("[bold cyan]🔍 ЗАПУСК 7-ЭТАПНОГО АУДИТА ОБХОДА БЛОКИРОВОК (DPI / ТСПУ / UNBLOCK / SPEED)...[/]")

    cfg = parse_any_proxy_url(target)
    if not cfg:
        if ":" in target and "://" not in target and not target.startswith("http"):
            parts = target.rsplit(":", 1)
            host = parts[0].strip()
            try:
                port = int(parts[1].strip())
            except ValueError:
                console.print(f"[bold red][-] Неверный формат хост:порт: {target}[/]")
                return

            console.print(f"[*] Проверка TCP порта и TLS ClientHello на {host}:{port}...")
            t0 = time.perf_counter()
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3.0)
                rtt = (time.perf_counter() - t0) * 1000.0
                writer.write(build_tls_client_hello(host if not host.replace(".", "").isdigit() else ""))
                await writer.drain()
                tls_data = b""
                try:
                    tls_data = await asyncio.wait_for(reader.read(32), timeout=2.0)
                except asyncio.TimeoutError:
                    pass
                writer.close()
                await writer.wait_closed()
                tls_note = "TLS ServerHello ✔" if tls_data.startswith(b"\x16\x03") else ("TLS Alert" if tls_data.startswith(b"\x15\x03") else "No TLS response")
                console.print(f"[bold green][✓] TCP порт {host}:{port} открыт. RTT {rtt:.1f} ms | {tls_note}[/] [dim]Туннель не проверялся.[/]")
            except Exception as exc:
                console.print(f"[bold red][✗] TCP порт {host}:{port} недоступен: {exc}[/]")
            return

        console.print("[bold red][-] Ошибка: укажите валидную ссылку vless://, trojan:// или hy2://[/]")
        return

    sec_tag = get_security_tag(cfg)
    code, flag, ru_name = detect_country_info(cfg.remark, cfg.host, cfg.sni)

    # Info Card
    info_table = Table(box=box.ROUNDED, expand=True, show_header=False, border_style="cyan")
    info_table.add_column("Параметр", style="bold cyan", width=22)
    info_table.add_column("Значение", style="white")

    info_table.add_row("Протокол", f"[bold magenta]{cfg.protocol.upper()}[/] (транспорт: {cfg.network_type or 'tcp'})")
    info_table.add_row("Безопасность", f"[bold green]{sec_tag}[/]")
    info_table.add_row("Сервер (Host:Port)", f"{cfg.host}:{cfg.port}")
    info_table.add_row("Локация (по конфигу)", f"{flag} {ru_name} ({code.upper()})")
    info_table.add_row("SNI / Маскировка", cfg.sni or "(не указан)")
    if cfg.path or cfg.service_name:
        info_table.add_row("Path / Service", cfg.service_name or cfg.path)
    info_table.add_row("Fingerprint", cfg.fingerprint or "chrome")
    info_table.add_row("Remark / Имя", cfg.remark or "(пусто)")
    if cfg.public_key:
        info_table.add_row("Reality Public Key", cfg.public_key[:24] + "...")
    if cfg.short_id:
        info_table.add_row("Reality Short ID", cfg.short_id)

    console.print(Panel(info_table, title="[bold cyan]📋 ПАСПОРТ УЗЛА[/]", box=box.ROUNDED))
    console.print("\n[bold yellow]⚡ ТЕСТИРОВАНИЕ ПО ЭТАПАМ:[/]")

    # Step 1: DNS
    t_dns0 = time.perf_counter()
    try:
        loop = asyncio.get_running_loop()
        addr_info = await asyncio.wait_for(loop.getaddrinfo(cfg.host, cfg.port), timeout=2.5)
        dns_ms = (time.perf_counter() - t_dns0) * 1000.0
        resolved_ip = addr_info[0][4][0]
        console.print(f" [bold green][✓] Этап 1:[/] DNS резолв: [bold white]{resolved_ip}[/] за [cyan]{dns_ms:.1f} ms[/]")
    except Exception as exc:
        console.print(f" [bold red][✗] Этап 1:[/] Ошибка DNS резолва: {exc}")
        return

    # Step 2: Multi-Sample TCP RTT (skipped for UDP Hysteria2)
    res = await check_node_advanced(cfg, timeout=3.0, samples_count=3)
    if not res.alive:
        console.print(f" [bold red][✗] Этап 2:[/] Сбой подключения: {res.error_msg}")
        console.print(
            Panel(
                Align.center(Text("💀 СЕРВЕР НЕДОСТУПЕН ПО СЕТИ (Timeout / RST / DNS)", style="bold red")),
                border_style="red",
                box=box.ROUNDED,
            )
        )
        return

    if cfg.protocol != "hysteria2":
        p_details = ", ".join(f"{p:.1f}ms" for p in res.samples)
        console.print(
            f" [bold green][✓] Этап 2:[/] TCP RTT: [bold green]{res.latency_ms:.1f} ms[/] "
            f"[dim](замеры: {p_details})[/] • Джиттер: [bold yellow]±{res.jitter_ms:.1f} ms[/] [{res.sparkline}]"
        )
    else:
        console.print(" [cyan]Этап 2[/] Адрес разрешён. QUIC ещё не проверен.")

    # Step 3: TLS 1.3 ClientHello SNI Check + TSPU SNI-vs-IP differentiation
    target_sni = cfg.sni or cfg.host
    if cfg.protocol == "hysteria2":
        console.print(" [cyan]Этап 3[/] TLS проверяется ядром вместе с QUIC.")
    elif res.tls_ok:
        console.print(
            f" [bold green][✓] Этап 3:[/] TLS 1.3 SNI ([cyan]{target_sni}[/]): [bold green]{res.tls_detail or 'OK'}[/]"
        )
    else:
        dpi_status, dpi_msg = await probe_sni_dpi_bypass(cfg.host, cfg.port, target_sni, timeout=2.5)
        color = "red" if dpi_status == "sni_dpi_blocked" else "yellow"
        console.print(
            f" [bold {color}][!] Этап 3:[/] TLS 1.3 ClientHello ([cyan]{target_sni}[/]): "
            f"[{color}]{dpi_msg}[/] [dim](проверяем реальное VPN ядро...)[/]"
        )

    # Steps 4-6: Entry GeoIP + Direct ISP Baseline + Single-Boot Real Core Audit
    console.print(" [bold yellow][~] Этап 4:[/] Запуск ядра, сравнение с прямой сетью и стресс-аудит обхода (CF / YT / DC / TG / GH + Speed)...")
    await asyncio.to_thread(enrich_results_geoip, [res], 2.0)
    direct_baseline, _ = await asyncio.gather(
        probe_direct_baseline(2.5),
        asyncio.to_thread(_hardcore_stress_one_sync, res, 4.5),
    )

    if direct_baseline:
        console.print(f" [bold magenta][i] Прямая сеть (без VPN):[/] {_format_unblock_pills(direct_baseline)}")

    if res.http_ok:
        console.print(
            f" [bold green][✓] Этап 4:[/] HTTP 204 Tunnel ([cyan]{res.core_used or 'core'}[/]): "
            f"[bold bright_green]{res.http_delay_ms:.0f} ms[/] • Стабильность: "
            f"[bold white]{100.0 - res.http_loss_pct:.0f}%[/] (Потери: {res.http_loss_pct:.0f}%, HTTP ±{res.http_jitter_ms:.0f}ms)"
        )
        pills = _format_unblock_pills(res.unblock_map)
        unblocked_now = [k for k, ok in res.unblock_map.items() if ok and not direct_baseline.get(k, True)]
        unblocked_note = f" [bold bright_green](Пробито: {', '.join(unblocked_now)}!)[/]" if unblocked_now else ""
        console.print(
            f" [bold green][✓] Этап 5a:[/] Матрица сервисов ({res.multi_ok}/{res.multi_total}): {pills or '-'}{unblocked_note}"
        )
        if res.speed_mbps > 0:
            console.print(
                f" [bold green][✓] Этап 5b:[/] Скорость загрузки: [bold bright_cyan]{res.speed_mbps:.2f} Mbps[/]"
            )
        else:
            console.print(" [bold yellow][!] Этап 5b:[/] Замер скорости не удался")

        if res.exit_ip:
            wl_note = " [bold bright_green][RKP WL-ASN ✔][/]" if res.wl_asn else ""
            console.print(
                f" [bold green][✓] Этап 5c:[/] Выходной IP: [bold white]{res.exit_ip}[/] • "
                f"{res.exit_country} • Провайдер: [cyan]{res.isp or 'N/A'}[/]{wl_note}"
            )
        else:
            console.print(" [dim] [~] Этап 5c: Выходной IP не определен[/]")

        grade = res.grade or compute_node_grade(res)
        console.print(
            f" [bold green][✓] Этап 6:[/] Итоговый ранг: [bold gold1]{grade}[/] • "
            f"[bold green]Получен HTTPS 204 через туннель[/]"
        )

        verdict = Text()
        verdict.append(f"🟢 Туннель подтверждён. Ранг {grade}\n", style="bold green")
        spd_txt = f"  •  Скорость: {res.speed_mbps:.1f} Mbps" if res.speed_mbps > 0 else ""
        verdict.append(
            f"TCP: {res.latency_ms:.1f}ms  •  HTTP: {res.http_delay_ms:.0f}ms{spd_txt}  •  "
            f"Потери: {res.http_loss_pct:.0f}%  •  Сервисы: {res.multi_ok}/{res.multi_total}\n",
            style="bold white",
        )
        if res.exit_ip:
            verdict.append(f"Выход: {res.exit_country} ({res.exit_ip} — {res.isp})\n", style="cyan")
        verdict.append(res.bypass_verdict, style="dim green")

        console.print(Panel(Align.center(verdict), border_style="green", box=box.ROUNDED))
    else:
        console.print(Panel(
            Text(f"Туннель не подтверждён. {res.http_probe_msg}", style="bold yellow"),
            border_style="yellow", box=box.ROUNDED,
        ))

    rep = build_health_report([res])
    if html_out:
        hp = export_html_report([res], rep, Path(html_out), source_label=f"{cfg.host}:{cfg.port}", direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ HTML дашборд сохранен: {hp}[/]")
    if json_out:
        jp = export_json_report([res], rep, Path(json_out), source_label=f"{cfg.host}:{cfg.port}", direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ JSON отчет сохранен: {jp}[/]")
    if auto_copy and res.http_ok and copy_to_clipboard(cfg.raw_url):
        console.print("[bold green]✔ Конфиг скопирован в буфер обмена![/]")

    if interactive and res.verified and sys.stdin.isatty():
        console.print("\n[bold cyan][1][/] Скопировать конфигурацию в буфер обмена")
        console.print("[bold cyan][2][/] Сохранить полный Xray / sing-box JSON (node_config.json)")
        console.print("[bold cyan][0][/] Выход")
        try:
            ans = console.input("[bold yellow]Выберите действие [0-2]: [/]").strip()
            if ans == "1":
                if copy_to_clipboard(cfg.raw_url):
                    console.print("[bold green]✔ Конфиг успешно скопирован в буфер обмена![/]")
                else:
                    console.print("[bold yellow]Ссылка на конфиг:[/]\n" + cfg.raw_url)
            elif ans == "2":
                payload = build_full_client_configs(cfg)
                out_p = REPO_ROOT / "node_config.json"
                out_p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
                console.print(f"[bold green]✔ Полная клиентская JSON-конфигурация сохранена в {out_p.name}![/]")
        except (KeyboardInterrupt, EOFError):
            pass


async def _run_batch_http_with_progress(
    results: list[NodeCheckResult],
    top_n: int = 50,
) -> list[NodeCheckResult]:
    alive_count = sum(1 for r in results if r.alive)
    if alive_count == 0 or top_n <= 0:
        return results
    candidates = min(top_n, alive_count)
    console.print(f"\n[bold yellow]⚡ Запуск Dual-Core Deep HTTP Probe по {candidates} разнообразным узлам...[/]")
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    ) as prog:
        task_id = prog.add_task("[bold cyan]Deep HTTP Probe (Xray + sing-box)...", total=candidates)
        results = await probe_nodes_http_batch(
            results,
            top_n=candidates,
            concurrency=32,
            progress_cb=lambda done, total, res: prog.update(task_id, completed=done),
        )
    return results


async def _run_top_speedtest(results: list[NodeCheckResult], count: int = 3) -> None:
    targets = [r for r in results if r.verified][:count]
    if not targets:
        unprobed = [r for r in results if r.alive and not r.http_probe_msg]
        if unprobed:
            probed = await _run_batch_http_with_progress(unprobed, top_n=min(12, len(unprobed)))
            targets = [r for r in probed if r.verified][:count]
    if not targets:
        console.print("[bold yellow]Нет HTTP-подтвержденных узлов для замера скорости (пропускаем Speedtest).[/]")
        return

    console.print(f"\n[bold cyan]🚀 Замер реальной пропускной способности (Speedtest) на Топ-{len(targets)} узлах...[/]")
    for idx, r in enumerate(targets, 1):
        ok, mbps, b_read, dt_s, detail = await measure_node_speed(r.config, byte_limit=1048576, timeout=4.5)
        if ok:
            r.speed_mbps = mbps
            console.print(
                f"  [{idx}] {r.country_flag} {r.config.host}:{r.config.port} -> "
                f"[bold bright_green]{mbps:.2f} Mbps[/] ({b_read // 1024} KB / {dt_s:.2f}s)"
            )
        else:
            console.print(f"  [{idx}] {r.country_flag} {r.config.host}:{r.config.port} -> [dim red]{detail}[/]")


async def _run_top_exit_ip(results: list[NodeCheckResult], count: int = 3) -> None:
    targets = [r for r in results if r.verified][:count]
    if not targets:
        console.print("[bold red]Нет живых узлов для проверки Exit IP.[/]")
        return

    console.print(f"\n[bold cyan]🌐 Проверка реального выходного IP и провайдера на Топ-{len(targets)} узлах...[/]")
    for idx, r in enumerate(targets, 1):
        ip_ok, exit_ip, exit_country, exit_isp = await probe_proxy_exit_ip(r.config, timeout=5.0)
        if ip_ok:
            r.exit_ip = exit_ip
            r.exit_country = exit_country
            if exit_isp:
                r.isp = exit_isp
            console.print(
                f"  [{idx}] {r.config.host}:{r.config.port} -> [bold white]{exit_ip}[/] • "
                f"{exit_country} • [cyan]{exit_isp or 'N/A'}[/]"
            )
        else:
            console.print(f"  [{idx}] {r.config.host}:{r.config.port} -> [dim red]{exit_isp}[/]")


async def _run_hardcore_with_progress(
    results: list[NodeCheckResult],
    top_n: int = 15,
) -> list[NodeCheckResult]:
    alive_candidates = [r for r in results if r.alive and not (r.http_probe_msg and not r.http_ok)][:top_n]
    if not alive_candidates:
        alive_candidates = [r for r in results if r.alive][:top_n]
    if not alive_candidates:
        return results

    total = len(alive_candidates)
    if not console.is_terminal:
        console.print(f"[bold red]🔥 ЖЁСТКИЙ СТРЕСС-ТЕСТ (5x Unblock + Burst Loss + Mbps + Exit IP + S+) по {total} узлам...[/]")
        def on_done_plain(done: int, tot: int, r: NodeCheckResult) -> None:
            console.print(
                f"  [{done}/{tot}] {r.country_flag} {r.config.host}:{r.config.port} -> "
                f"{compute_node_grade(r)} ({r.multi_ok}/{r.multi_total} • {r.speed_mbps:.1f}M • {r.http_delay_ms:.0f}ms)"
            )
        return await run_hardcore_stress_batch(results, top_n=top_n, concurrency=5, progress_cb=on_done_plain)

    progress = Progress(
        SpinnerColumn(style="bold red"),
        TextColumn("[bold red]🔥 ЖЁСТКИЙ СТРЕСС-ТЕСТ (Unblock 5x + Burst Loss + Mbps + Exit IP + S+)[/]"),
        BarColumn(bar_width=24, complete_style="red", finished_style="bright_green"),
        TextColumn("[bold white]{task.completed}/{task.total}[/]"),
        console=console,
    )
    task_id = progress.add_task("hardcore", total=total)

    def on_done(done: int, tot: int, r: NodeCheckResult) -> None:
        progress.update(
            task_id,
            completed=done,
            description=(
                f"[bold red]🔥[/] {r.country_flag} [cyan]{r.config.host}:{r.config.port}[/] "
                f"-> {compute_node_grade(r)} "
                f"([green]{r.multi_ok}/{r.multi_total}[/] • [yellow]{r.speed_mbps:.1f}M[/])"
            ),
        )

    with progress:
        return await run_hardcore_stress_batch(results, top_n=top_n, concurrency=5, progress_cb=on_done)


async def _post_results_actions_menu(
    results: list[NodeCheckResult],
    rep: dict,
    source_label: str,
    direct_baseline: dict[str, bool] | None = None,
) -> list[NodeCheckResult]:
    """Unified interactive post-benchmark menu shared across benchmark, hunter, and decrypter modes."""
    while True:
        alive_nodes = [r for r in results if r.alive]
        best_pool = _pick_verified_pool(results)
        console.print("\n[bold cyan]⚡ ДОПОЛНИТЕЛЬНЫЕ ДЕЙСТВИЯ:[/]")
        console.print(" [1] 📋 Скопировать [bold gold1]#1 самый быстрый рабочий узел[/] в буфер обмена")
        console.print(" [2] 📦 Скопировать [bold cyan]ТОП-5 лучших рабочих узлов[/] одним списком")
        console.print(" [3] 🎯 Проверить реальный интернет (Dual-Core Deep HTTP Probe по 60 узлам)")
        console.print(" [4] ⚡ Замерить реальную скорость (Speedtest Mbps) на ТОП-3 узлах")
        console.print(" [5] 🔬 Детальная 7-этапная DPI/Unblock диагностика узла (по номеру из таблицы)")
        console.print(" [6] 💾 Обновить mega_sub_fastest.txt (с заголовками подписки)")
        console.print(" [7] 📄 Сохранить JSON отчет (audit_report.json)")
        console.print(" [8] 🌐 Сгенерировать интерактивный HTML дашборд (audit_report.html)")
        console.print(" [9] 🌍 Проверить реальный Exit IP и провайдера на ТОП-3 узлах")
        console.print(" [10] 🔥 [bold red]ЗАПУСТИТЬ ЖЁСТКИЙ СТРЕСС-ТЕСТ[/] (5x Unblock + Loss + Mbps + S+)")
        console.print(" [11] ⚙️ Сохранить готовый клиентский JSON (Xray + sing-box) для #1 (node_config.json)")
        console.print(" [0] 🚪 Вернуться / Выход")

        try:
            choice = console.input("[bold yellow]Выберите пункт [0-11]: [/]").strip()
        except (KeyboardInterrupt, EOFError):
            break

        if choice in ("1", "2", "6", "11") and not best_pool:
            console.print("[yellow]Нет подтверждённых туннелей для копирования или сохранения.[/]")
            continue

        if choice == "1":
            if best_pool:
                best_url = best_pool[0].config.raw_url
                if copy_to_clipboard(best_url):
                    console.print(f"[bold green]✔ #1 узел ({best_pool[0].latency_ms}ms) скопирован в буфер обмена![/]")
                else:
                    console.print(f"[bold yellow]Ссылка:\n{best_url}[/]")
            else:
                console.print("[bold red]Нет живых узлов для копирования.[/]")
        elif choice == "2":
            if best_pool:
                bundle = "\n".join(r.config.raw_url for r in best_pool[:5])
                if copy_to_clipboard(bundle):
                    console.print(f"[bold green]✔ ТОП-{min(5, len(best_pool))} лучших узлов скопированы в буфер обмена![/]")
                else:
                    console.print(bundle)
            else:
                console.print("[bold red]Нет живых узлов.[/]")
        elif choice == "3":
            if alive_nodes:
                results = await _run_batch_http_with_progress(results, top_n=60)
                rep = build_health_report(results)
                display_results_dashboard(rep, results, source_label=source_label, direct_baseline=direct_baseline)
                console.print(f"Проверка завершена. Подтверждено туннелей — {rep['alive']}")
            else:
                console.print("[bold red]Нет живых узлов для тестирования.[/]")
        elif choice == "4":
            if alive_nodes:
                await _run_top_speedtest(results, count=3)
                rep = build_health_report(results)
                display_results_dashboard(rep, results, source_label=source_label, direct_baseline=direct_baseline)
            else:
                console.print("[bold red]Нет живых узлов.[/]")
        elif choice == "5":
            if best_pool:
                raw_idx = console.input(
                    f"[bold cyan]Введите номер узла из ТОП-{min(15, len(best_pool))} [Enter для #1]: [/]"
                ).strip()
                idx = max(1, min(15, len(best_pool), int(raw_idx))) if raw_idx.isdigit() else 1
                await run_single_node_diagnostic(best_pool[idx - 1].config.raw_url)
            else:
                console.print("[bold red]Нет подтверждённых узлов в таблице.[/]")
        elif choice == "6":
            if best_pool:
                lat_map = {(r.config.protocol, r.config.host, r.config.port): r.latency_ms for r in best_pool}
                top_urls = normalize_urls([r.config for r in best_pool[:100]], lat_map)
                fastest_path = REPO_ROOT / MEGA_FASTEST_OUTPUT
                write_output_file(top_urls, fastest_path, "Nota Vless Fastest Top 100")
                write_base64_file(top_urls, REPO_ROOT / "mega_sub_fastest_base64.txt")
                console.print(f"[bold green]✔ Топ-{len(top_urls)} сохранен в {fastest_path.name} и Base64![/]")
        elif choice == "7":
            json_file = export_json_report(results, rep, REPO_ROOT / "audit_report.json", source_label=source_label, direct_baseline=direct_baseline)
            console.print(f"[bold green]✔ Отчет успешно экспортирован в {json_file.name}![/]")
        elif choice == "8":
            html_file = export_html_report(results, rep, REPO_ROOT / "audit_report.html", source_label=source_label, direct_baseline=direct_baseline)
            console.print(f"[bold green]✔ Киберпанк HTML-дашборд сохранен в {html_file.resolve()}![/]")
        elif choice == "9":
            if alive_nodes:
                await _run_top_exit_ip(results, count=3)
            else:
                console.print("[bold red]Нет живых узлов для проверки.[/]")
        elif choice == "10":
            if alive_nodes:
                if direct_baseline is None:
                    direct_baseline = await probe_direct_baseline(2.5)
                results = await _run_hardcore_with_progress(results, top_n=15)
                rep = build_health_report(results)
                display_results_dashboard(rep, results, source_label=source_label, direct_baseline=direct_baseline)
                console.print("[bold bright_green]✔ ЖЁСТКИЙ СТРЕСС-ТЕСТ завершен! Лидерборд пересчитан по рейтингу S+![/]")
            else:
                console.print("[bold red]Нет живых узлов для стресс-теста.[/]")
        elif choice == "11":
            if best_pool:
                payload = build_full_client_configs(best_pool[0].config)
                out_p = REPO_ROOT / "node_config.json"
                out_p.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
                console.print(f"[bold green]✔ Полный Xray/sing-box конфиг для #1 ({best_pool[0].config.host}) сохранен в {out_p.name}![/]")
            else:
                console.print("[bold red]Нет живых узлов.[/]")
        elif choice in ("0", "q", "exit"):
            break
    return results


async def execute_hunter_mode(
    target_hits: int = 10,
    pool_limit: int = 360,
    source: str = "auto",
    country: str = "",
    proto: str = "",
    interactive: bool = True,
    html_out: str = "",
    json_out: str = "",
    auto_copy: bool = False,
) -> list[NodeCheckResult]:
    """
    Auto-Hunt live working nodes specifically for the user's current ISP / TSPU environment:
    1) Pulls diverse round-robin candidates across LTE + Mega + Trojan pools & /24 subnets,
    2) Screens TCP/TLS reachability at high concurrency + measures Direct ISP Baseline,
    3) Probes diversified waves of 60 via 0.3s-boot Xray until `target_hits` live HTTP-204 tunnels are found,
    4) Runs full Hardcore Stress (5x Unblock + Loss + Mbps + Exit IP + WL-ASN + S+) on all winners!
    """
    source_files: list[Path] = []
    if source and source != "auto":
        source_files.append(_resolve_source_file(source))
    else:
        for alias in ("lte", "mega", "trojan"):
            p = SOURCE_ALIASES.get(alias)
            if p and p.exists():
                source_files.append(p)

    buckets: list[list[ParsedConfig]] = []
    seen_hp: set[tuple[str, str, int]] = set()
    for sf in source_files:
        if not sf.exists():
            continue
        bucket: list[ParsedConfig] = []
        for line in sf.read_text(encoding="utf-8", errors="ignore").splitlines():
            p = parse_any_proxy_url(line)
            if p and (p.protocol, p.host.lower(), p.port) not in seen_hp:
                seen_hp.add((p.protocol, p.host.lower(), p.port))
                bucket.append(p)
        bucket = _filter_configs(bucket, country=country, proto=proto)
        if bucket:
            buckets.append(bucket)

    configs = _diversify_configs_round_robin(buckets)
    if not configs:
        console.print("[bold red][-] Нет кандидатов для охоты. Проверьте фильтры или обновите подписки.[/]")
        return []

    if pool_limit and len(configs) > pool_limit:
        configs = configs[:pool_limit]

    label = f"Hunter ({len(configs)} pool -> {target_hits} live)"
    console.print(
        f"\n[bold cyan]🎯 ЗАПУСК АВТО-ОХОТЫ (HUNTER MODE): ищем {target_hits} реально рабочих узлов под ВАШ провайдер из {len(configs)}...[/]"
    )

    session = BenchmarkSessionUI(configs, concurrency=64, label=label)
    last_render = 0.0
    with Live(session.make_live_renderable(), console=console, refresh_per_second=8) as live:
        def on_done(done: int, total: int, res: NodeCheckResult) -> None:
            nonlocal last_render
            session.on_node_done(done, total, res)
            now = time.monotonic()
            if done == total or (now - last_render) >= 0.12:
                last_render = now
                live.update(session.make_live_renderable())

        results, direct_baseline = await asyncio.gather(
            benchmark_nodes(configs, concurrency=64, progress_callback=on_done),
            probe_direct_baseline(2.5),
        )

    await asyncio.to_thread(enrich_results_geoip, results, 2.0)

    alive_pool = _diversify_results_by_subnet([r for r in results if r.alive])
    if alive_pool:
        wave_size = 60
        max_probe_budget = min(len(alive_pool), max(360, target_hits * 30))
        found_live: list[NodeCheckResult] = []
        offset = 0
        console.print(f"\n[bold yellow]⚡ Найдено {len(alive_pool)} кандидатов. Проверяем туннели группами по {wave_size} до {target_hits} успешных проверок.[/]")
        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(),
            TextColumn("{task.completed}/{task.total}"),
            console=console,
        ) as prog:
            task_id = prog.add_task(f"[bold cyan]Охота за HTTP-204 туннелями (0/{target_hits})...", total=max_probe_budget)
            while offset < max_probe_budget and len(found_live) < target_hits:
                wave = alive_pool[offset:min(max_probe_budget, offset + wave_size)]
                if not wave:
                    break
                offset += len(wave)
                await probe_nodes_http_batch(wave, top_n=len(wave), concurrency=45, timeout=4.5, smart_select=False)
                for r in wave:
                    if r.http_ok:
                        found_live.append(r)
                prog.update(
                    task_id,
                    completed=offset,
                    description=f"[bold green]Охота: поймано {len(found_live)}/{target_hits} рабочих туннелей...[/]",
                )

        if found_live:
            console.print(f"[bold bright_green]🎯 Поймано {len(found_live)} рабочих туннелей! Запускаем Жёсткий Стресс-Тест (5x Unblock + Mbps + S+)...[/]")
            found_set = {id(r) for r in found_live}
            results = found_live + [r for r in results if id(r) not in found_set]
            results = await _run_hardcore_with_progress(results, top_n=min(len(found_live), max(15, target_hits)))
        else:
            console.print(f"[bold yellow]⚠ Ни один из {offset} проверенных узлов не пропустил HTTP 204 через текущую сеть.[/]")

    for r in results:
        if not r.grade:
            r.grade = compute_node_grade(r)

    rep = build_health_report(results)
    display_results_dashboard(rep, results, source_label=label, direct_baseline=direct_baseline)

    if html_out:
        hp = export_html_report(results, rep, Path(html_out), source_label=label, direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ HTML дашборд сохранен: {hp}[/]")
    if json_out:
        jp = export_json_report(results, rep, Path(json_out), source_label=label, direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ JSON отчет сохранен: {jp}[/]")
    if auto_copy:
        winners = _pick_verified_pool(results)
        if winners and copy_to_clipboard(winners[0].config.raw_url):
            console.print(f"[bold green]✔ #1 узел ({winners[0].config.host}) скопирован в буфер обмена![/]")

    if interactive and sys.stdin.isatty():
        results = await _post_results_actions_menu(results, rep, label, direct_baseline=direct_baseline)
    return results


async def execute_encrypted_sub_test(
    target: str,
    hardcore: bool = True,
    deep_http: bool = True,
    limit: int = 120,
    interactive: bool = True,
    deep_limit: int = 20,
    html_out: str = "",
    json_out: str = "",
    auto_copy: bool = False,
) -> list[NodeCheckResult]:
    """Decrypt happ://crypt*, incy://crypt*, v2raytun://import*, Base64/YAML/URL and benchmark extracted nodes."""
    console.print(f"\n[bold magenta]🔓 Запускаю Sub-Decrypter для:[/] [cyan]{target[:96]}{'...' if len(target) > 96 else ''}[/]")
    urls, resolved_source, err = await asyncio.to_thread(decrypt_or_extract_target, target, 10)
    if err or not urls:
        console.print(f"[bold red][-] Не удалось расшифровать или извлечь конфиги: {err}[/]")
        return []

    if resolved_source and resolved_source != target:
        console.print(f"[green][+][/] Источник развернут: [cyan]{resolved_source[:90]}[/]")
    console.print(f"[bold green][+][/] Извлечено сырых ссылок: [bold white]{len(urls)}[/]")

    configs: list[ParsedConfig] = []
    seen: set[str] = set()
    for raw_u in urls:
        p = parse_any_proxy_url(raw_u)
        if p and p.raw_url not in seen:
            seen.add(p.raw_url)
            configs.append(p)

    if not configs:
        console.print("[bold red][-] Поддерживаемых узлов (vless/trojan/hy2) внутри подписки не найдено.[/]")
        return []

    if limit and limit > 0:
        configs = configs[:limit]

    label = f"Decrypted Sub ({len(configs)})"
    session = BenchmarkSessionUI(configs, concurrency=48, label=label)
    last_render = 0.0
    with Live(session.make_live_renderable(), console=console, refresh_per_second=8) as live:
        def on_done(done: int, total: int, res: NodeCheckResult) -> None:
            nonlocal last_render
            session.on_node_done(done, total, res)
            now = time.monotonic()
            if done == total or (now - last_render) >= 0.12:
                last_render = now
                live.update(session.make_live_renderable())

        if hardcore:
            results, direct_baseline = await asyncio.gather(
                benchmark_nodes(configs, concurrency=48, progress_callback=on_done),
                probe_direct_baseline(2.5),
            )
        else:
            results = await benchmark_nodes(configs, concurrency=48, progress_callback=on_done)
            direct_baseline = None

    await asyncio.to_thread(enrich_results_geoip, results, 2.0)

    if hardcore and any(r.alive for r in results):
        results = await _run_hardcore_with_progress(results, top_n=min(deep_limit, 15))
    elif deep_http and any(r.alive for r in results):
        results = await _run_batch_http_with_progress(results, top_n=deep_limit)

    for r in results:
        if not r.grade:
            r.grade = compute_node_grade(r)

    rep = build_health_report(results)
    display_results_dashboard(rep, results, source_label=label, direct_baseline=direct_baseline)

    if html_out:
        hp = export_html_report(results, rep, Path(html_out), source_label=label, direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ HTML дашборд сохранен: {hp}[/]")
    if json_out:
        jp = export_json_report(results, rep, Path(json_out), source_label=label, direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ JSON отчет сохранен: {jp}[/]")
    if auto_copy:
        winners = _pick_verified_pool(results)
        if winners and copy_to_clipboard(winners[0].config.raw_url):
            console.print(f"[bold green]✔ #1 узел ({winners[0].config.host}) скопирован в буфер обмена![/]")

    if interactive and sys.stdin.isatty():
        while True:
            alive_nodes = [r for r in results if r.alive]
            best_pool = _pick_verified_pool(results)
            console.print("\n[bold cyan]⚡ ДЕЙСТВИЯ ПОСЛЕ ВЗЛОМА ПОДПИСКИ:[/]")
            console.print(" [1] 📋 Скопировать [bold gold1]#1 самый мощный рабочий узел[/] в буфер обмена")
            console.print(" [2] 📦 Скопировать [bold cyan]ТОП-5 лучших рабочих узлов[/] одним списком")
            console.print(" [3] 🔥 Повторно прогнать [bold red]ЖЁСТКИЙ СТРЕСС-ТЕСТ[/] по Топ-15")
            console.print(" [4] 💾 Сохранить расшифрованные конфиги в decrypted_sub.txt")
            console.print(" [5] 🌐 Сгенерировать интерактивный HTML дашборд (audit_report.html)")
            console.print(" [0] 🚪 Назад")
            try:
                ch = console.input("[bold yellow]Выберите пункт [0-5]: [/]").strip()
            except (KeyboardInterrupt, EOFError):
                break
            if ch == "1" and best_pool:
                if copy_to_clipboard(best_pool[0].config.raw_url):
                    console.print("[bold green]✔ #1 узел скопирован![/]")
            elif ch == "2" and best_pool:
                if copy_to_clipboard("\n".join(r.config.raw_url for r in best_pool[:5])):
                    console.print("[bold green]✔ ТОП-5 скопированы![/]")
            elif ch == "3" and alive_nodes:
                if direct_baseline is None:
                    direct_baseline = await probe_direct_baseline(2.5)
                results = await _run_hardcore_with_progress(results, top_n=15)
                rep = build_health_report(results)
                display_results_dashboard(rep, results, source_label=label, direct_baseline=direct_baseline)
            elif ch == "4" and configs:
                out_p = REPO_ROOT / "decrypted_sub.txt"
                out_p.write_text("\n".join(c.raw_url for c in configs) + "\n", encoding="utf-8")
                console.print(f"[bold green]✔ Сохранено {len(configs)} конфигов в {out_p.name}![/]")
            elif ch == "5":
                html_file = export_html_report(results, rep, REPO_ROOT / "audit_report.html", source_label=label, direct_baseline=direct_baseline)
                console.print(f"[bold green]✔ HTML дашборд сохранен в {html_file.name}![/]")
            elif ch in ("0", "q", "exit"):
                break
    return results


async def execute_benchmark_interactive(
    limit: int = 100,
    deep_http: bool = True,
    interactive: bool = True,
    source: str = "mega",
    country: str = "",
    proto: str = "",
    deep_limit: int = sys.maxsize,
    speedtest: bool = False,
    hardcore: bool = False,
    html_out: str = "",
    json_out: str = "",
    auto_copy: bool = False,
) -> list[NodeCheckResult]:
    """Run full benchmark session with throttled Rich Live UI, GeoIP, Dual-Core HTTP Probe, and Speedtest."""
    sub_file = _resolve_source_file(source)
    if not sub_file.exists():
        console.print(f"[bold red][-] Файл {sub_file.name} не найден. Сначала выполните обновление подписок.[/]")
        return []

    lines = sub_file.read_text(encoding="utf-8").splitlines()
    configs: list[ParsedConfig] = []
    for line in lines:
        p = parse_any_proxy_url(line)
        if p:
            configs.append(p)

    configs = _filter_configs(configs, country=country, proto=proto)
    if limit and limit > 0:
        configs = configs[:limit]

    if not configs:
        console.print("[bold red][-] Нет конфигураций, подходящих под выбранные фильтры.[/]")
        return []

    session = BenchmarkSessionUI(configs, concurrency=48, label=sub_file.name)
    last_render = 0.0

    with Live(session.make_live_renderable(), console=console, refresh_per_second=8) as live:
        def on_done(done: int, total: int, res: NodeCheckResult) -> None:
            nonlocal last_render
            session.on_node_done(done, total, res)
            now = time.monotonic()
            if done == total or (now - last_render) >= 0.12:
                last_render = now
                live.update(session.make_live_renderable())

        if hardcore:
            results, direct_baseline = await asyncio.gather(
                benchmark_nodes(configs, concurrency=48, progress_callback=on_done),
                probe_direct_baseline(2.5),
            )
        else:
            results = await benchmark_nodes(configs, concurrency=48, progress_callback=on_done)
            direct_baseline = None

    # Enrich unknown country flags & RKP WL-ASN via fast batch GeoIP
    await asyncio.to_thread(enrich_results_geoip, results, 2.0)

    if hardcore and any(r.alive for r in results):
        if deep_http:
            results = await _run_batch_http_with_progress(results, top_n=deep_limit)
        results = await _run_hardcore_with_progress(results, top_n=min(15, max(5, deep_limit)))
    else:
        if deep_http and any(r.alive for r in results):
            results = await _run_batch_http_with_progress(results, top_n=deep_limit)

        if speedtest and any(r.alive for r in results):
            await _run_top_speedtest(results, count=3)

    for r in results:
        if not r.grade:
            r.grade = compute_node_grade(r)

    rep = build_health_report(results)
    display_results_dashboard(rep, results, source_label=sub_file.name, direct_baseline=direct_baseline)

    if html_out:
        hp = export_html_report(results, rep, Path(html_out), source_label=sub_file.name, direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ HTML дашборд сохранен: {hp}[/]")
    if json_out:
        jp = export_json_report(results, rep, Path(json_out), source_label=sub_file.name, direct_baseline=direct_baseline)
        console.print(f"[bold green]✔ JSON отчет сохранен: {jp}[/]")
    if auto_copy:
        winners = _pick_verified_pool(results)
        if winners and copy_to_clipboard(winners[0].config.raw_url):
            console.print(f"[bold green]✔ #1 узел ({winners[0].config.host}) скопирован в буфер обмена![/]")

    if not interactive or not sys.stdin.isatty():
        return results

    return await _post_results_actions_menu(results, rep, sub_file.name, direct_baseline=direct_baseline)


def main_interactive_menu() -> None:
    """Entry point when running tester.py directly or via test_servers.bat."""
    while True:
        console.clear()
        console.print(get_hero_banner())

        menu_panel = Panel(
            """ [bold bright_green][1][/] 🏹 [bold bright_green]АВТО-ОХОТА НА ЖИВЫЕ УЗЛЫ (Hunter Mode)[/] [dim](Сам находит 10+ рабочих под ВАШ ТСПУ + S+ тест)[/]
 [bold cyan][2][/] ⚡ [bold white]Экспресс-аудит[/] [dim](30 серверов из mega_sub, HTTPS 204)[/]
 [bold green][3][/] 🚀 [bold white]Стандартный бенчмарк[/] [dim](Топ-100 серверов из mega_sub)[/]
 [bold magenta][4][/] 🌌 [bold white]Глубокий аудит всей базы[/] [dim](Все серверы из mega_sub.txt)[/]
 [bold red][5][/] 🔥 [bold bright_red]ЖЁСТКИЙ СТРЕСС-ТЕСТ[/] [dim](5x Unblock Matrix + Loss + Mbps + Exit IP + S+ + WL)[/]
 [bold bright_cyan][6][/] 🎯 [bold white]Умный Deep HTTP Audit[/] [dim](Xray + sing-box реальный HTTP 204 до 50 узлов!)[/]
 [bold yellow][7][/] 🔬 [bold white]7-Этапная диагностика узла[/] [dim](SNI-DPI тест + YT/Discord/TG + Mbps + JSON)[/]
 [bold blue][8][/] 📱 [bold white]Тест LTE / Whitelist подписок + Жёсткий тест[/] [dim](vless_lte.txt для мобильной связи)[/]
 [bold white][9][/] 🌍 [bold white]Фильтр по файлу / стране / протоколу[/] [dim](de/nl/fi/ru, reality/trojan/hy2/xhttp)[/]
 [bold bright_magenta][10][/] 🔓 [bold white]Взломать сабку (Sub-Decrypter)[/] [dim](happ://crypt*, incy://crypt*, v2raytun://, URL -> тест)[/]
 [bold red][0][/] 🚪 [bold white]Выход[/]""",
            title="[bold bright_white]ГЛАВНОЕ МЕНЮ ТЕСТЕРА[/]",
            border_style="bright_cyan",
            box=box.ROUNDED,
            padding=(1, 2),
        )
        console.print(menu_panel)

        try:
            choice = console.input("[bold yellow]Выберите режим [0-10]: [/]").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\nВыход.")
            break

        if choice == "1":
            asyncio.run(execute_hunter_mode(target_hits=10, pool_limit=360))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "2":
            asyncio.run(execute_benchmark_interactive(limit=30))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "3":
            asyncio.run(execute_benchmark_interactive(limit=100, deep_limit=100))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "4":
            asyncio.run(execute_benchmark_interactive(limit=0, deep_limit=sys.maxsize))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "5":
            asyncio.run(execute_benchmark_interactive(limit=80, deep_http=True, deep_limit=25, hardcore=True))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "6":
            asyncio.run(execute_benchmark_interactive(limit=0, deep_http=True, deep_limit=50))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "7":
            try:
                target = console.input("[bold cyan]Введите ссылку vless/trojan/hy2 или host:port: [/]").strip()
                if target:
                    if is_encrypted_sub_or_wrapper(target):
                        asyncio.run(execute_encrypted_sub_test(target, hardcore=True))
                    else:
                        asyncio.run(run_single_node_diagnostic(target))
            except (KeyboardInterrupt, EOFError):
                pass
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "8":
            asyncio.run(execute_benchmark_interactive(limit=0, deep_http=True, deep_limit=25, source="lte", hardcore=True))
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "9":
            try:
                src = console.input("[bold cyan]Источник (mega/fastest/lte/wifi/trojan/hy2) [mega]: [/]").strip() or "mega"
                cntry = console.input("[bold cyan]Фильтр страны (например de, nl, fi, ru, пусто=все): [/]").strip()
                pr = console.input("[bold cyan]Фильтр протокола (reality/vless/trojan/hy2/ws/xhttp, пусто=все): [/]").strip()
                hc_ans = console.input("[bold cyan]Запустить Жёсткий Стресс-Тест (S+ Grade + Speed)? [Y/n]: [/]").strip().lower()
                use_hc = hc_ans not in ("n", "no", "н", "нет")
                asyncio.run(
                    execute_benchmark_interactive(
                        limit=0,
                        deep_http=True,
                        deep_limit=30,
                        source=src,
                        country=cntry,
                        proto=pr,
                        hardcore=use_hc,
                    )
                )
            except (KeyboardInterrupt, EOFError):
                pass
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice == "10":
            try:
                sub_target = console.input("[bold magenta]Вставьте happ://crypt*, incy://, v2raytun:// или https:// URL: [/]").strip()
                if sub_target:
                    asyncio.run(execute_encrypted_sub_test(sub_target, hardcore=True))
            except (KeyboardInterrupt, EOFError):
                pass
            console.input("\n[dim]Нажмите Enter для продолжения...[/]")
        elif choice in ("0", "q", "exit"):
            console.print("\n[bold cyan]До встречи! Быстрого интернета без блокировок![/]")
            break


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Nota Vless Ultimate Speed & Bypass Tester")
    parser.add_argument("target", nargs="?", default="", help="Single node URL, host:port, or encrypted sub (happ://crypt*, https://...)")
    parser.add_argument("--hunt", action="store_true", help="Auto-hunt live working nodes for your ISP/TSPU + hardcore stress winners")
    parser.add_argument("--target-hits", type=int, default=10, help="Target number of verified live tunnels in --hunt mode")
    parser.add_argument("--limit", type=int, default=0, help="Max nodes to test in benchmark / hunter pool")
    parser.add_argument("--all", action="store_true", help="Test all nodes from selected subscription")
    parser.add_argument("--deep", "--http-probe", action="store_true", help="Run HTTPS 204 verification (enabled by default)")
    parser.add_argument("--deep-limit", type=int, help="Limit tunnel checks (default: all benchmark candidates)")
    parser.add_argument("--speedtest", action="store_true", help="Also run Mbps speedtest on top verified nodes")
    parser.add_argument("--hardcore", "--stress", action="store_true", help="Run hardcore torture test (5x Unblock + Loss + Mbps + Exit IP + WL-ASN + S+)")
    parser.add_argument("--source", default="mega", help="Subscription source (mega/fastest/lte/wifi/trojan/hy2/local/auto or file path)")
    parser.add_argument("--country", default="", help="Filter nodes by country code or name (e.g. de, nl, fi, ru)")
    parser.add_argument("--proto", default="", help="Filter nodes by protocol/transport (e.g. reality, vless, trojan, hy2, ws, xhttp)")
    parser.add_argument("--html", nargs="?", const="audit_report.html", default="", help="Export interactive cyberpunk HTML report")
    parser.add_argument("--json", nargs="?", const="audit_report.json", default="", help="Export structured JSON audit report")
    parser.add_argument("--copy", action="store_true", help="Copy #1 fastest working node URL to clipboard")
    parser.add_argument("--non-interactive", "-y", action="store_true", help="Run in non-interactive batch mode (no prompts)")
    args = parser.parse_args()

    is_inter = not args.non_interactive and sys.stdin.isatty()
    if args.hunt:
        asyncio.run(
            execute_hunter_mode(
                target_hits=max(1, args.target_hits),
                pool_limit=args.limit or (0 if args.all else 360),
                source="auto" if args.source == "mega" else args.source,
                country=args.country,
                proto=args.proto,
                interactive=is_inter,
                html_out=args.html,
                json_out=args.json,
                auto_copy=args.copy,
            )
        )
    elif args.target:
        if is_encrypted_sub_or_wrapper(args.target):
            asyncio.run(
                execute_encrypted_sub_test(
                    args.target,
                    hardcore=True,
                    deep_http=True,
                    limit=args.limit or 120,
                    interactive=is_inter,
                    deep_limit=50 if args.deep_limit is None else args.deep_limit,
                    html_out=args.html,
                    json_out=args.json,
                    auto_copy=args.copy,
                )
            )
        else:
            asyncio.run(
                run_single_node_diagnostic(
                    args.target,
                    interactive=is_inter,
                    html_out=args.html,
                    json_out=args.json,
                    auto_copy=args.copy,
                )
            )
    elif args.all or args.limit or args.deep or args.deep_limit is not None or args.hardcore or args.speedtest or args.country or args.proto or args.source != "mega" or args.html or args.json:
        lim = 0 if args.all else args.limit
        asyncio.run(
            execute_benchmark_interactive(
                limit=lim,
                deep_http=True,
                interactive=is_inter,
                source=args.source,
                country=args.country,
                proto=args.proto,
                deep_limit=sys.maxsize if args.deep_limit is None else args.deep_limit,
                speedtest=args.speedtest,
                hardcore=args.hardcore,
                html_out=args.html,
                json_out=args.json,
                auto_copy=args.copy,
            )
        )
    else:
        main_interactive_menu()
