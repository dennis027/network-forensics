"""Adapters for the external parsers. These run only inside the analysis sandbox image.

Every call has a hard timeout, a minimal environment, a fixed argv (no shell) and resource
limits, because the input is an untrusted capture and the parsers have a CVE history.
"""

from __future__ import annotations

import os
import resource
import shutil
import subprocess  # noqa: S404 - fixed argv lists, never a shell
from dataclasses import dataclass
from pathlib import Path

from django.conf import settings

ZEEK_POLICY = Path(__file__).with_name("zeek") / "tracehound.zeek"


class ToolError(Exception):
    pass


@dataclass
class ToolResult:
    stdout: str
    stderr: str
    returncode: int


def _binary(name: str, setting: str) -> str:
    path = getattr(settings, setting, "") or shutil.which(name)
    if not path:
        raise ToolError(f"{name} is not installed in this container; run analysis in the analysis-worker image.")
    return path


def _limits():  # pragma: no cover - runs in the child process
    mem = settings.ANALYSIS_MEMORY_LIMIT_BYTES
    if mem:
        resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.setsid()


def run(argv: list[str], *, cwd: Path | None = None, timeout: int | None = None) -> ToolResult:
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(cwd or "/tmp"), "LC_ALL": "C.UTF-8"}  # noqa: S108
    if "ZEEKPATH" in os.environ:
        env["ZEEKPATH"] = os.environ["ZEEKPATH"]
    try:
        proc = subprocess.run(  # noqa: S603 - argv is built from constants and server-side paths
            argv, cwd=cwd, env=env, capture_output=True, text=True, errors="replace",
            timeout=timeout or settings.ANALYSIS_TOOL_TIMEOUT, preexec_fn=_limits, check=False,  # noqa: PLW1509
        )
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"{Path(argv[0]).name} timed out after {exc.timeout:.0f} s") from exc
    except OSError as exc:
        raise ToolError(f"could not start {Path(argv[0]).name}: {exc.strerror}") from exc
    return ToolResult(proc.stdout, proc.stderr, proc.returncode)


def _tail(text: str, lines: int = 6) -> str:
    return "\n".join(text.strip().splitlines()[-lines:])


def versions() -> dict[str, str]:
    out = {}
    for name, setting, args in (("zeek", "ZEEK_BIN", ["--version"]), ("tshark", "TSHARK_BIN", ["--version"]),
                                ("suricata", "SURICATA_BIN", ["-V"])):
        try:
            res = run([_binary(name, setting), *args], timeout=30)
            out[name] = (res.stdout or res.stderr).strip().splitlines()[0][:120]
        except (ToolError, IndexError):
            continue
    return out


def capinfos(pcap: Path) -> dict:
    """Packet count, byte count, time span and link type, from the capture's own records."""
    binary = _binary("capinfos", "CAPINFOS_BIN")
    res = run([binary, "-M", "-T", "-r", "-c", "-d", "-u", "-a", "-e", "-E", "-S", str(pcap)], timeout=600)
    if res.returncode != 0:
        raise ToolError(f"capinfos failed: {_tail(res.stderr)}")
    parts = res.stdout.strip().split("\t")
    if len(parts) < 7:
        raise ToolError("capinfos returned unexpected output")
    _, linktype, packets, data_bytes, duration, first, last = parts[:7]

    def num(v, cast):
        try:
            return cast(v)
        except ValueError:
            return None

    return {
        "link_type": linktype,
        "packets": num(packets, int),
        "data_bytes": num(data_bytes, int),
        "duration_seconds": num(duration, float),
        "first_packet_epoch": num(first, float),
        "last_packet_epoch": num(last, float),
    }


def zeek(pcap: Path, workdir: Path) -> ToolResult:
    binary = _binary("zeek", "ZEEK_BIN")
    workdir.mkdir(parents=True, exist_ok=True)
    # "local" is Zeek's stock site policy; ours adds JSON output, hashing and extraction.
    res = run([binary, "-r", str(pcap), "local", str(ZEEK_POLICY)], cwd=workdir)
    if res.returncode != 0:
        raise ToolError(f"zeek exited with {res.returncode}: {_tail(res.stderr)}")
    return res


# --- Suricata ---------------------------------------------------------------------------------

SURICATA_DIR = Path(__file__).with_name("suricata")
SURICATA_CONFIG = SURICATA_DIR / "suricata.yaml"
BUNDLED_RULES = SURICATA_DIR / "tracehound.rules"


def suricata_rule_files() -> list[Path]:
    """Bundled rules plus any *.rules the operator placed in SURICATA_RULES_DIR (e.g. ET Open)."""
    files = [BUNDLED_RULES]
    extra = getattr(settings, "SURICATA_RULES_DIR", "")
    if extra and Path(extra).is_dir():
        files += sorted(p for p in Path(extra).glob("*.rules") if p.is_file() and not p.is_symlink())
    return files


def suricata(pcap: Path, outdir: Path, home_nets: list[str]) -> ToolResult:
    """Signature matching over the capture. Writes ``outdir/eve.json`` (alerts only)."""
    binary = _binary("suricata", "SURICATA_BIN")
    outdir.mkdir(parents=True, exist_ok=True)
    # -S takes one file: concatenate the rule sets so every source is used and recorded.
    combined = outdir / "rules.combined"
    with open(combined, "w", encoding="utf-8") as out:
        for path in suricata_rule_files():
            out.write(f"# --- {path.name}\n")
            out.write(path.read_text(encoding="utf-8", errors="replace"))
            out.write("\n")
    home = "[" + ",".join(home_nets) + "]"
    res = run([binary, "-c", str(SURICATA_CONFIG), "-S", str(combined), "-r", str(pcap), "-l", str(outdir),
               "-k", "none", "--runmode", "single", "--set", f"vars.address-groups.HOME_NET={home}"], cwd=outdir)
    if res.returncode != 0:
        raise ToolError(f"suricata exited with {res.returncode}: {_tail(res.stderr or res.stdout)}")
    return res


# --- TShark: on-demand packet reads -------------------------------------------------------------

PACKET_FIELDS = ["frame.number", "frame.time_epoch", "ip.src", "ipv6.src", "ip.dst", "ipv6.dst",
                 "_ws.col.Protocol", "frame.len", "tcp.flags.str", "_ws.col.Info"]


def flow_filter(proto: str, src_ip: str, src_port, dst_ip: str, dst_port, start: float, end: float) -> str:
    """A display filter for one flow. Every input is validated here: nothing reaches TShark unchecked."""
    import ipaddress

    a, b = ipaddress.ip_address(src_ip), ipaddress.ip_address(dst_ip)
    fam = "ipv6" if a.version == 6 else "ip"
    parts = [f"{fam}.addr == {a}", f"{fam}.addr == {b}"]
    proto = proto.lower()
    if proto in ("tcp", "udp"):
        for port in (src_port, dst_port):
            if port is not None:
                parts.append(f"{proto}.port == {int(port)}")
    elif proto == "icmp":
        parts.append("icmp" if fam == "ip" else "icmpv6")
    parts.append(f"frame.time_epoch >= {float(start):.6f} && frame.time_epoch <= {float(end):.6f}")
    return " && ".join(parts)


def tshark_packets(pcap: Path, display_filter: str, limit: int) -> dict:
    binary = _binary("tshark", "TSHARK_BIN")
    res = run([binary, "-r", str(pcap), "-n", "-Y", display_filter, "-T", "fields", "-E", "separator=/t",
               "-E", "occurrence=f", *[arg for f in PACKET_FIELDS for arg in ("-e", f)]], timeout=900)
    if res.returncode != 0:
        raise ToolError(f"tshark failed: {_tail(res.stderr)}")
    packets, total = [], 0
    for line in res.stdout.splitlines():
        cols = line.split("\t")
        if len(cols) < len(PACKET_FIELDS):
            continue
        total += 1
        if len(packets) >= limit:
            continue
        num, epoch, src4, src6, dst4, dst6, proto, length, flags, info = cols[:10]
        packets.append({"frame": int(num), "ts": float(epoch), "src": src4 or src6, "dst": dst4 or dst6,
                        "protocol": proto, "length": int(length or 0), "flags": flags.replace("·", "").strip(),
                        "info": info[:300]})
    return {"packets": packets, "total": total, "truncated": total > len(packets)}


def tshark_follow(pcap: Path, proto: str, src: str, dst: str, max_bytes: int) -> dict:
    """Reassembled payload of one TCP/UDP conversation as ordered segments (client 0 / server 1)."""
    binary = _binary("tshark", "TSHARK_BIN")
    proto = proto.lower()
    if proto not in ("tcp", "udp"):
        raise ToolError("Follow stream is only available for TCP and UDP conversations.")
    res = run([binary, "-r", str(pcap), "-n", "-q", "-z", f"follow,{proto},raw,{src},{dst}"], timeout=900)
    if res.returncode != 0:
        raise ToolError(f"tshark failed: {_tail(res.stderr)}")
    segments, used, truncated, totals = [], 0, False, [0, 0]
    in_body = False
    for line in res.stdout.splitlines():
        if line.startswith("Node 1:"):
            in_body = True
            continue
        if not in_body or not line.strip() or line.startswith("====="):
            continue
        node = 1 if line.startswith("\t") else 0
        try:
            data = bytes.fromhex(line.strip())
        except ValueError:
            continue
        totals[node] += len(data)
        if used >= max_bytes:
            truncated = True
            continue
        data = data[: max_bytes - used]
        used += len(data)
        if segments and segments[-1]["node"] == node:
            segments[-1]["hex"] += data.hex()
        else:
            segments.append({"node": node, "hex": data.hex()})
    return {"segments": segments, "bytes": {"client": totals[0], "server": totals[1]}, "truncated": truncated}


def tshark_frame(pcap: Path, frame: int) -> dict:
    """Full protocol dissection and hex dump of one frame."""
    binary = _binary("tshark", "TSHARK_BIN")
    flt = f"frame.number == {int(frame)}"
    detail = run([binary, "-r", str(pcap), "-n", "-V", "-Y", flt], timeout=900)
    dump = run([binary, "-r", str(pcap), "-n", "-x", "-Y", flt], timeout=900)
    if detail.returncode != 0:
        raise ToolError(f"tshark failed: {_tail(detail.stderr)}")
    return {"frame": int(frame), "detail": detail.stdout[:200_000], "hex": dump.stdout[:100_000]}
