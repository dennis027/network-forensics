"""On-demand packet reads. The backend queues; the analysis sandbox runs TShark."""

from __future__ import annotations

import datetime as dt
import logging

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from . import tools
from .models import JobStatus, PacketView, PacketViewKind

logger = logging.getLogger(__name__)


def queue_packet_view(evidence, conn, kind: str, frame: int | None, *, actor) -> tuple[PacketView, bool]:
    lookup = {"evidence": evidence, "uid": conn.uid, "kind": kind, "frame": frame if kind == PacketViewKind.FRAME
              else None}
    existing = PacketView.objects.filter(**lookup).exclude(status=JobStatus.FAILED).first()
    if existing:
        return existing, existing.status == JobStatus.SUCCEEDED
    end = conn.ts + dt.timedelta(seconds=(conn.duration or 0))
    pv = PacketView.objects.create(
        **lookup, proto=conn.proto, src_ip=conn.src_ip, src_port=conn.src_port, dst_ip=conn.dst_ip,
        dst_port=conn.dst_port, start_ts=conn.ts - dt.timedelta(seconds=1), end_ts=end + dt.timedelta(seconds=1),
        requested_by=actor if getattr(actor, "is_authenticated", False) else None)
    transaction.on_commit(lambda: _dispatch(pv.pk))
    return pv, False


def _dispatch(pv_id: int) -> None:
    from .tasks import run_packet_view

    run_packet_view.apply_async(args=[pv_id], queue="analysis")


def run(pv_id: int) -> str:
    pv = PacketView.objects.select_related("evidence").get(pk=pv_id)
    if pv.status == JobStatus.SUCCEEDED:
        return "cached"
    PacketView.objects.filter(pk=pv.pk).update(status=JobStatus.RUNNING)
    pcap = pv.evidence.absolute_path
    try:
        if pv.kind == PacketViewKind.PACKETS:
            flt = tools.flow_filter(pv.proto, pv.src_ip, pv.src_port, pv.dst_ip, pv.dst_port,
                                    pv.start_ts.timestamp(), pv.end_ts.timestamp())
            result = tools.tshark_packets(pcap, flt, settings.PACKET_VIEW_MAX_PACKETS)
            result["filter"] = flt
        elif pv.kind == PacketViewKind.STREAM:
            result = tools.tshark_follow(pcap, pv.proto, _endpoint(pv.src_ip, pv.src_port),
                                         _endpoint(pv.dst_ip, pv.dst_port), settings.PACKET_VIEW_MAX_STREAM_BYTES)
        else:
            result = tools.tshark_frame(pcap, pv.frame)
    except (tools.ToolError, ValueError) as exc:
        PacketView.objects.filter(pk=pv.pk).update(status=JobStatus.FAILED, error=str(exc)[:1000],
                                                   finished_at=timezone.now())
        return "failed"
    PacketView.objects.filter(pk=pv.pk).update(status=JobStatus.SUCCEEDED, result=result, error="",
                                               finished_at=timezone.now())
    return "succeeded"


def _endpoint(ip: str, port) -> str:
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"
