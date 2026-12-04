from celery import shared_task

from . import pipeline


@shared_task(name="analysis.run", acks_late=True)
def run_analysis(job_id: int) -> str:
    return pipeline.run_job(job_id)


@shared_task(name="analysis.packet_view", acks_late=True)
def run_packet_view(packet_view_id: int) -> str:
    from . import packets

    return packets.run(packet_view_id)
