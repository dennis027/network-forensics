import datetime as dt

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.notifications.models import Notification


class Command(BaseCommand):
    help = "Delete read notifications older than --days (default 90). Unread ones are kept."

    def add_arguments(self, parser):
        parser.add_argument("--days", type=int, default=90)

    def handle(self, *args, days, **opts):
        cutoff = timezone.now() - dt.timedelta(days=days)
        deleted, _ = Notification.objects.filter(read_at__isnull=False, created_at__lt=cutoff).delete()
        self.stdout.write(f"Deleted {deleted} read notifications older than {days} days.")
