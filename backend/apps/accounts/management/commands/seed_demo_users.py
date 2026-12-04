"""Create the demonstration accounts. Refuses to run unless DEMO_MODE=true.

DEMO_PASSWORD is the password of every demo account. On a public deployment, where the
sign-in page shows that password, set DEMO_ADMIN_PASSWORD too: admin and lead then use it
instead, and visitors get the analyst and viewer accounts only.
"""

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from apps.accounts.models import Role, User

DEMO_USERS = [
    ("admin", "Avery", "Admin", Role.ADMIN),
    ("lead", "Lee", "Morgan", Role.LEAD),
    ("analyst", "Sam", "Okafor", Role.ANALYST),
    ("viewer", "Riley", "Chen", Role.VIEWER),
]


class Command(BaseCommand):
    help = "Create or reset demonstration users (DEMO_MODE only). Password comes from DEMO_PASSWORD."

    def handle(self, *args, **options):
        if not settings.DEMO_MODE:
            raise CommandError("Refusing to create demo users: DEMO_MODE is not enabled.")
        import os

        password = os.environ.get("DEMO_PASSWORD", "")
        privileged_password = os.environ.get("DEMO_ADMIN_PASSWORD", "") or password
        if len(password) < 12 or len(privileged_password) < 12:
            raise CommandError("Set DEMO_PASSWORD (and DEMO_ADMIN_PASSWORD, if used) to at least 12 characters.")
        with transaction.atomic():
            for username, first, last, role in DEMO_USERS:
                user, created = User.objects.get_or_create(
                    username=username,
                    defaults={"email": f"{username}@demo.tracehound.local", "first_name": first,
                              "last_name": last, "role": role},
                )
                user.role = role
                user.is_active = True
                user.is_staff = role == Role.ADMIN
                user.is_superuser = role == Role.ADMIN
                user.set_password(privileged_password if role in (Role.ADMIN, Role.LEAD) else password)
                user.save()
                self.stdout.write(f"{'created' if created else 'reset'} {username} ({role})")
