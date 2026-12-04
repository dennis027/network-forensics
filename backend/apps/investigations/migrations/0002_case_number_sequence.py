from django.db import migrations


class Migration(migrations.Migration):
    dependencies = [("investigations", "0001_initial")]
    operations = [
        migrations.RunSQL(
            "CREATE SEQUENCE IF NOT EXISTS investigation_case_seq START 1;",
            "DROP SEQUENCE IF EXISTS investigation_case_seq;",
        )
    ]
