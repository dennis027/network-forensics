from django.db import models


class IngestedFile(models.Model):
    """A rotated capture file picked up from the sensor ingest directory.

    The sensor writes a ring of files and overwrites old ones, so a file is identified by
    name + size + mtime: a rewritten slot is a new capture and is ingested again.
    """

    name = models.CharField(max_length=255)
    size_bytes = models.BigIntegerField()
    mtime = models.FloatField()
    evidence = models.ForeignKey("evidence.Evidence", null=True, blank=True, on_delete=models.PROTECT,
                                 related_name="+")
    status = models.CharField(max_length=16, default="ingested")  # ingested | duplicate | rejected
    message = models.TextField(blank=True)
    ingested_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-ingested_at"]
        constraints = [models.UniqueConstraint(fields=["name", "size_bytes", "mtime"], name="uniq_ingested_file")]

    def __str__(self):
        return f"{self.name} ({self.status})"
