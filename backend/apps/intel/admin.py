from django.contrib import admin

from .models import Enrichment, Indicator, Sighting

admin.site.register(Indicator)
admin.site.register(Sighting)
admin.site.register(Enrichment)
