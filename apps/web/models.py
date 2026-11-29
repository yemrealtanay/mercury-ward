"""Web interface data (W-02).

A :class:`Domain` is a hostname a user added in the web interface, so it can
be listed and checked without any verification. Ownership proof stays in
``apps.scans.models.DomainVerification`` (per user and exact hostname); a
Domain row grants nothing on its own.
"""

from django.conf import settings
from django.db import models


class Domain(models.Model):
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="web_domains",
    )
    hostname = models.CharField(max_length=253)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["hostname"]
        constraints = [
            models.UniqueConstraint(fields=["user", "hostname"],
                                    name="uniq_web_domain_user_hostname"),
        ]

    def __str__(self) -> str:
        return self.hostname
