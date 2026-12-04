"""Canonical audit action names. Dotted, past tense, stable: reports and filters depend on them."""

AUTH_LOGIN = "auth.login"
AUTH_LOGIN_FAILED = "auth.login_failed"
AUTH_LOGOUT = "auth.logout"

USER_CREATED = "user.created"
USER_UPDATED = "user.updated"

INVESTIGATION_CREATED = "investigation.created"
INVESTIGATION_UPDATED = "investigation.updated"
INVESTIGATION_STATUS_CHANGED = "investigation.status_changed"
INVESTIGATION_MEMBER_ADDED = "investigation.member_added"
INVESTIGATION_MEMBER_REMOVED = "investigation.member_removed"

NOTE_CREATED = "note.created"
NOTE_UPDATED = "note.updated"

EVIDENCE_UPLOADED = "evidence.uploaded"
EVIDENCE_UPDATED = "evidence.updated"
EVIDENCE_VERIFIED = "evidence.verified"
EVIDENCE_INTEGRITY_FAILED = "evidence.integrity_failed"
EVIDENCE_EXPORTED = "evidence.exported"

ANALYSIS_QUEUED = "analysis.queued"
ANALYSIS_COMPLETED = "analysis.completed"
ANALYSIS_FAILED = "analysis.failed"
ARTIFACT_EXPORTED = "artifact.exported"

TOKEN_CREATED = "token.created"  # noqa: S105 - action name, not a secret
TOKEN_REVOKED = "token.revoked"  # noqa: S105

DETECTIONS_RUN = "detections.run"
DETECTION_TRIAGED = "detection.triaged"
DETECTION_RULE_UPDATED = "detection.rule_updated"
SUPPRESSION_CREATED = "suppression.created"
SUPPRESSION_REVOKED = "suppression.revoked"

INDICATOR_CREATED = "indicator.created"
INDICATOR_UPDATED = "indicator.updated"
INDICATORS_IMPORTED = "indicator.imported"
ENRICHMENT_REQUESTED = "enrichment.requested"

PACKETS_VIEWED = "packets.viewed"

REPORT_CREATED = "report.created"
REPORT_UPDATED = "report.updated"
REPORT_FINALIZED = "report.finalized"
REPORT_EXPORTED = "report.exported"
