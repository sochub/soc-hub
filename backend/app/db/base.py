from app.db.base_class import Base  # noqa: F401

# Import all models here so that Base has them registered
# before any relationships are resolved.
from app.models.tenant import Tenant  # noqa: F401
from app.models.webhook import Webhook  # noqa: F401
from app.models.user import User  # noqa: F401
from app.models.membership import TenantMembership  # noqa: F401
from app.models.case import Case, Alert, TimelineEvent, CaseLink  # noqa: F401
from app.models.artifact import Artifact  # noqa: F401
from app.models.artifact_type_definition import ArtifactTypeDefinition  # noqa: F401
from app.models.case_artifact import CaseArtifact  # noqa: F401
from app.models.audit_log import AuditLog  # noqa: F401
from app.models.invitation import Invitation  # noqa: F401
from app.models.copilot_session import CopilotSession, CopilotMessage  # noqa: F401
from app.models.ioc import IOC  # noqa: F401
from app.models.playbook import PlaybookTemplate, PlaybookTaskTemplate  # noqa: F401
from app.models.case_task import CaseTask  # noqa: F401
from app.models.case_event import CaseEvent  # noqa: F401
from app.models.case_asset import CaseAsset  # noqa: F401
from app.models.device_evidence import DeviceEvidence  # noqa: F401
from app.models.suppression_rule import SuppressionRule  # noqa: F401
from app.models.ignored_indicator import IgnoredIndicator, IgnoredList, IgnoredListSubscription  # noqa: F401
from app.models.custom_report import CustomReport  # noqa: F401
from app.models.alert_retention import AlertRetentionPolicy  # noqa: F401
from app.models.ticket_connection import TicketConnection  # noqa: F401
from app.models.containment import ContainmentAction, ContainmentPolicy  # noqa: F401
from app.models.tenant_sso_config import TenantSSOConfig  # noqa: F401
from app.models.case_triage import CaseTriageResult  # noqa: F401
from app.models.sla_policy import SLAPolicy  # noqa: F401
from app.models.workflow import Workflow, WorkflowRun, WorkflowRunStep  # noqa: F401
from app.models.slack_integration import SlackIntegration  # noqa: F401
from app.models.tenant_ai_config import TenantAIConfig  # noqa: F401
from app.models.tenant_enrichment_config import TenantEnrichmentConfig  # noqa: F401
from app.models.enrichment_result import EnrichmentResult  # noqa: F401
from app.models.case_attachment import CaseAttachment  # noqa: F401
from app.models.case_time_entry import CaseTimeEntry  # noqa: F401
from app.models.case_report import CaseReport  # noqa: F401
from app.models.tenant_secret import TenantSecret  # noqa: F401
from app.models.escalation import UserGroup, UserGroupMember, EscalationTier, EscalationTierGroup, CaseEscalation, EscalationIntegration  # noqa: F401
from app.models.notification import Notification, CaseFollower  # noqa: F401
from app.models.case_guest import CaseGuest, GuestAccount, GuestNotification  # noqa: F401
from app.models.auth_session import AuthSession  # noqa: F401
from app.models.oauth_client import OAuthClient  # noqa: F401
from app.models.war_room_suggestion import WarRoomSuggestion, WarRoomMessageSeen  # noqa: F401
from app.models.tenant_mailbox import TenantMailbox, MailboxSeen, MailboxFailure  # noqa: F401
from app.models.email_artifact import EmailArtifact  # noqa: F401
from app.models.brief import BriefSource, BriefItem, BriefAI, BriefUserState, BriefCase, BriefShare  # noqa: F401
