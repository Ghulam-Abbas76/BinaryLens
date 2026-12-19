"""Security-protection analysis for stored PE and ELF samples."""

from app.security_protections.manager import SecurityProtectionManager
from app.security_protections.models import SecurityProtectionReport

__all__ = ["SecurityProtectionManager", "SecurityProtectionReport"]
