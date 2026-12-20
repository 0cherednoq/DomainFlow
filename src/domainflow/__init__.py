"""Public API for planning and executing DNS changes."""

from importlib.metadata import version

from .client import DomainFlow
from .models import (
    Access,
    Capabilities,
    Change,
    ChangeSet,
    Delegation,
    DomainFlowError,
    Failure,
    HostMapping,
    Record,
    Registration,
    Snapshot,
    Zone,
)
from .models.operation import Operation, Plan, Report, Result, SiteResult, Step, Summary, Timing
from .models.requests import (
    ConnectRequest,
    DisconnectRequest,
    MigrateRequest,
    ReplaceRequest,
    Request,
    Target,
)

__version__ = version("domainflow")
__all__ = [
    "Access",
    "Capabilities",
    "Change",
    "ChangeSet",
    "ConnectRequest",
    "Delegation",
    "DisconnectRequest",
    "DomainFlow",
    "DomainFlowError",
    "Failure",
    "HostMapping",
    "MigrateRequest",
    "Operation",
    "Plan",
    "Record",
    "Registration",
    "ReplaceRequest",
    "Report",
    "Request",
    "Result",
    "SiteResult",
    "Snapshot",
    "Step",
    "Summary",
    "Target",
    "Timing",
    "Zone",
    "__version__",
]
