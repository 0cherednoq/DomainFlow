"""DomainFlow public API."""

from importlib.metadata import version

from .models import HostMapping

__version__ = version("domainflow")
__all__ = ["HostMapping", "__version__"]
