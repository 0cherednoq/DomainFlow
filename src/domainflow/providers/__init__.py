"""Optional concrete adapters. Import these explicitly at the application boundary."""

from .cloudflare import Cloudflare
from .namecheap import Namecheap

__all__ = ["Cloudflare", "Namecheap"]
