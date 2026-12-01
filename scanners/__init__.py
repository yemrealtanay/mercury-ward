"""Scanner plugins.

Importing this package registers every built-in scanner in
``scanners.registry.scanners``. New scanners only need to be added below.
"""

from .base import BaseScanner, FindingData, ScanResult, ScannerValidationError
from .registry import ScannerRegistry, scanners

# Import built-in scanners for their registration side effect.
from . import admin_exposure  # noqa: E402,F401
from . import asset_discovery  # noqa: E402,F401
from . import cookie_flags  # noqa: E402,F401
from . import email_security  # noqa: E402,F401
from . import exposed_files  # noqa: E402,F401
from . import http_headers  # noqa: E402,F401
from . import insecure_forms  # noqa: E402,F401
from . import nuclei_checks  # noqa: E402,F401
from . import privacy_consent  # noqa: E402,F401
from . import privacy_data_leaks  # noqa: E402,F401
from . import privacy_names  # noqa: E402,F401
from . import privacy_notice  # noqa: E402,F401
from . import privacy_trackers  # noqa: E402,F401
from . import software_versions  # noqa: E402,F401
from . import tls_certificate  # noqa: E402,F401
from . import tls_check  # noqa: E402,F401

__all__ = [
    "BaseScanner",
    "FindingData",
    "ScanResult",
    "ScannerValidationError",
    "ScannerRegistry",
    "scanners",
]
