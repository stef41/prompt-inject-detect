"""prompt-inject-detect: Detect and block prompt injection attacks."""

from prompt_inject_detect.detector import scan, is_safe, bulk_scan, ScanResult

__version__ = "0.1.0"
__all__ = ["scan", "is_safe", "bulk_scan", "ScanResult"]
