"""Background task helpers for scanner workers."""

from __future__ import annotations

from opensca_scanner.service.scanner_models import ScannerTaskCreateRequest
from opensca_scanner.service.scanner_runtime import ScannerRuntime


def execute_scanner_task(req: ScannerTaskCreateRequest) -> dict:
    runtime = ScannerRuntime()
    result = runtime.run_task(req)
    return result.to_dict()
