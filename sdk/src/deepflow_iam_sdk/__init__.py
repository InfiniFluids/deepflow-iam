"""DeepFlow IAM SDK: fail-closed FastAPI auth, error envelope, and tracing helpers."""

from deepflow_iam_sdk.auth import (
    DEFAULT_ACCESS_COOKIE,
    PRIVATE_HEADERS,
    IAMSession,
    IAMVerifier,
    make_iam_dependencies,
)
from deepflow_iam_sdk.errors import (
    ComputeError,
    DeepFlowError,
    get_request_id,
    install_error_handlers,
)

__all__ = [
    "ComputeError",
    "DEFAULT_ACCESS_COOKIE",
    "DeepFlowError",
    "IAMSession",
    "IAMVerifier",
    "PRIVATE_HEADERS",
    "get_request_id",
    "install_error_handlers",
    "make_iam_dependencies",
]
