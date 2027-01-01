"""DeepFlow IAM SDK: fail-closed FastAPI dependencies for Cookie + Bearer JWT sessions."""

from deepflow_iam_sdk.auth import (
    DEFAULT_ACCESS_COOKIE,
    PRIVATE_HEADERS,
    IAMSession,
    IAMVerifier,
    make_iam_dependencies,
)

__all__ = [
    "DEFAULT_ACCESS_COOKIE",
    "IAMSession",
    "IAMVerifier",
    "PRIVATE_HEADERS",
    "make_iam_dependencies",
]
