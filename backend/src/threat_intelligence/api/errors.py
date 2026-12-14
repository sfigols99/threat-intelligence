"""Error responses that never echo submitted values.

FastAPI's default 422 handler returns each Pydantic error with its ``input`` (and
sometimes the whole request body), which would reflect passwords and other secrets
back to the client and into any tooling that captures response bodies. This handler
returns only the error location, the error type and a fixed message.
"""

from fastapi import Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel

# Fixed messages per Pydantic error type; anything else gets a generic message.
_MESSAGES = {
    "missing": "Field required.",
    "extra_forbidden": "Unexpected field.",
    "string_type": "Value must be a string.",
    "string_too_short": "Value is too short.",
    "string_too_long": "Value is too long.",
    "value_error": "Value is not valid.",
    "uuid_parsing": "Value must be a UUID.",
    "uuid_type": "Value must be a UUID.",
    "json_invalid": "Request body is not valid JSON.",
    "model_attributes_type": "Request body must be a JSON object.",
    "dict_type": "Request body must be a JSON object.",
}
_GENERIC_MESSAGE = "Value is not valid."

# Only schema-defined limits may be returned from the error context.
_SAFE_CONTEXT_KEYS = frozenset({"min_length", "max_length"})


class ValidationIssue(BaseModel):
    loc: list[str | int]
    type: str
    msg: str
    ctx: dict[str, int] | None = None


class ValidationErrorResponse(BaseModel):
    detail: list[ValidationIssue]


def sanitize_validation_errors(exc: RequestValidationError) -> list[ValidationIssue]:
    issues = []
    for error in exc.errors():
        error_type = str(error.get("type", "value_error"))
        raw_context = error.get("ctx") or {}
        context = {
            key: value
            for key, value in raw_context.items()
            if key in _SAFE_CONTEXT_KEYS and isinstance(value, int)
        }
        issues.append(
            ValidationIssue(
                loc=[part for part in error.get("loc", ()) if isinstance(part, str | int)],
                type=error_type,
                msg=_MESSAGES.get(error_type, _GENERIC_MESSAGE),
                ctx=context or None,
            )
        )
    return issues


async def validation_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)  # noqa: S101  (registered for this type only)
    body = ValidationErrorResponse(detail=sanitize_validation_errors(exc))
    return JSONResponse(
        body.model_dump(exclude_none=True), status_code=status.HTTP_422_UNPROCESSABLE_CONTENT
    )
