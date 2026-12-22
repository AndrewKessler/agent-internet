class AgentInternetError(Exception):
    """Base exception for Agent Internet SDK errors."""


class InvalidBaseUrl(AgentInternetError):
    """The configured API base URL is invalid."""


class MissingOperatorToken(AgentInternetError):
    """An administrative operation requires an operator bearer token."""


class SerializationError(AgentInternetError):
    """The API returned a response that could not be decoded."""


class ApiError(AgentInternetError):
    """A non-success HTTP response from an Agent Internet node."""

    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message
        super().__init__(f"API returned HTTP {status}: {message}")
