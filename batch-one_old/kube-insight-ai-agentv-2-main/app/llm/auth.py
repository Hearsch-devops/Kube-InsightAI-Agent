
import httpx


class LLMAuth(httpx.Auth):
    """Apply the configured LLM authentication header."""

    def __init__(self, header_name: str, header_value: str):
        self.header_name = header_name
        self.header_value = header_value

    def auth_flow(self, request: httpx.Request):
        # Remove automatically generated Bearer authentication.
        request.headers.pop("Authorization", None)

        # Apply only the configured authentication header.
        request.headers[self.header_name] = self.header_value

        yield request
