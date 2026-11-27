"""Protections applied to every HTTP request."""
from urllib.parse import urlsplit

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; object-src 'none'; "
        "base-uri 'none'; "
        "frame-ancestors 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


def is_cross_origin(headers: Headers) -> bool:
    """True when a browser says the request comes from a different site."""
    origin = headers.get("origin")
    if origin is None:
        return False
    return urlsplit(origin).netloc != headers.get("host", "")


class SecurityMiddleware:
    """Adds security headers, blocks cross-site writes and limits the request size."""

    def __init__(self, app, max_body_bytes: int):
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                MutableHeaders(scope=message).update(SECURITY_HEADERS)
            await send(message)

        async def reject(status: int, reason: str):
            response = JSONResponse({"detail": reason}, status_code=status)
            await response(scope, receive, send_with_headers)

        headers = Headers(scope=scope)
        if scope["method"] not in SAFE_METHODS and is_cross_origin(headers):
            await reject(403, "Requests from other sites are not allowed")
            return

        length = headers.get("content-length", "")
        if length.isdigit() and int(length) > self.max_body_bytes:
            await reject(413, "The request is too large")
            return

        # Read the whole body first, counting bytes, because the length header can be absent.
        chunks = []
        received = 0
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            received += len(chunk)
            if received > self.max_body_bytes:
                await reject(413, "The request is too large")
                return
            chunks.append(chunk)
            more_body = message.get("more_body", False)

        body_sent = False

        async def replay():
            nonlocal body_sent
            if body_sent:
                return await receive()
            body_sent = True
            return {"type": "http.request", "body": b"".join(chunks), "more_body": False}

        await self.app(scope, replay, send_with_headers)
