"""Loopback HTTP test helpers shared by the resource-specific cases."""


def check(ok, message):
    if not ok:
        raise AssertionError(message)


class Upload:
    def __init__(self, data, content_type="application/octet-stream"):
        self.data = data
        self.content_type = content_type


class HttpError(RuntimeError):
    def __init__(self, method, url, status, raw):
        super().__init__(f"{method} {url}: {status} {raw.decode()[:300]}")
        self.status = status
        self.body = raw
