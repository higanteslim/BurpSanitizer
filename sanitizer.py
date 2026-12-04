import re
from urllib.parse import (
    urlsplit, urlunsplit, parse_qsl, urlencode
)

REDACTED = "[REDACTED]"

SENSITIVE = re.compile(
    r"password|passwd|secret|token|api[-_]?key|"
    r"session|credential|authorization|cookie",
    re.I
)


def sanitize_url(url):
    parts = urlsplit(url)

    query = [
        (key, REDACTED if SENSITIVE.search(key) else value)
        for key, value in parse_qsl(
            parts.query, keep_blank_values=True
        )
    ]

    netloc = parts.netloc.rsplit("@", 1)[-1]

    return urlunsplit((
        parts.scheme,
        netloc,
        parts.path,
        urlencode(query),
        ""
    ))


def sanitize_http(message):
    message = message.replace("\r\n", "\n")
    head, _, body = message.partition("\n\n")

    lines = head.split("\n")
    first = lines[0].split(" ", 2)

    if len(first) == 3 and not first[0].startswith("HTTP/"):
        first[1] = sanitize_url(first[1])

    output = [" ".join(first)]

    for line in lines[1:]:
        if line.startswith((" ", "\t")):
            continue

        name, sep, value = line.partition(":")

        if not sep:
            continue

        if name.lower() in (
            "content-length", "transfer-encoding"
        ):
            continue

        if SENSITIVE.search(name):
            value = " " + REDACTED

        elif name.lower() in ("referer", "location"):
            value = " " + sanitize_url(value.strip())

        output.append(name + ":" + value)

    return "\n".join(output) + "\n\n" + (
        "[BODY OMITTED]" if body else ""
  )
