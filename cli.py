import argparse
import base64
import binascii
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

from sanitizer import sanitize_http


def decode_message(element):
    if element is None or not element.text:
        return ""

    if element.get("base64", "").lower() == "true":
        return base64.b64decode(
            element.text
        ).decode("utf-8", errors="replace")

    return element.text


def process_xml(source, destination):
    root = ET.parse(source).getroot()
    items = root.findall(".//item")

    if not items:
        raise ValueError("No Burp HTTP items found.")

    destination.mkdir(
        parents=True, exist_ok=False
    )

    count = 0

    for index, item in enumerate(items, start=1):
        for kind in ("request", "response"):
            message = decode_message(item.find(kind))

            if not message:
                continue

            cleaned = sanitize_http(message)

            filename = destination / (
                f"{index:04d}-{kind}.http"
            )

            filename.write_text(
                cleaned, encoding="utf-8"
            )

            count += 1

    return count


def main():
    parser = argparse.ArgumentParser(
        description="BurpSanitizer - HTTP privacy tool"
    )

    parser.add_argument(
        "input", type=Path,
        help="Burp Suite XML export"
    )

    parser.add_argument(
        "-o", "--output",
        type=Path,
        default=Path("sanitized"),
        help="New output directory"
    )

    parser.add_argument(
        "--version",
        action="version",
        version="BurpSanitizer 0.1.0"
    )

    args = parser.parse_args()

    try:
        count = process_xml(
            args.input, args.output
        )

        print(f"[+] Sanitized {count} messages.")
        print(f"[+] Output: {args.output}")
        print("[!] Review files before sharing.")

    except (
        OSError, ValueError,
        ET.ParseError, binascii.Error
    ):
        print(
            "[!] Processing failed. Check input "
            "and use a new output directory.",
            file=sys.stderr
        )
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
