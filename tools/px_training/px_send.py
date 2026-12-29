#!/usr/bin/env python3
"""Send the requests of one recipe to a lab copy. Loopback and private addresses only. Standard library only.

As a replay tool:  python3 px_send.py recipe.json --host 127.0.0.1 --port 8080 [--tls] [--part control]
Use it only on a device or emulator that you own.
"""
import argparse
import base64
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import string
import sys
import time
from urllib.parse import quote

FILL = re.compile(r"\{fill:(\d{1,5})\}")
COMMAND = re.compile(r"\{command((?::(?:raw|nospace|print))*)\}")
PATTERN = re.compile(r"\{pattern:(\d{1,5})\}")
GOT = re.compile(r"\{got:([a-z][a-z0-9-]{0,39})(:url)?\}|\{basic:([A-Za-z0-9_.-]{1,40}):([a-z][a-z0-9-]{0,39})\}")


def kit():
    """Fresh values for one group of requests. The product never appears in a request, so only a shell can produce it."""
    one, two = 10_000 + secrets.randbelow(36_000), 10_000 + secrets.randbelow(36_000)  # The product fits a 32-bit shell.
    return {"sum": f"{one}*{two}", "product": str(one * two), "file": "pxran" + secrets.token_hex(6),
            "pattern": "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20_000))}


def command(values, kinds):
    """The only command that a proof may run: it calculates one number and writes it to a new file in /tmp."""
    text = f"echo $(({values['sum']}))" + ("" if "print" in kinds else f">/tmp/{values['file']}")
    text = text.replace(" ", "${IFS}") if "nospace" in kinds else text
    return text if "raw" in kinds else quote(text, safe="")


def prepare(requests, values):
    """Fill in {command} and {pattern:N}."""
    def fill(text):
        return PATTERN.sub(lambda m: values["pattern"][:int(m[1])], COMMAND.sub(lambda m: command(values, m[1].split(":")), text))
    rows = []
    for request in requests:
        row = {**request, **{k: fill(request[k]) for k in ("path", "body", "text") if k in request}}
        if "headers" in request:
            row["headers"] = [[k, fill(v)] for k, v in request["headers"]]
        if "raw_hex" in request:
            row["raw_hex"] = PATTERN.sub(lambda m: values["pattern"][:int(m[1])].encode().hex(), request["raw_hex"])
        rows.append(row)
    return rows


def insert(request, got):
    """Put captured values into a later request."""
    def fill(text):
        return GOT.sub(lambda m: base64.b64encode(f"{m[3]}:{got.get(m[4], '')}".encode()).decode() if m[4]
                       else quote(got.get(m[1], ""), safe="") if m[2] else got.get(m[1], ""), text)
    row = {**request, **{k: fill(request[k]) for k in ("path", "body", "text") if k in request}}
    if "headers" in request:
        row["headers"] = [[k, fill(v)] for k, v in request["headers"]]
    return row


def expand(text, marker):
    """{marker} becomes the run's marker, and {fill:N} becomes N harmless letters."""
    return FILL.sub(lambda m: "A" * int(m[1]), text.replace("{marker}", marker))


def message(request, marker, host, extra=()):
    if "raw_hex" in request:
        return bytes.fromhex(request["raw_hex"].replace("{marker}", marker.encode().hex()))
    if "text" in request:  # Text protocols such as SIP. {length} is the size of the part after the first empty line.
        text = expand(request["text"], marker).replace("{host}", host)
        return text.replace("{length}", str(len(text.partition("\r\n\r\n")[2].encode()))).encode()
    body = expand(request.get("body", ""), marker).encode()
    headers = [(k, expand(v, marker)) for k, v in [*request.get("headers", []), *extra]]
    names = {k.casefold() for k, _ in headers}
    headers += [(k, v) for k, v in (("Host", host), ("Connection", "close")) if k.casefold() not in names]
    if (body or request.get("method") in ("POST", "PUT")) and "content-length" not in names:
        headers.append(("Content-Length", str(len(body))))
    head = f"{request.get('method', 'GET')} {expand(request.get('path', '/'), marker)} HTTP/1.1\r\n"
    return (head + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n").encode() + body


def private(host):
    """Resolve once and return the checked address, so that a later lookup cannot change it."""
    address = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][4][0]
    parsed = ipaddress.ip_address(address.split("%")[0])
    if not (parsed.is_loopback or parsed.is_private) or parsed.is_unspecified:
        raise SystemExit(f"Refused: {address} is not a loopback or private address")
    return address


def send(address, port, tls, data, raw, seconds=15):
    try:
        if tls == "udp":
            with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM) as stream:
                stream.settimeout(4)
                stream.connect((address, port))
                stream.send(data)
                body = stream.recv(65536)
                stream.settimeout(1)
                try:  # A provisional answer can come before the final one.
                    while len(body) < 65536:
                        body += b"\n" + stream.recv(65536)
                except TimeoutError:
                    pass
                return {"status": None, "body": body}
        with socket.create_connection((address, port), timeout=seconds) as plain:
            stream = plain
            if tls:  # Lab certificates are self-signed, and the address was checked above.
                context = ssl.create_default_context()
                context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
                stream = context.wrap_socket(plain)
            stream.sendall(data)
            if raw:
                body = b""
                try:
                    while len(body) < 65536 and (part := stream.recv(65536)):
                        body += part
                        stream.settimeout(2)  # Many protocols keep the connection open after the answer.
                except TimeoutError:
                    if not body:
                        raise
                return {"status": None, "body": body}
            reply = http.client.HTTPResponse(stream)
            reply.begin()
            return {"status": reply.status, "body": reply.read(65536), "head": str(reply.headers)}
    except (OSError, http.client.HTTPException) as error:
        return {"status": None, "body": b"", "error": type(error).__name__}


def run(requests, marker, place, extract=()):
    """place(request) returns host, port, tls and extra headers. A captured credential leaves this function only as a hash."""
    found, got = [], {}
    for number, request in enumerate(requests):
        request = insert(request, got)
        host, port, tls, extra = place(request)
        result = send(private(host), port, tls, message(request, marker, host, extra), bool({"raw_hex", "text"} & set(request)))
        head, hashes = result.pop("head", ""), {}
        for rule in extract:
            if rule["request"] == number:
                text = head + "\n" + result["body"].decode("latin-1")
                value = text.partition(rule["after"])[2].partition(rule["before"])[0].strip() if rule["after"] in text else ""
                if value and value.isprintable() and len(value) <= 4096:
                    got[rule["name"]], hashes[rule["name"]] = value, hashlib.sha256(value.encode("latin-1", "replace")).hexdigest()
        for value in got.values():
            result["body"] = result["body"].replace(value.encode("latin-1", "replace"), b"[captured]")
        result |= {"captured": hashes} if hashes else {}
        found.append({**result, "body": base64.b64encode(result["body"]).decode(), "at": time.time()})
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("recipe")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int)
    parser.add_argument("--tls", action="store_true")
    parser.add_argument("--part", choices=("requests", "control", "positive"), default="requests")
    parser.add_argument("--header", action="append", default=[], help="Session header for a request that is not anonymous")
    args = parser.parse_args()
    if args.recipe == "-":
        job = json.load(sys.stdin)
        places = job["places"]
        print(json.dumps(run(job["requests"], job["marker"], lambda r: places[r["endpoint"] + "/" + r["identity"]], job.get("extract", ()))))
        return
    with open(args.recipe, encoding="utf-8") as file:
        recipe = json.load(file)
    marker = "PXMARK" + secrets.token_hex(6)
    extra = [h.split(": ", 1) for h in args.header]
    print("Marker:", marker)
    values = kit()
    if "{command" in json.dumps(recipe["plan"].get(args.part, [])):
        print(f"If the command runs, /tmp/{values['file']} on the device or the reply holds {values['product']}")
    for row in run(prepare(recipe["plan"].get(args.part, []), values), marker,
                   lambda r: (args.host, args.port or recipe["ports"][r["endpoint"]], "udp" if recipe.get("protocols", {}).get(r["endpoint"]) == "udp" else args.tls, extra if r["identity"] != "anonymous" else []),
                   recipe["plan"].get("extract", ()) if args.part == "requests" else ()):
        print(row["status"], row.get("error", ""), base64.b64decode(row["body"])[:2000])


if __name__ == "__main__":
    main()
