"""Keep an agent, and any program that an agent wrote, inside one target.

Three walls work together. A macOS sandbox limits files, programs and sockets. A web proxy is the only way to the network.
A Docker guard is the only way to Docker, because plain Docker access could mount any folder of this computer.
"""
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unicodedata
from urllib.parse import parse_qsl, unquote, urlencode, urlsplit

from . import store

SANDBOX = "/usr/bin/sandbox-exec"
MODEL_HOSTS = ("opencode.ai", "models.dev")
# The emulation agent fetches sources and build tools. Vendor clouds and update servers are deliberately absent.
SOURCE_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "kernel.org", "gnu.org", "debian.org", "ubuntu.com", "alpinelinux.org",
                "busybox.net", "openwrt.org", "musl-libc.org", "sourceware.org", "qemu.org", "apache.org", "openssl.org", "pypi.org",
                "pythonhosted.org", "sourceforge.net", "savannah.gnu.org", "docker.com", "docker.io")
# stage: (web access, Docker access)
KINDS = {"recon": ("public", True), "emulate": ("sources", True), "lab": ("none", True), "map": ("models", False), "ask": ("models", False)}
FORBIDDEN_PROGRAMS = ("/usr/bin/sudo", "/usr/bin/su", "/usr/bin/ssh", "/usr/bin/scp", "/usr/bin/sftp", "/usr/bin/osascript", "/usr/bin/open",
                      "/bin/launchctl", "/usr/bin/security", "/usr/bin/crontab", "/usr/bin/at", "/usr/bin/login")
# Only the supervisor writes these, so an agent cannot forge a proof or change its own authorization.
PROTECTED = ("SCOPE.md", "LEGAL.md", "CAMPAIGN.md", "work/lab", "work/debug", "work/toolbox", "work/reports", "proof", "audit")
CAPABILITIES = {"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "SETPCAP", "NET_BIND_SERVICE", "NET_RAW", "SYS_CHROOT",
                "MKNOD", "AUDIT_WRITE", "SETFCAP", "SYS_PTRACE", "SYS_NICE", "IPC_LOCK", "SYS_RESOURCE"}
LABEL = "projectx.target"
TEMPORARY_PORTS = range(49152, 65536)  # Where macOS places a server that did not ask for a port.


def _folded(path):
    """Path parts as macOS compares them: WORK/Lab and work/lab are the same folder."""
    return [unicodedata.normalize("NFKD", part).casefold() for part in Path(path).parts]


def _overlaps(one, other):
    one, other = _folded(one), _folded(other)
    return all(a == b for a, b in zip(one, other))


BODY_LIMIT = 4 * 1024 * 1024


def available():
    return sys.platform == "darwin" and os.access(SANDBOX, os.X_OK)


def waived():
    """The operator can switch the walls off for a single supervised command. A campaign and a standing approval refuse that."""
    return os.environ.get("PX_UNCONFINED") == "1"


# Plumbing ----------------------------------------------------------------------------------------------------------

class Refused(Exception):
    pass


def _copy(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    try:
        sink.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def _tunnel(one, two):
    back = threading.Thread(target=_copy, args=(two, one), daemon=True)
    back.start()
    _copy(one, two)
    back.join()


class _Reader:
    """Read one HTTP head and one exactly framed body. Nothing after it is ever forwarded."""

    def __init__(self, sock):
        self.sock, self.data = sock, b""

    def _more(self):
        part = self.sock.recv(65536)
        if not part:
            raise ConnectionError("closed")
        self.data += part

    def head(self):
        while b"\r\n\r\n" not in self.data:
            if len(self.data) > 65536:
                raise Refused("The request head is too large")
            self._more()
        raw, _, self.data = self.data.partition(b"\r\n\r\n")
        first, *rest = raw.decode("latin-1").split("\r\n")
        headers = []
        for line in rest:
            name, colon, value = line.partition(":")
            if not colon or not re.fullmatch(r"[A-Za-z0-9-]+", name) or "\n" in value or "\r" in value:
                raise Refused("Malformed header")
            headers.append((name, value.strip()))
        return first, headers

    def take(self, size):
        while len(self.data) < size:
            self._more()
        part, self.data = self.data[:size], self.data[size:]
        return part

    def line(self):
        while b"\r\n" not in self.data:
            if len(self.data) > 65536:
                raise Refused("Malformed chunk")
            self._more()
        part, _, self.data = self.data.partition(b"\r\n")
        return part

    def relay(self, headers, sink):
        """Copy the body with its own framing."""
        low = {k.casefold(): v for k, v in headers}
        if "transfer-encoding" in low:
            while True:
                size = self.line()
                if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}", size):
                    raise Refused("Malformed chunk")
                count = int(size, 16)
                sink.sendall(size + b"\r\n")
                if not count:
                    if self.line():
                        raise Refused("Trailers are not supported")
                    sink.sendall(b"\r\n")
                    return
                sink.sendall(self.take(count) + self.take(2))
        left = int(low.get("content-length", 0))
        while left:
            if not self.data:
                self._more()
            part = self.take(min(left, len(self.data)))
            sink.sendall(part)
            left -= len(part)


def _framing(headers):
    names = [k.casefold() for k, _ in headers]
    low = {k.casefold(): v for k, v in headers}
    if names.count("content-length") > 1 or names.count("transfer-encoding") > 1 or {"content-length", "transfer-encoding"} <= set(names) \
            or not re.fullmatch(r"\d{1,12}", low.get("content-length", "0")) or low.get("transfer-encoding", "chunked").casefold() != "chunked":
        raise Refused("Ambiguous request length")
    return low


class _Server:
    def __init__(self, listener):
        self.listener, self.refused = listener, []
        listener.listen(64)
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(client,), daemon=True).start()

    def _serve(self, client):
        with client:
            try:
                self.handle(client)
            except Refused as error:
                if len(self.refused) < 200:
                    self.refused.append(str(error))
                body = json.dumps({"message": f"ProjectX refused this: {error}"}).encode()
                try:
                    client.sendall(b"HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                                   + str(len(body)).encode() + b"\r\n\r\n" + body)
                except OSError:
                    pass
            except (OSError, ValueError, http.client.HTTPException):
                pass

    def close(self):
        self.listener.close()


# Web ---------------------------------------------------------------------------------------------------------------

class WebProxy(_Server):
    def __init__(self, mode):
        self.mode, self.seen = mode, set()
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        self.port = listener.getsockname()[1]
        super().__init__(listener)

    def address(self, host, port):
        """Resolve once and connect to that address. Private networks are never reachable, whatever a name points to."""
        host = host.strip("[]").rstrip(".").casefold()
        allowed = {"models": MODEL_HOSTS, "sources": MODEL_HOSTS + SOURCE_HOSTS}.get(self.mode, ())
        if self.mode != "public" and not any(host == name or host.endswith("." + name) for name in allowed):
            raise Refused(f"{host} is not on the list for this stage. Ask a person to fetch the file")
        if port not in (80, 443):
            raise Refused(f"Port {port} is closed. Only web ports are open")
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        for *_, place in found:
            if not ipaddress.ip_address(place[0].split("%")[0]).is_global:
                raise Refused(f"{host} is not a public address")
        self.seen.add(host)
        return found[0][4][:2]

    def handle(self, client):
        reader = _Reader(client)
        first, headers = reader.head()
        method, where, _ = (first.split(" ") + ["", ""])[:3]
        if method == "CONNECT":
            host, _, port = where.rpartition(":")
            if not port.isdigit():
                raise Refused("Malformed address")
            with socket.create_connection(self.address(host, int(port)), timeout=30) as up:
                up.settimeout(None)
                client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
                if reader.data:
                    up.sendall(reader.data)
                _tunnel(client, up)
            return
        parts = urlsplit(where)
        if parts.scheme != "http" or not parts.hostname:
            raise Refused("Only web requests pass")
        _framing(headers)
        with socket.create_connection(self.address(parts.hostname, parts.port or 80), timeout=30) as up:
            keep = [(k, v) for k, v in headers if k.casefold() not in ("connection", "proxy-connection", "host")]
            path = (parts.path or "/") + ("?" + parts.query if parts.query else "")
            up.sendall("\r\n".join([f"{method} {path} HTTP/1.1", f"Host: {parts.netloc}", "Connection: close",
                                    *(f"{k}: {v}" for k, v in keep), "", ""]).encode("latin-1"))
            reader.relay(headers, up)
            _copy(up, client)


# Docker ------------------------------------------------------------------------------------------------------------

def docker_socket():
    """The real Docker socket, or None if Docker is absent."""
    if not shutil.which("docker"):
        return None
    where = os.environ.get("DOCKER_HOST")
    if not where:
        done = subprocess.run(["docker", "context", "inspect", "-f", "{{.Endpoints.docker.Host}}"], capture_output=True, text=True, timeout=30)
        where = done.stdout.strip()
    return where.removeprefix("unix://") if where.startswith("unix://") else None


def _strict(pairs):
    """Docker reads field names in any letter case, so two spellings of one name could hide a setting."""
    seen = {}
    for key, value in pairs:
        if key.casefold() in seen:
            raise Refused(f"The field {key[:40]} appears twice")
        seen[key.casefold()] = key
    return dict(pairs)


_CHECKED = {"HostConfig", "NetworkingConfig", "EndpointsConfig", "Labels", "Privileged", "CapAdd", "NetworkMode", "PidMode", "IpcMode", "UTSMode",
            "UsernsMode", "CgroupnsMode", "Binds", "Mounts", "Devices", "DeviceRequests", "DeviceCgroupRules", "SecurityOpt", "PortBindings",
            "PublishAllPorts", "VolumesFrom", "VolumeDriver", "Runtime", "CgroupParent", "Cgroup", "Links", "Type", "Source", "ReadOnly",
            "MaskedPaths", "ReadonlyPaths", "Internal", "Driver", "Container", "ConfigFrom", "ConfigOnly", "Ingress", "Attachable", "Scope"}
_SPELLING = {name.casefold(): name for name in _CHECKED}


def _spelled(value):
    if isinstance(value, dict):
        for key, inner in value.items():
            if _SPELLING.get(key.casefold(), key) != key:
                raise Refused(f"Write {_SPELLING[key.casefold()]} with its usual spelling")
            if key not in ("Labels", "Env"):
                _spelled(inner)
    elif isinstance(value, list):
        for inner in value:
            _spelled(inner)


class DockerGuard(_Server):
    """Pass on only the Docker calls that stay inside one target's lab."""

    def __init__(self, path, upstream, target):
        self.upstream, self.target, self.name = upstream, target, target.name
        listener = socket.socket(socket.AF_UNIX)
        listener.bind(str(path))
        os.chmod(path, 0o600)
        super().__init__(listener)

    def _ask(self, path):
        """Read one object from Docker itself."""
        with socket.socket(socket.AF_UNIX) as up:
            up.settimeout(30)
            up.connect(self.upstream)
            up.sendall(f"GET {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n".encode())
            reply = http.client.HTTPResponse(up)
            reply.begin()
            body = reply.read()
            return json.loads(body) if reply.status == 200 else None

    def _mine(self, name, labels):
        name = name.lstrip("/")
        return (labels or {}).get(LABEL) == self.name or bool(re.match(rf"(?:px-|projectx-)?{re.escape(self.name)}(?:-|$)", name))

    def container(self, ident):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,200}", ident):
            raise Refused("Malformed container name")
        row = self._ask(f"/containers/{ident}/json")
        if row is not None and not self._mine(row["Name"], row["Config"].get("Labels")):
            raise Refused(f"Container {ident[:60]} does not belong to {self.name}")
        return row  # None means that it does not exist. Docker then answers with its own error.

    def network(self, ident, joining=False):
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,200}", ident):
            raise Refused("Malformed network name")
        row = self._ask(f"/networks/{ident}")
        if row is not None and not self._mine(row["Name"], row.get("Labels")):
            raise Refused(f"Network {ident[:60]} does not belong to {self.name}")
        if joining and not (row or {}).get("Internal"):
            raise Refused(f"Network {ident[:60]} is missing or not internal. Create it with docker network create --internal")
        return row

    def _folder(self, source, readonly):
        path = Path(source)
        if not path.is_absolute():
            raise Refused("Named volumes are off. Mount a folder of the target")
        real = path.resolve()
        if not real.is_relative_to(self.target):
            raise Refused(f"Only folders inside targets/{self.name} can be mounted")
        if not readonly and any(_overlaps(real, self.target / p) for p in (*PROTECTED, "orig")):
            raise Refused("This folder holds supervisor records or originals. Mount a subfolder, or mount it read-only")

    def _mounts(self, host):
        for bind in host.get("Binds") or ():
            source, _, rest = bind.partition(":")
            self._folder(source, "ro" in rest.rpartition(":")[2].split(","))
        for mount in host.get("Mounts") or ():
            if mount.get("Type") == "bind":
                self._folder(mount.get("Source", ""), bool(mount.get("ReadOnly")))
            elif mount.get("Type") != "tmpfs":
                raise Refused("Only folders of the target and tmpfs can be mounted")

    def create(self, data):
        host = data.get("HostConfig") or {}
        for key in ("Privileged", "PublishAllPorts"):
            if host.get(key):
                raise Refused(f"{key} is not allowed")
        for key in ("Devices", "DeviceRequests", "DeviceCgroupRules", "Links", "VolumeDriver", "CgroupParent", "Cgroup"):
            if host.get(key):
                raise Refused(f"{key} is not allowed")
        if any(host.get("PortBindings") or {}):
            raise Refused("Published ports are not allowed. Test from a second container on the lab network")
        if "MaskedPaths" in host and host["MaskedPaths"] is not None or "ReadonlyPaths" in host and host["ReadonlyPaths"] is not None:
            raise Refused("System paths must stay masked")
        if host.get("Runtime") not in (None, "", "runc"):
            raise Refused("Only the normal runtime is allowed")
        extra = {c.upper().removeprefix("CAP_") for c in host.get("CapAdd") or ()} - CAPABILITIES
        if extra:
            raise Refused("These capabilities are not allowed: " + ", ".join(sorted(extra)))
        if any(not str(x).startswith("no-new-privileges") for x in host.get("SecurityOpt") or ()):
            raise Refused("Security options can only be made stricter")
        for key in ("PidMode", "IpcMode", "UTSMode", "UsernsMode", "CgroupnsMode"):
            value = host.get(key) or ""
            if value.startswith("container:"):
                if self.container(value.partition(":")[2]) is None:
                    raise Refused(f"{key} names an unknown container")
            elif value not in ("", "private", "none", "shareable"):
                raise Refused(f"{key}={value[:20]} is not allowed")
        mode = host.get("NetworkMode") or "default"
        joined = set((data.get("NetworkingConfig") or {}).get("EndpointsConfig") or {})
        if mode.startswith("container:"):
            if self.container(mode.partition(":")[2]) is None:
                raise Refused("The network names an unknown container")
        elif mode != "none":
            if mode in ("default", "bridge", "host"):
                raise Refused("Containers need --network none or an internal lab network")
            joined.add(mode)
        for name in joined - {"none"}:
            self.network(name, joining=True)
        self._mounts(host)
        for other in host.get("VolumesFrom") or ():
            if self.container(other.partition(":")[0]) is None:
                raise Refused("VolumesFrom names an unknown container")
        data["Labels"] = {**(data.get("Labels") or {}), LABEL: self.name}
        return data

    @staticmethod
    def _tag(value):
        if not re.fullmatch(r"projectx-lab(?::[A-Za-z0-9_.-]{1,120})?", value):
            raise Refused("Name lab images projectx-lab:<tag>")

    def judge(self, method, path, query, body):
        """Return the body to forward. Everything that is not listed here is refused."""
        fields = dict(query)
        if method in ("GET", "HEAD"):
            if re.fullmatch(r"/(?:_ping|version|info|containers/json|images/(?:json|search)|images/.+/(?:json|history)|networks|distribution/.+/json)", path):
                return body
            if match := re.fullmatch(r"/containers/([^/]+)/(?:json|logs|top|stats|changes|archive)", path):
                self.container(match[1])
                return body
            if match := re.fullmatch(r"/networks/([^/]+)", path):
                self.network(match[1])
                return body
            if match := re.fullmatch(r"/exec/([0-9a-f]+)/json", path):
                self._exec(match[1])
                return body
        elif path == "/containers/create" and method == "POST":
            return self.create(body)
        elif path == "/networks/create" and method == "POST":
            if body.get("Internal") is not True:
                raise Refused("Lab networks must be internal. Add --internal")
            if body.get("Driver") not in (None, "", "bridge") or body.get("ConfigFrom") and any(body["ConfigFrom"].values()) or body.get("ConfigOnly"):
                raise Refused("Lab networks use the bridge driver")
            return {**body, "Labels": {**(body.get("Labels") or {}), LABEL: self.name}}
        elif path == "/build" and method == "POST":
            names = [v for k, v in query if k == "t"]
            for name in names:
                self._tag(name)
            if not names or fields.get("networkmode") not in (None, "", "default", "none") or fields.get("remote") or fields.get("version") == "2":
                raise Refused("Build with docker build -t projectx-lab:<tag> and default settings")
            return body
        elif path == "/commit" and method == "POST":
            self._tag(fields.get("repo", "") + (":" + fields["tag"] if fields.get("tag") else ""))
            self.container(fields.get("container", ""))
            return body
        elif path == "/images/create" and method == "POST" and not fields.get("fromSrc") and fields.get("fromImage"):
            if fields["fromImage"].startswith("projectx-"):
                raise Refused("Local images cannot be replaced by a download")
            return body
        elif (match := re.fullmatch(r"/images/(.+)/tag", path)) and method == "POST":
            self._tag(fields.get("repo", "") + (":" + fields["tag"] if fields.get("tag") else ""))
            return body
        elif (match := re.fullmatch(r"/images/(.+)", path)) and method == "DELETE":
            self._tag(match[1])
            return body
        elif match := re.fullmatch(r"/containers/([^/]+)(?:/(start|stop|kill|restart|wait|resize|attach|exec|pause|unpause|archive))?", path):
            if (method, match[2]) not in {("DELETE", None), ("PUT", "archive")} and not (method == "POST" and match[2] not in (None, "archive")):
                raise Refused(f"{method} {path[:80]} is not allowed")
            row = self.container(match[1])
            if match[2] in ("start", "restart") and row:  # A folder may have become a link since the container was made.
                self._mounts(row.get("HostConfig") or {})
            if match[2] == "exec" and isinstance(body, dict) and body.get("Privileged"):
                raise Refused("Privileged is not allowed")
            return body
        elif (match := re.fullmatch(r"/exec/([0-9a-f]+)/(?:start|resize)", path)) and method == "POST":
            self._exec(match[1])
            return body
        elif match := re.fullmatch(r"/networks/([^/]+)(?:/(connect|disconnect))?", path):
            if (method, match[2]) not in {("DELETE", None), ("POST", "connect"), ("POST", "disconnect")}:
                raise Refused(f"{method} {path[:80]} is not allowed")
            self.network(match[1], joining=match[2] == "connect")
            if match[2] and self.container(str(body.get("Container", ""))) is None and match[2] == "connect":
                raise Refused("Unknown container")
            return body
        raise Refused(f"{method} {path[:80]} is not allowed")

    def _exec(self, ident):
        row = self._ask(f"/exec/{ident}/json")
        if row is None:
            raise Refused("Unknown exec session")
        self.container(row["ContainerID"])

    def handle(self, client):
        reader = _Reader(client)
        first, headers = reader.head()
        method, where, _ = (first.split(" ") + ["", ""])[:3]
        low = _framing(headers)
        parts = urlsplit(where)
        path = unquote(re.sub(r"^/v\d+\.\d+(?=/)", "", parts.path))
        if ".." in path.split("/") or "//" in path or "%" in path or not path.isprintable():
            raise Refused("Malformed path")
        query = parse_qsl(parts.query, keep_blank_values=True)
        if len({k.casefold() for k, _ in query if k != "t"}) != len([k for k, _ in query if k != "t"]):
            raise Refused("A setting appears twice")
        data, raw = None, None
        if method == "POST" and path not in ("/build", "/images/create") and "transfer-encoding" not in low and int(low.get("content-length", 0)):
            size = int(low["content-length"])
            if size > BODY_LIMIT:
                raise Refused("The request is too large")
            raw = reader.take(size)
            data = json.loads(raw, object_pairs_hook=_strict)
            _spelled(data)
        elif method == "POST" and "transfer-encoding" in low and path != "/build":
            raise Refused("Send this request with a length")
        if path.endswith("/create") and path != "/images/create" and not isinstance(data, dict):
            raise Refused("A create request needs a body")
        data = self.judge(method, path, query, data)
        upgrade = "upgrade" in low.get("connection", "").casefold() and bool(re.fullmatch(r"/(?:containers/[^/]+/attach|exec/[0-9a-f]+/start)", path))
        keep = [(k, v) for k, v in headers if k.casefold() not in ("connection", "content-length", "upgrade")]
        if raw is not None:
            raw = json.dumps(data).encode()
            keep.append(("Content-Length", str(len(raw))))
        elif "content-length" in low:
            keep.append(("Content-Length", low["content-length"]))
        keep += [("Connection", "Upgrade"), ("Upgrade", "tcp")] if upgrade else [("Connection", "close")]
        target = parts.path + ("?" + urlencode(query) if query else "")
        with socket.socket(socket.AF_UNIX) as up:
            up.connect(self.upstream)
            up.sendall("\r\n".join([f"{method} {target} HTTP/1.1", *(f"{k}: {v}" for k, v in keep), "", ""]).encode("latin-1"))
            if raw is not None:
                up.sendall(raw)
            else:
                reader.relay(headers, up)
            if upgrade:
                answer = b""
                while b"\r\n\r\n" not in answer and (part := up.recv(65536)):
                    answer += part
                client.sendall(answer)
                if answer.startswith(b"HTTP/1.1 101"):
                    if reader.data:
                        up.sendall(reader.data)
                    _tunnel(client, up)
                    return
                up.shutdown(socket.SHUT_WR)  # Docker refused the upgrade, so nothing more may reach it on this connection.
            _copy(up, client)


# Sandbox -----------------------------------------------------------------------------------------------------------

def _listeners():
    """Ports that other programs of this computer listen on. OpenCode needs its own local port, but not these."""
    done = subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-Fn"], capture_output=True, text=True, timeout=60)
    ports = {int(m[1]) for m in re.finditer(r"(?m)^n.*:(\d+)$", done.stdout)}
    if not ports:
        raise ValueError("The local services could not be listed, so the sandbox cannot shield them")
    return ports


def _anycase(path):
    """A pattern for this path in any letter case."""
    return "".join(f"[{c.lower()}{c.upper()}]" if c.isascii() and c.isalpha() else c if c in "/_- " or c.isalnum() else "[" + c + "]" for c in str(path))


def profile(root, target, home, kind, port=None, sock=None, listeners=()):
    def quote(path):
        text = str(path)
        if '"' in text or "\\" in text or "\n" in text:
            raise ValueError("The project path has unsupported characters")
        return f'"{text}"'

    user = Path.home().resolve()
    rules = ["(version 1)", "(allow default)", "(deny appleevent-send)",
             "(deny process-exec " + " ".join(f"(literal {quote(p)})" for p in FORBIDDEN_PROGRAMS) + ")",
             # Reading: the project and this target, never the person's own files, other targets or the journal.
             f"(deny file-read* (subpath {quote(user)}))", f"(allow file-read-metadata (subpath {quote(user)}))",
             f"(allow file-read* (subpath {quote(root)}))",
             f"(deny file-read* (subpath {quote(root / 'targets')}) (subpath {quote(root / '.px-training')}))",
             f"(allow file-read-metadata (subpath {quote(root)}))",
             f"(allow file-read* (literal {quote(root / 'targets')}) (subpath {quote(target)}) (subpath {quote(home)}))",
             "(deny file-write*)",
             f"(allow file-write* (subpath {quote(target)}) (subpath {quote(home)}) (regex #\"^/dev/\"))",
             "(deny file-write* " + " ".join(f"(subpath {quote(target / p)})" for p in PROTECTED) + ")",
             # macOS ignores letter case, so a new Work/LAB would count as work/lab. The parents may not be moved away either.
             "(deny file-write* " + " ".join(f'(regex #"^{_anycase(target / p)}(/|$)")' for p in PROTECTED) + ")",
             f"(deny file-write* (literal {quote(target)}) (literal {quote(target / 'work')}))",
             "(deny network*)"]
    if kind != "recon":
        rules.append(f"(deny file-write* (subpath {quote(target / 'orig')}))")
    if kind != "lab":
        rules += ['(allow network-bind (local ip "localhost:*"))', '(allow network-inbound (local ip "localhost:*"))']
        # OpenCode talks to its own server on a temporary port. Name each free one: a rule for localhost:* would override every refusal.
        rules += [f'(allow network-outbound (remote ip "localhost:{n}"))' for n in TEMPORARY_PORTS if n not in listeners]
    if port:
        rules.append(f'(allow network-outbound (remote ip "localhost:{port}"))')
    if sock:
        rules.append(f"(allow network-outbound (literal {quote(sock)}))")
    return "\n".join(rules) + "\n"


class Box:
    """Everything one stage may touch. Use it as a context, then start programs with command() and env."""

    def __init__(self, target, kind):
        self.target, self.kind = target, kind if kind in KINDS else "ask"

    def __enter__(self):
        if not available():
            raise ValueError("Unattended agents need the macOS sandbox. Set PX_UNCONFINED=1 only for a run that you watch yourself")
        web, docker = KINDS[self.kind]
        (self.target / "work/reports").mkdir(parents=True, exist_ok=True)  # These must exist, or an agent could put a link in their place.
        self.home = store.WORK.resolve() / "agent-home" / self.target.name / self.kind
        for name in ("tmp", "data", "config", "state", "cache", "docker"):
            (self.home / name).mkdir(mode=0o700, parents=True, exist_ok=True)
        # Docker clients refuse long socket paths, so this folder is short.
        self.folder = Path(tempfile.mkdtemp(prefix="px-", dir="/tmp")).resolve()
        self.web = self.guard = sock = None
        try:
            listeners = _listeners() if self.kind != "lab" else ()
            if web != "none":
                self.web = WebProxy(web)
            upstream = docker_socket() if docker else None
            if upstream:
                sock = self.folder / "d.sock"
                self.guard = DockerGuard(sock, upstream, self.target)
            (self.folder / "profile.sb").write_text(profile(store.ROOT, self.target, self.home, self.kind, self.web and self.web.port, sock, listeners))
        except BaseException:
            self.__exit__()
            raise
        self.env = {k: v for k, v in os.environ.items() if k in ("PATH", "LANG", "LC_ALL", "TERM", "USER", "LOGNAME", "SHELL")}
        self.env |= {"HOME": str(self.home), "TMPDIR": str(self.home / "tmp"), "XDG_DATA_HOME": str(self.home / "data"),
                     "XDG_CONFIG_HOME": str(self.home / "config"), "XDG_STATE_HOME": str(self.home / "state"),
                     "XDG_CACHE_HOME": str(self.home / "cache"), "OPENCODE_DISABLE_AUTOUPDATE": "true", "PX_TARGET": self.target.name,
                     "PYTHONDONTWRITEBYTECODE": "1"}
        if sock:  # The older builder names its image in plain sight, so the guard can check it.
            self.env |= {"DOCKER_HOST": f"unix://{sock}", "DOCKER_CONFIG": str(self.home / "docker"), "DOCKER_BUILDKIT": "0"}
        if self.web:
            proxy = f"http://127.0.0.1:{self.web.port}"
            self.env |= {k: proxy for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")}
            self.env |= {"NO_PROXY": "127.0.0.1,localhost", "no_proxy": "127.0.0.1,localhost"}
        return self

    def command(self, args):
        return [SANDBOX, "-f", str(self.folder / "profile.sb"), *map(str, args)]

    def notes(self):
        """What the stage reached and what was refused, for the log."""
        return {"hosts": sorted(self.web.seen) if self.web else [],
                "refused": sorted({*(self.web.refused if self.web else ()), *(self.guard.refused if self.guard else ())})[:50]}

    def __exit__(self, *_):
        for server in (self.web, self.guard):
            if server:
                server.close()
        shutil.rmtree(self.folder, ignore_errors=True)
