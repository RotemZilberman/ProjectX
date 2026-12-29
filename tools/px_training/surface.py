"""Find every part of the firmware that takes part in one surface, such as SIP, so that the lab can run all of it.

A script looks first. An agent then studies the candidates and writes SURFACE.json. The supervisor checks that file: a candidate with
direct evidence may not disappear without a reason. The lab is ready only when it covers the whole list.
"""
import json
import re

from . import importers, liveness, store

# Other names under which a surface shows up in firmware, and its usual ports. An unknown word is searched as it is.
KNOWN = {
    "sip": ("sip sips sipd pjsip pjsua sofia osip exosip sdp rtp srtp voip asterisk baresip", (5060, 5061)),
    "http": ("http https httpd cgi fcgi webui lighttpd nginx apache boa goahead uhttpd", (80, 443, 8080)),
    "rtsp": ("rtsp rtspd rtp live555 onvif", (554, 8554)), "onvif": ("onvif wsdd soap gsoap", (3702,)),
    "upnp": ("upnp upnpd ssdp miniupnpd igd", (1900, 5000)), "mqtt": ("mqtt mosquitto", (1883, 8883)),
    "dns": ("dns dnsd dnsmasq mdns avahi resolv", (53, 5353)), "dhcp": ("dhcp dhcpd dhcpcd udhcpc udhcpd", (67, 68)),
    "snmp": ("snmp snmpd", (161, 162)), "ftp": ("ftp ftpd vsftpd tftp tftpd", (21, 69)), "ssh": ("ssh sshd dropbear", (22,)),
    "telnet": ("telnet telnetd", (23,)), "tr069": ("tr069 cwmp cwmpd acs", (7547,)), "smb": ("smb smbd samba cifs nmbd", (139, 445)),
    "vpn": ("vpn openvpn ipsec ike l2tp pptp wireguard strongswan", (500, 1194, 1701, 4500))}
KINDS, ROLES = ("shipped", "on-demand", "mock"), ("handler", "support")
FIELDS = {"file", "role", "kind", "why"}
RUNTIME = re.compile(r"/(?:tmp|var/run|run|dev/shm|var/lib)/[A-Za-z0-9_.@/-]{2,80}")
NETWORK = {"accept", "accept4", "recvfrom", "recvmsg", "listen", "bind"}
CORE = re.compile(r"(?:^|/)(?:ld[-.]|lib(?:c|m|dl|rt|pthread|resolv|crypt|gcc_s|stdc\+\+|uClibc)[-.0-9]*\.?so)")


def words(surface):
    found = [w for w in re.findall(r"[a-z0-9]+", surface.casefold()) if len(w) > 1]
    if not found or len(surface) > 80:
        raise ValueError("Name the surface in one or a few words, such as sip or http")
    return list(dict.fromkeys(x for w in found for x in [w, *KNOWN.get(w, ("", ()))[0].split()])), sorted(
        {p for w in found for p in KNOWN.get(w, ("", ()))[1]})


def scan(base, surface):
    """Files that show the surface themselves, and files linked to those: {name: {"direct": bool, "why": [..]}}."""
    graph, found = liveness.Graph(base), {}
    names, ports = words(surface) if surface else ([], [])
    word = re.compile(r"(?<![a-z])(?:lib)?(?:" + "|".join(map(re.escape, names)) + r")(?![a-z])", re.I) if names else None

    def add(name, why, direct=False):
        row = found.setdefault(name, {"direct": False, "why": []})
        row["direct"] = row["direct"] or direct
        if why not in row["why"] and len(row["why"]) < 6:
            row["why"].append(why)

    for name, entry in graph.elves.items():
        if CORE.search(name):
            continue
        if word is None:
            if name in graph.why and entry["imports"] & NETWORK and not entry["shared"]:
                add(name, "starts by default and opens network sockets", True)
            continue
        if word.search(name.rpartition("/")[2]):
            add(name, "the file name matches", True)
        if symbols := sorted(s for s in entry["imports"] | entry["exports"] if word.search(s.replace("_", " ")))[:3]:
            add(name, "uses " + ", ".join(symbols), True)
        if libraries := [n for n in entry["needed"] if word.search(n)]:
            add(name, "loads " + ", ".join(libraries[:3]), True)
        raw = graph.root.files[name].read_bytes()
        shown = {w for w in names[:8] if re.search(rb"(?<![a-z])" + re.escape(w.encode()) + rb"(?:[:/][0-9a-z ]|d?[ _.-])", raw, re.I)}
        if shown and entry["imports"] & NETWORK:
            add(name, "opens sockets and mentions " + ", ".join(sorted(shown)), True)
        elif shown:
            add(name, "mentions " + ", ".join(sorted(shown)))
    texts = {n: graph.root.text(n) for n, p in graph.root.files.items() if n not in graph.elves and p.stat().st_size < 262_144} if word else {}
    for name, text in texts.items():
        if word.search(name.rpartition("/")[2]) and text:
            add(name, "the file name matches", True)
        elif text and name.startswith("etc/") and (match := re.search(r"(?m)^[^#\n]*\b(?:" + "|".join(map(str, ports)) + r")\b.*$", text) if ports else None):
            add(name, "names the port in: " + match[0].strip()[:80])

    # Follow the links: started by, needs, runs, and shares a runtime file or socket.
    paths = {n: {p for p in e["paths"] if RUNTIME.fullmatch(p)} for n, e in graph.elves.items()}
    for name in [n for n, r in found.items() if r["direct"]]:
        for other in graph.elves.get(name, {"needed": []})["needed"]:
            real = graph.library(other)
            if real and not CORE.search(real):
                add(real, f"loaded by {name}")
        if name in graph.elves:
            for path in graph.elves[name]["paths"]:
                real = graph.root.find(path)
                if real and real in graph.elves and real != name and not CORE.search(real):
                    add(real, f"named in {name}")
            for other, theirs in paths.items():
                if other != name and (shared := paths[name] & theirs) and not CORE.search(other):
                    add(other, f"shares {sorted(shared)[0]} with {name}")
        if (reason := graph.why.get(name)) and (starter := graph.root.find(reason.split(" ")[-1])):
            add(starter, f"starts {name}")
    for name, row in found.items():
        row["starts"] = graph.file(name)[1][:160]
    return dict(sorted(found.items(), key=lambda x: (not x[1]["direct"], -len(x[1]["why"]), x[0])))


def path(target):
    return target / "SURFACE.json"


def read(target, base, surface, candidates):
    """Check the agent's map. Raise with the first problem, which becomes its next task."""
    file = path(target)
    if file.is_symlink() or not file.is_file() or file.stat().st_size > 262_144:
        raise ValueError("Write SURFACE.json")
    data = importers.json_object(file.read_bytes())
    if set(data) != {"surface", "components", "left_out"} or not isinstance(data["components"], list) or not isinstance(data["left_out"], dict):
        raise ValueError("SURFACE.json needs exactly surface, components and left_out")
    if data["surface"] != (surface or "network"):
        raise ValueError(f"The surface must be {surface or 'network'}")
    names = set()
    for row in data["components"]:
        if not isinstance(row, dict) or set(row) != FIELDS or any(not isinstance(v, str) or not v.strip() for v in row.values()) \
                or row["role"] not in ROLES or row["kind"] not in KINDS:
            raise ValueError("Each component needs file, role (handler or support), kind (shipped, on-demand or mock) and why")
        real = base / row["file"]
        if real.resolve() != real or not real.is_relative_to(base) or not real.is_file():
            raise ValueError(f"{row['file'][:200]} is not a file in the extracted root")
        if row["role"] == "handler" and row["kind"] == "mock":
            raise ValueError(f"{row['file'][:200]} handles the surface itself, so it must run as shipped")
        names.add(row["file"])
    if not any(r["role"] == "handler" for r in data["components"]):
        raise ValueError("Name at least one handler: a program that reads data from this surface")
    missing = [n for n, r in candidates.items() if r["direct"] and n not in names and not str(data["left_out"].get(n, "")).strip()]
    if missing:
        raise ValueError("Add these files, or give a reason under left_out: " + ", ".join(missing[:12]))
    return data


def fallback(base, surface, candidates):
    """A map from the script alone, for when no agent could write one."""
    rows = [{"file": n, "role": "handler" if r["direct"] else "support", "kind": "shipped", "why": "; ".join(r["why"])[:300]}
            for n, r in candidates.items() if base.joinpath(n).read_bytes()[:4] == b"\x7fELF"]
    return {"surface": surface or "network", "components": rows[:40], "left_out": {}} if rows else None


def gap(data, settings, covers):
    """The first part of the surface that the lab does not run, or None."""
    listed = {c["file"]: c for c in settings["components"]}
    for row in data["components"] if data else ():
        name = row["file"]
        if name in covers or not _program(name):
            continue
        # A mock stands for a shipped file. It names that file in its reason.
        if row["role"] == "support" and any(c["kind"] == "mock" and re.search(rf"(?<![\w./-]){re.escape(name)}(?![\w/-])", c["why"]) for c in listed.values()):
            continue
        need = "must run as shipped" if row["role"] == "handler" else "must run, or have a mock whose why names this path"
        return f"{name} belongs to the {data['surface']} surface and {need}. {row['why'][:200]}"
    return None


def _program(name):
    """Settings and documents need no process."""
    return not re.search(r"\.(?:conf|cfg|ini|xml|json|ya?ml|txt|html?|js|css|pem|crt|key|service|socket|timer|rules)$|^etc/", name)


def save(target, data):
    store.publish(path(target), json.dumps(data, indent=1) + "\n")
