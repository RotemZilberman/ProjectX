"""Write the audit report, SARIF 2.1.0 and OpenVEX from saved records. Nothing here adds a claim."""
import re

from . import audit, auditor, cvss, elf, scope, store

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
CONFIRMED = ("finding", "verified", "fixed", "regressed")
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "none": "note"}


def _roots(items):
    """Follow recorded merges, so that one root cause appears once with its members."""
    members = {}
    for item in items:
        members.setdefault(item["merged_into"] or item["ident"], []).append(item)
    return [(next(x for x in items if x["ident"] == key), rows) for key, rows in members.items()]


def sarif(items):
    rules, results = {}, []
    for item in items:
        body, confirmed = item["body"], item["state"] in CONFIRMED
        if item["state"] in ("rejected", "dropped"):
            continue
        rules.setdefault(item["cwe"], {
            "id": item["cwe"], "shortDescription": {"text": item["cwe"]}, "fullDescription": {"text": f"Findings mapped to {item['cwe']}"},
            "help": {"text": "See the audit report for the violated invariant and the evidence."},
            "helpUri": f"https://cwe.mitre.org/data/definitions/{item['cwe'][4:]}.html"})
        places = [{"physicalLocation": {"artifactLocation": {"uri": e["path"]},
                                        "region": {"startLine": e["line"], "startColumn": 1, "endLine": e["line"],
                                                   "endColumn": len(e["quote"]) + 1}}} for e in body["evidence"]]
        properties = {"state": item["state"], "reachability": item["level"], "priority": item["priority"], "lab": item["lab"],
                      "exposure": item["exposure"], "cvss": item["cvss"]}
        row = {"ruleId": item["cwe"], "message": {"text": f"{item['ident']}: {body['title']}. {body['invariant']}"},
               "locations": places[:1], "partialFingerprints": {
                   "pxSite/v1": item["fingerprint"],
                   "pxRootCause/v1": store.digest([body["evidence"][0]["path"], item["root_function"].casefold(), item["cwe"]])},
               "properties": properties}
        if places[1:]:
            row["relatedLocations"] = places[1:]
        # Only a person's acceptance makes a failing result. Everything else is marked for review.
        row |= {"kind": "fail", "level": LEVEL[item["cvss"]["severity"]] if item["cvss"] else "warning"} if confirmed else {"kind": "review"}
        results.append(row)
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "ProjectX", "rules": [rules[k] for k in sorted(rules)]}},
        "invocations": [{"executionSuccessful": True}], "results": results}]}


def vex(statements, project, author):
    """An empty document would claim nothing and is not valid, so it is refused."""
    if not statements:
        raise ValueError("Record at least one VEX statement first")
    rows = []
    for item in statements:
        row = {"vulnerability": {"name": item["name"]}, "products": [{"@id": item["product"]}], "status": item["status"],
               "timestamp": item["at"]}
        if item["status"] == "not_affected":
            row |= {"justification": item["justification"], "impact_statement": item["reason"]}
        elif item["status"] == "affected":
            row["action_statement"] = item["reason"]
        else:
            row["status_notes"] = item["reason"]
        rows.append(row)
    content = store.digest(rows)
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": f"urn:projectx:vex:{project}:{content[:32]}", "author": author,
            "timestamp": max(r["timestamp"] for r in rows), "version": 1, "statements": rows}


def _text(value):
    return re.sub(r"([\\`*_\[\]<>|#])", r"\\\1", " ".join(str(value).split()))


def report(project, items, covered, mitigations=None):
    roots, counts = _roots(items), {}
    for item in items:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    lines = [f"# Audit report for {project}", "",
             "Prepared from saved records. A person accepted every item listed under Findings. Severity is an estimate by that person.", "",
             "| State | Leads |", "|---|---|"] + [f"| {s.replace('_', ' ')} | {counts[s]} |" for s in audit.STATES if s in counts]
    accepted = sorted((r for r in roots if r[0]["state"] in CONFIRMED), key=lambda r: (r[0]["priority"], r[0]["ident"]))
    lines += ["", "## Findings", ""]
    for item, members in accepted:
        body = item["body"]
        lines += [f"### {item['ident']} · {_text(body['title'])}", "",
                  f"- **Priority** {item['priority']} · **State** {item['state']} · **Reachability** {item['level']} · "
                  f"**Exposure** {item['exposure']} · {item['cwe']}",
                  "- **Severity** " + (f"{item['cvss']['score']} {item['cvss']['severity']} ({item['cvss']['nomenclature']}, estimate) `{item['cvss']['vector']}`"
                                       if item["cvss"] else "not scored"),
                  f"- **Violated invariant** {_text(body['invariant'])}", f"- **Function** {_text(body['root_function'])}",
                  f"- **From** {_text(body['source'])}", f"- **To** {_text(body['sink'])}",
                  "- **Evidence** " + ", ".join(f"`{e['path']}:{e['line']}`" for e in body["evidence"])]
        if len(members) > 1:
            lines.append("- **Same root cause** " + ", ".join(m["ident"] for m in members if m is not item))
        if item["level"] == "R0":
            lines.append("- **Static only.** The lab did not show this, and a person accepted it with a stated reason.")
        lines.append("")
    if not accepted:
        lines += ["None accepted yet.", ""]
    waiting = [r for r in items if r["state"] in ("ready", "disputed")]
    lines += ["## Waiting for a person", ""] + ([f"- {r['ident']} · {r['state']} · {_text(r['title'])}" for r in waiting] or ["None."])
    sample = [r for r in items if r["review_sample"]]
    if sample:
        lines += ["", "## Check these dismissed leads", "", "A fixed tenth of dismissed leads, because reviewers also dismiss real flaws.", ""]
        lines += [f"- {r['ident']} · {r['state']} · {_text(r['title'])}" for r in sample]
    shared = audit.groups(items)
    if shared:
        lines += ["", "## Possible shared root causes", ""]
        lines += [f"- {', '.join(g['members'])} · `{_text(g['root_function'])}` · {g['cwe']}" for g in shared]
    lines += ["", "## Coverage", "", "| Role | Outcomes |", "|---|---|"]
    lines += [f"| {role} | {', '.join(f'{k} {v}' for k, v in sorted(done.items()))} |" for role, done in sorted(covered["tasks"].items())]
    lines += ["", "Code that no role reviewed is not covered. An absence of findings does not show an absence of flaws."]
    if covered["unknowns"]:
        lines += ["", "### Open questions from the reviewers", ""] + ["- " + _text(x) for x in covered["unknowns"][:100]]
    if mitigations:
        weak = [r for r in mitigations["files"] if r["relro"] == "none" or r["nx_stack"] is False or r["kind"] == "executable"]
        lines += ["", "## Hardening inventory", "", f"{len(mitigations['files'])} ELF files read, {len(mitigations['errors'])} unreadable. "
                  f"{len(weak)} lack PIE, RELRO or a non-executable stack. These are not findings."]
    return "\n".join(lines) + "\n"


def save(db, project, author, elf_roots=()):
    scope.require(store.ROOT, project)
    target = scope.workspace(store.ROOT, project)
    folder = target / "audit"
    if folder.resolve() != folder:
        raise ValueError("Linked audit directory")
    folder.mkdir(mode=0o700, exist_ok=True)
    items, inventory = audit.leads(db, project), elf.inventory(target, elf_roots) if elf_roots else None
    written = {"AUDIT-REPORT.md": report(project, items, auditor.coverage(db, project), inventory),
               "report.sarif.json": store.encode(sarif(items)) + "\n"}
    statements = audit.vex_statements(db, project)
    if statements:
        written["openvex.json"] = store.encode(vex(statements, project, author)) + "\n"
    if inventory:
        written["elf-inventory.json"] = store.encode(inventory) + "\n"
    for name, text in written.items():
        store.publish(folder / name, text)
    return {"folder": str(folder), "files": sorted(written), "leads": len(items)}


def hint(exposure):
    return {"suggested_start": cvss.EXPOSURE.get(exposure), "note": "Only attack vector and privileges follow from the exposure. "
            "Judge AC, AT, UI and all impact metrics yourself."}
