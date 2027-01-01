#!/usr/bin/env python3
"""Software bill of materials (G6-11), CycloneDX 1.6 JSON, from the same sources as tools/licence-audit.py.

Reproducible: components are sorted, keys are sorted, and there is no timestamp. The serial number is a UUID derived
from the SHA-256 of the component list, so the same dependencies give the same document. Local files only, no network.

usage: sbom.py [--root DIR] [-o FILE]
"""
import hashlib
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _audit():
    spec = importlib.util.spec_from_file_location("licence_audit", os.path.join(HERE, "licence-audit.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def purl(it):
    v = it["version"]
    if it["eco"] == "go":
        return "pkg:golang/%s@%s" % (it["name"], v)
    name = it["name"]
    if name.startswith("@"):
        scope, rest = name.split("/", 1)
        name = scope.replace("@", "%40", 1) + "/" + rest
    return "pkg:npm/%s@%s" % (name, v)


def sbom(root):
    audit = _audit()
    items = audit.inventory(root)
    comps = []
    for it in items:
        ref = purl(it)
        if it["eco"] == "npm":
            ref += "#" + ("dev" if it.get("dev") else "prod")
        c = {
            "type": "library",
            "bom-ref": ref,
            "name": it["name"],
            "version": it["version"].lstrip("v") if it["eco"] == "go" and it["version"].startswith("v") else it["version"],
            "purl": purl(it),
            "licenses": [{"license": {"id": it["licence"]}}] if it["licence"] != "UNKNOWN" else [{"license": {"name": "UNKNOWN"}}],
            "properties": [{"name": "skeinworks:ecosystem", "value": it["eco"]}],
        }
        if it["eco"] == "go":
            c["properties"].append({"name": "skeinworks:licence-source", "value": "backend/vendor/%s/%s" % (it["name"], it["source"])})
        else:
            c["properties"].append({"name": "skeinworks:scope", "value": "dev" if it.get("dev") else "runtime"})
        comps.append(c)
    body = json.dumps(comps, sort_keys=True, separators=(",", ":"))
    h = hashlib.sha256(body.encode("utf-8")).hexdigest()
    serial = "urn:uuid:%s-%s-5%s-%s-%s" % (h[0:8], h[8:12], h[13:16], "8" + h[17:20], h[20:32])
    root_name = "skeinworks"
    version = ""
    vp = os.path.join(root, "VERSION")
    if os.path.isfile(vp):
        with open(vp, encoding="utf-8") as f:
            version = f.read().strip()
    meta = {"component": {"type": "application", "bom-ref": root_name, "name": root_name, **({"version": version} if version else {})},
            "tools": {"components": [{"type": "application", "name": "tools/sbom.py"}]}}
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": serial, "version": 1, "metadata": meta, "components": comps}


def main(argv):
    root = os.path.dirname(HERE)
    out = None
    i = 0
    while i < len(argv):
        if argv[i] == "--root" and i + 1 < len(argv):
            root = argv[i + 1]; i += 2
        elif argv[i] == "-o" and i + 1 < len(argv):
            out = argv[i + 1]; i += 2
        else:
            sys.stderr.write(__doc__)
            return 2
    try:
        doc = sbom(root)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as e:
        sys.stderr.write("sbom: %s\n" % e)
        return 2
    text = json.dumps(doc, sort_keys=True, indent=2) + "\n"
    if out:
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
