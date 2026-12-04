#!/usr/bin/env python3
"""Builds the static demo into web/dist. `--serve` also serves it with the production headers."""
import functools
import http.server
import json
import os
import shutil
import sys
import zipfile

WEB = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(WEB)
SCRIPTS = os.path.join(ROOT, "skills", "le-sus", "scripts")
PAGES = ("index.html", "style.css", "app.js", "worker.js", "explain.js", "field.js", "motion.js")
ASSETS = {"icon.svg": "icon.svg", "mark.svg": "mark.svg", "banner.svg": "banner.svg", "social-preview-light.png": "social.png"}


def build(out):
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    for name in PAGES:
        shutil.copy(os.path.join(WEB, name), out)
    for source, name in ASSETS.items():
        shutil.copy(os.path.join(ROOT, ".github", "assets", source), os.path.join(out, name))
    with zipfile.ZipFile(os.path.join(out, "lesus.zip"), "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(os.path.join(WEB, "bridge.py"), "bridge.py")
        for current, dirs, files in os.walk(os.path.join(SCRIPTS, "lesus")):
            dirs.sort()
            for name in sorted(files):
                if name.endswith(".py"):
                    full = os.path.join(current, name)
                    archive.write(full, os.path.relpath(full, SCRIPTS))


def headers():
    with open(os.path.join(ROOT, "vercel.json"), encoding="utf-8") as handle:
        return [(h["key"], h["value"]) for h in json.load(handle)["headers"][0]["headers"]]


class Handler(http.server.SimpleHTTPRequestHandler):
    extensions_map = dict(http.server.SimpleHTTPRequestHandler.extensions_map, **{".js": "text/javascript"})

    def end_headers(self):
        for key, value in headers():
            self.send_header(key, value)
        super().end_headers()


if __name__ == "__main__":
    target = os.path.join(WEB, "dist")
    build(target)
    print("built", target)
    if "--serve" in sys.argv:
        print("http://127.0.0.1:8765")
        http.server.ThreadingHTTPServer(("127.0.0.1", 8765), functools.partial(Handler, directory=target)).serve_forever()
