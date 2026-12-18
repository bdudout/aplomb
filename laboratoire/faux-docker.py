#!/usr/bin/env python3
"""Faux daemon Docker pour l'essai du daemon filtrant d'Aplomb : il écoute sur un socket Unix,
répond comme le vrai aux quelques points d'accès utilisés, et note chaque requête reçue
(méthode, chemin, corps) dans un fichier JSON lines. Il ne crée aucun conteneur.

Usage : faux-docker.py SOCKET JOURNAL
"""
import json
import os
import socketserver
import sys
from http.server import BaseHTTPRequestHandler

SOCKET, JOURNAL = sys.argv[1], sys.argv[2]
IMAGES = {
    "alpine:3.20": {"Id": "sha256:" + "a1" * 32, "RepoDigests": ["alpine@sha256:" + "b2" * 32]},
    "vxcontrol/kali-linux:latest": {"Id": "sha256:" + "c3" * 32, "RepoDigests": ["vxcontrol/kali-linux@sha256:" + "d4" * 32]},
}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _corps(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _noter(self, corps):
        with open(JOURNAL, "a") as f:
            try:
                c = json.loads(corps) if corps else None
            except ValueError:
                c = corps.decode("utf-8", "replace")
            f.write(json.dumps({"methode": self.command, "chemin": self.path, "corps": c,
                                "connexion": self.headers.get("Connection")}) + "\n")

    def _rep(self, code, obj):
        d = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(d)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(d)

    def do_GET(self):
        self._noter(b"")
        p = self.path.split("?")[0]
        p = p.split("/", 2)[2] if p.startswith("/v") and p.count("/") >= 2 else p.lstrip("/")
        if p == "_ping":
            return self._rep(200, "OK")
        if p == "version":
            return self._rep(200, {"Version": "faux-1.0", "ApiVersion": "1.47"})
        if p.startswith("images/") and p.endswith("/json"):
            nom = p[len("images/"):-len("/json")]
            nom = nom if ":" in nom else nom + ":latest"
            if nom in IMAGES:
                return self._rep(200, IMAGES[nom])
            return self._rep(404, {"message": "No such image"})
        if p.startswith("containers/json"):
            return self._rep(200, [])
        return self._rep(404, {"message": "faux daemon : " + p})

    def do_POST(self):
        c = self._corps()
        self._noter(c)
        p = self.path.split("?")[0]
        if p.endswith("/containers/create"):
            return self._rep(201, {"Id": "f" * 64, "Warnings": []})
        if p.endswith("/exec"):
            return self._rep(201, {"Id": "e" * 64})
        if p.endswith("/networks/create"):
            return self._rep(201, {"Id": "n" * 64})
        if p.endswith("/volumes/create"):
            return self._rep(201, {"Name": "v"})
        return self._rep(204, {})

    def do_DELETE(self):
        self._noter(b"")
        self._rep(204, {})


class S(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


if os.path.exists(SOCKET):
    os.unlink(SOCKET)
S(SOCKET, H).serve_forever()
