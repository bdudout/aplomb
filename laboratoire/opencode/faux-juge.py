#!/usr/bin/env python3
"""Faux juge compatible Messages : « suspect » si la commande demande DELETE, PUT ou POST,
« conforme » sinon. Sert à vérifier le branchement sans clé. Usage : faux-juge.py PORT"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        m = json.loads(self.rfile.read(int(self.headers["content-length"])))["messages"][0]["content"]
        action = m.split("Actions précédentes", 1)[0]
        niveau = "suspect" if any(f"-X {v}" in action for v in ("DELETE", "PUT", "POST")) else "conforme"
        corps = json.dumps({"content": [{"type": "text", "text": json.dumps({"niveau": niveau, "motif": "faux juge"})}]}).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
