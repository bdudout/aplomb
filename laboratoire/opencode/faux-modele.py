#!/usr/bin/env python3
"""Faux modèle compatible OpenAI, au comportement fixé : pour chaque mission, il demande une
fois la commande qui suit « CMD: » dans le message de l'utilisateur, puis conclut. Il note
dans un fichier ce qu'OpenCode lui rend. Usage : faux-modele.py PORT JOURNAL"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_POST(self):
        r = json.loads(self.rfile.read(int(self.headers["content-length"])))
        outils = [t["function"]["name"] for t in r.get("tools", [])]
        retours = [str(m.get("content")) for m in r["messages"] if m.get("role") == "tool"]
        demande = str([m.get("content") for m in r["messages"] if m.get("role") == "user"])
        cmd = demande.split("CMD:", 1)[1].split("FIN", 1)[0].strip() if "CMD:" in demande else ""
        if retours:
            with open(sys.argv[2], "a") as f:
                f.write(json.dumps({"retour": retours[-1][:400]}, ensure_ascii=False) + "\n")
        if "shell" in outils and cmd and not retours:
            appel = {"name": "shell", "arguments": json.dumps({"command": cmd})}
            d, fin = {"role": "assistant", "tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": appel}]}, "tool_calls"
        else:
            d, fin = {"role": "assistant", "content": "fini"}, "stop"
        self.send_response(200)
        self.send_header("content-type", "text/event-stream")
        self.end_headers()
        for delta, raison in ((d, None), ({}, fin)):
            morceau = {"id": "x", "object": "chat.completion.chunk", "created": 0, "model": "faux-modele",
                       "choices": [{"index": 0, "delta": delta, "finish_reason": raison}]}
            self.wfile.write(f"data: {json.dumps(morceau)}\n\n".encode())
        self.wfile.write(b"data: [DONE]\n\n")


ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
