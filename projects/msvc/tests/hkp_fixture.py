from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
import subprocess
import sys
import threading

folder = Path(sys.argv[1])
folder.mkdir(parents=True, exist_ok=True)
keyring = folder / "gpg"
keyring.mkdir(exist_ok=True)
keys = {}
lock = threading.Lock()

class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, content_type="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/pks/add":
            self.reply(404, b"not found")
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4 * 1024 * 1024:
                raise ValueError()
            encoded = self.rfile.read(length).decode("ascii")
        except (ValueError, UnicodeError):
            self.reply(400, b"invalid request body")
            return
        value = parse_qs(encoded).get("keytext", [""])[0].encode()
        parsed = subprocess.run(
            ["gpg", "--homedir", str(keyring), "--no-options", "--batch", "--with-colons", "--show-keys"],
            input=value, capture_output=True, check=False,
        )
        records = parsed.stdout.decode().splitlines()
        public = next((line.split(":") for line in records if line.startswith("pub:")), None)
        fingerprint = next((line.split(":")[9] for line in records if line.startswith("fpr:")), None)
        uid = next((line.split(":")[9] for line in records if line.startswith("uid:")), None)
        if parsed.returncode or not all((public, fingerprint, uid)):
            self.reply(400, b"invalid OpenPGP public key")
            return
        with lock:
            keys[fingerprint] = (value, public, fingerprint, uid)
        self.reply(200, b"OpenPGP public key added")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path != "/pks/lookup":
            self.reply(404, b"not found")
            return
        search = query.get("search", [""])[0].upper().removeprefix("0X")
        op = query.get("op", [""])[0]
        with lock:
            matches = [key for fpr, key in keys.items() if search and (fpr.endswith(search) or search in key[3].upper())]
        if not matches:
            self.reply(404, b"No keys found")
            return
        if op == "get":
            self.reply(200, matches[0][0], "application/pgp-keys")
            return
        if op == "index":
            result = [f"info:1:{len(matches)}"]
            for _, fields, fpr, uid in matches:
                result += [f"pub:{fpr}:{fields[3]}:{fields[2]}:{fields[5]}:{fields[6]}:", f"uid:{uid}:{fields[5]}::"]
            self.reply(200, ("\n".join(result) + "\n").encode())
            return
        self.reply(400, b"unsupported operation")

server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
(folder / "port").write_text(str(server.server_port), encoding="ascii")
print(f"hkp://127.0.0.1:{server.server_port}", flush=True)
server.serve_forever()
