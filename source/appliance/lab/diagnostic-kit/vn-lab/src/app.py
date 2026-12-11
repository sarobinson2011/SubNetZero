import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

QUERY = "SELECT id, label FROM lab_items ORDER BY id"


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, payload):
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            self.reply(200, {"status": "ok"})
            return
        if self.path != "/items":
            self.reply(404, {"error": "not found"})
            return

        try:
            result = subprocess.run(
                ["psql", "-XqAtw", "-F", "\t", "-v", "ON_ERROR_STOP=1", "-c", QUERY],
                capture_output=True,
                text=True,
                check=True,
                timeout=5,
            )
        except (subprocess.SubprocessError, OSError) as error:
            self.log_error("database query failed (%s)", type(error).__name__)
            self.reply(503, {"error": "database unavailable"})
            return

        items = []
        for line in result.stdout.splitlines():
            item_id, label = line.split("\t", 1)
            items.append({"id": int(item_id), "label": label})
        self.reply(200, items)


if __name__ == "__main__":
    with HTTPServer((os.environ["HTTP_BIND"], 8080), Handler) as server:
        server.serve_forever()
