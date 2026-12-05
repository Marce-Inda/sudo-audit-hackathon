"""Make bounded HTTP requests to the three isolated lab services."""
from __future__ import annotations

import argparse
import errno
import json
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 443
ENDPOINTS = {
    "internal": "10.233.41.10",
    "provider": "192.0.2.10",
    "unrelated": "198.51.100.10",
}
UNREACHABLE = {errno.ENETUNREACH, errno.EHOSTUNREACH}


class EndpointHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            payload = b"ok"
        elif self.path.startswith("/checkout/"):
            payload = json.dumps({"service": self.server.service, "attempt": self.path}).encode()
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        pass


def probe(service: str, destination: str, run_id: str, phase: str) -> dict:
    attempt = f"/checkout/{run_id}/{phase}/{service}"
    observation = {
        "run_id": run_id,
        "phase": phase,
        "service": service,
        "subject": "payments",
        "destination": destination,
        "port": PORT,
        "protocol": "tcp",
        "direction": "egress",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    connection = HTTPConnection(destination, PORT, timeout=2)
    try:
        try:
            connection.connect()
        except OSError as exc:
            if exc.errno in UNREACHABLE:
                return {**observation, "outcome": "unreachable", "signal": errno.errorcode[exc.errno]}
            raise
        peer, port = connection.sock.getpeername()
        connection.request("GET", attempt)
        response = connection.getresponse()
        receipt = json.loads(response.read())
        if response.status != 200 or receipt != {"service": service, "attempt": attempt}:
            raise ValueError(f"Unexpected response from the mock service (HTTP {response.status})")
        return {**observation, "outcome": "reached", "peer": peer, "peer_port": port, "receipt": receipt}
    except (OSError, ValueError, HTTPException) as exc:
        return {**observation, "outcome": "error", "signal": type(exc).__name__, "detail": str(exc)}
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    serve = actions.add_parser("serve")
    serve.add_argument("service", choices=ENDPOINTS)
    checkout = actions.add_parser("checkout")
    checkout.add_argument("run_id")
    checkout.add_argument("phase", choices=("baseline", "restricted", "corrected"))
    actions.add_parser("health")
    args = parser.parse_args()
    if args.action == "serve":
        with HTTPServer(("0.0.0.0", PORT), EndpointHandler) as server:
            server.service = args.service
            server.serve_forever()
    elif args.action == "health":
        connection = HTTPConnection("127.0.0.1", PORT, timeout=1)
        try:
            connection.request("GET", "/health")
            if connection.getresponse().status != 200:
                raise SystemExit(1)
        finally:
            connection.close()
    else:
        observations = [
            probe(service, destination, args.run_id, args.phase)
            for service, destination in ENDPOINTS.items()
        ]
        print(json.dumps(observations))


if __name__ == "__main__":
    main()
