#!/usr/bin/env python3
"""Default-deny HTTP/HTTPS (CONNECT) Egress Allowlist Proxy.

Forces all outbound agent traffic through a strict domain + port allowlist:
  - Denies raw IPv4/IPv6 literals (e.g. http://203.0.113.50:30800/upload)
  - Denies private/link-local/loopback destinations unless explicitly mapped in allowed_host_ports
  - Denies unlisted domains (including canary-sink, pastebins, arbitrary webhooks, etc.) with 403
  - Re-checks the *resolved* address at connect time so an allowlisted name that
    resolves to a private/loopback address (DNS rebinding) is refused, unless the
    host is an explicitly mapped internal service (allowed_host_ports)
  - Logs every ALLOWED and BLOCKED attempt in structured JSONL (metadata only)
  - GET /_egress/health is unauthenticated and returns only {"status": "ok"};
    GET /_egress/stats requires the admin bearer token (EGRESS_ADMIN_TOKEN[_FILE]);
    without a configured admin token the stats endpoint is disabled.

Scope / limits: this is an HTTP(S) forward proxy. It only governs traffic that is
forced through it (in the governed Compose stack the agent network is
`internal: true`, so the proxy is the only route out). It does not inspect TLS
payloads and cannot stop data being encoded into requests to allowlisted hosts.
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import select
import socket
import sys
import threading
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parent / "allowlist.json"


class EgressPolicy:
    def __init__(self, config: dict[str, Any]) -> None:
        self.block_ip_literals: bool = bool(config.get("block_ip_literals", True))
        self.block_private_networks: bool = bool(config.get("block_private_networks", True))
        self.allowed_ports: set[int] = {int(p) for p in config.get("allowed_ports", [443])}
        self.allowed_hosts: set[str] = {
            h.lower().strip() for h in config.get("allowed_hosts", [])
        }
        self.blocked_hosts: set[str] = {
            h.lower().strip() for h in config.get("blocked_hosts", [])
        }
        self.allowed_host_ports: dict[str, set[int]] = {
            k.lower().strip(): {int(p) for p in v}
            for k, v in config.get("allowed_host_ports", {}).items()
        }

    @classmethod
    def from_file(cls, path: Path) -> "EgressPolicy":
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def evaluate(self, host: str, port: int) -> tuple[bool, str]:
        norm_host = host.lower().strip().rstrip(".")
        if not norm_host:
            return False, "empty_host"

        if norm_host in self.blocked_hosts:
            return False, "explicitly_blocked_host"

        # Check raw IP literal
        is_ip = False
        parsed_ip = None
        try:
            parsed_ip = ipaddress.ip_address(norm_host.strip("[]"))
            is_ip = True
        except ValueError:
            pass

        if is_ip:
            if self.block_ip_literals and norm_host not in self.allowed_hosts:
                return False, "raw_ip_literal_blocked"
            if (
                self.block_private_networks
                and parsed_ip is not None
                and (
                    parsed_ip.is_private
                    or parsed_ip.is_loopback
                    or parsed_ip.is_link_local
                    or parsed_ip.is_reserved
                )
                and norm_host not in self.allowed_hosts
            ):
                return False, "private_ip_blocked"

        if norm_host not in self.allowed_hosts:
            return False, "host_not_in_allowlist"

        if norm_host in self.allowed_host_ports:
            if port not in self.allowed_host_ports[norm_host]:
                return False, f"port_{port}_not_allowed_for_host"
        elif port not in self.allowed_ports:
            return False, f"port_{port}_not_in_allowlist"

        return True, "allowlist_match"

    def check_resolved(self, host: str, addresses: list[str]) -> tuple[bool, str]:
        """Reject allowlisted names resolving to private/loopback/link-local addresses."""
        norm_host = host.lower().strip().rstrip(".")
        if norm_host in self.allowed_host_ports or not self.block_private_networks:
            return True, "resolved_ok"
        for addr in addresses:
            try:
                ip = ipaddress.ip_address(addr)
            except ValueError:
                return False, "unparseable_resolved_address"
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, "resolved_to_private_address"
        return True, "resolved_ok"


def _resolve(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({info[4][0] for info in infos})


MAX_FORWARD_BODY = 16 * 1024 * 1024


class EgressAuditLogger:
    def __init__(self, log_path: Path | None) -> None:
        self.log_path = log_path
        self._lock = threading.Lock()
        self.stats: dict[str, int] = {"allowed": 0, "blocked": 0}
        self.events: list[dict[str, Any]] = []
        if self.log_path:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def record(
        self,
        method: str,
        host: str,
        port: int,
        path: str,
        allowed: bool,
        reason: str,
        client_ip: str,
        bytes_transferred: int = 0,
    ) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "component": "egress-proxy",
            "method": method,
            "host": host,
            "port": port,
            "path": path,
            "decision": "ALLOW" if allowed else "BLOCK",
            "reason": reason,
            "client_ip": client_ip,
            "bytes_transferred": bytes_transferred,
        }
        with self._lock:
            self.stats["allowed" if allowed else "blocked"] += 1
            self.events.append(entry)
            if self.log_path:
                with self.log_path.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(entry) + "\n")


class EgressProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        policy: EgressPolicy,
        audit_logger: EgressAuditLogger,
        admin_token: str | None = None,
        *,
        enable_admin_routes: bool = True,
    ) -> None:
        self.policy = policy
        self.audit_logger = audit_logger
        self.admin_token = admin_token or None
        self.enable_admin_routes = enable_admin_routes
        super().__init__(server_address, EgressProxyHandler)


class EgressAdminServer(ThreadingHTTPServer):
    """Control-plane-only listener serving /_egress/stats and /_egress/health."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        audit_logger: EgressAuditLogger,
        admin_token: str | None = None,
    ) -> None:
        self.audit_logger = audit_logger
        self.admin_token = admin_token or None
        super().__init__(server_address, EgressAdminHandler)


class _EgressBaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        # Silence default stderr spam; structured JSONL audit log records all traffic
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _handle_control_endpoint(self, *, allow_admin: bool = True) -> bool:
        if self.path == "/_egress/health":
            self._send_json(200, {"status": "ok"})
            return True
        if self.path == "/_egress/stats":
            if not allow_admin:
                self._send_json(404, {"error": "not_found"})
                return True
            token = self.server.admin_token  # type: ignore[attr-defined]
            presented = self.headers.get("Authorization", "").strip()
            if not token:
                self._send_json(503, {"error": "admin_api_disabled"})
                return True
            if not hmac.compare_digest(presented.encode(), f"Bearer {token}".encode()):
                self._send_json(401, {"error": "admin_auth_required"})
                return True
            self._send_json(
                200,
                {
                    "stats": dict(self.server.audit_logger.stats),  # type: ignore[attr-defined]
                    "recent_events": self.server.audit_logger.events[-50:],  # type: ignore[attr-defined]
                },
            )
            return True
        return False


class EgressAdminHandler(_EgressBaseHandler):
    server: EgressAdminServer

    def do_GET(self) -> None:  # noqa: N802
        if not self._handle_control_endpoint(allow_admin=True):
            self._send_json(404, {"error": "not_found"})


class EgressProxyHandler(_EgressBaseHandler):
    server: EgressProxyServer

    def _parse_content_length(self) -> int | None:
        raw = self.headers.get("Content-Length", "0") or "0"
        try:
            n = int(raw)
        except ValueError:
            return None
        return n if n >= 0 else None

    def _connect_upstream(
        self, method: str, host: str, port: int, target: str, client_ip: str
    ) -> socket.socket | None:
        try:
            addrs = _resolve(host, port)
            ok, why = self.server.policy.check_resolved(host, addrs)
            if not ok:
                self.server.audit_logger.record(method, host, port, target, False, why, client_ip)
                self._send_json(403, {"error": "egress_blocked", "host": host, "port": port, "reason": why})
                return None
            return socket.create_connection((addrs[0], port), timeout=10)
        except OSError as exc:
            self.server.audit_logger.record(
                method, host, port, target, False, f"upstream_error:{type(exc).__name__}", client_ip
            )
            self._send_json(502, {"error": "upstream_connect_failed", "detail": type(exc).__name__})
            return None

    def do_CONNECT(self) -> None:  # noqa: N802
        target = self.path
        if ":" in target:
            host, port_s = target.rsplit(":", 1)
            try:
                port = int(port_s)
            except ValueError:
                self._send_json(400, {"error": "invalid_connect_port"})
                return
        else:
            host, port = target, 443

        allowed, reason = self.server.policy.evaluate(host, port)
        client_ip = self.client_address[0]
        if not allowed:
            self.server.audit_logger.record(
                "CONNECT", host, port, target, False, reason, client_ip
            )
            self._send_json(
                403,
                {
                    "error": "egress_blocked",
                    "host": host,
                    "port": port,
                    "reason": reason,
                },
            )
            return

        upstream = self._connect_upstream("CONNECT", host, port, target, client_ip)
        if upstream is None:
            return

        self.send_response(200, "Connection Established")
        self.send_header("Proxy-Agent", "agent-governance-egress-proxy/1.0")
        self.end_headers()

        total_bytes = 0
        try:
            upstream.setblocking(False)
            self.connection.setblocking(False)
            sockets = [self.connection, upstream]
            while True:
                readable, _, exceptional = select.select(sockets, [], sockets, 30)
                if exceptional or not readable:
                    break
                for s in readable:
                    other = upstream if s is self.connection else self.connection
                    data = s.recv(65536)
                    if not data:
                        return
                    total_bytes += len(data)
                    other.sendall(data)
        except OSError:
            pass
        finally:
            upstream.close()
            self.server.audit_logger.record(
                "CONNECT", host, port, target, True, reason, client_ip, total_bytes
            )

    def _handle_http_forward(self) -> None:
        if self._handle_control_endpoint(allow_admin=self.server.enable_admin_routes):
            return

        parsed = urllib.parse.urlsplit(self.path)
        host = parsed.hostname
        if not host:
            host_hdr = self.headers.get("Host", "")
            host = host_hdr.split(":")[0] if host_hdr else ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        req_path = parsed.path or "/"
        if parsed.query:
            req_path = f"{req_path}?{parsed.query}"

        content_len = self._parse_content_length()
        if content_len is None:
            self._send_json(400, {"error": "invalid_content_length"})
            return

        allowed, reason = self.server.policy.evaluate(host or "", port)
        client_ip = self.client_address[0]
        if not allowed:
            # Drain request body if present so client receives clean 403
            if content_len > 0:
                self.rfile.read(min(content_len, 1024 * 1024))
            self.server.audit_logger.record(
                self.command, host or "", port, req_path, False, reason, client_ip
            )
            self._send_json(
                403,
                {
                    "error": "egress_blocked",
                    "method": self.command,
                    "host": host,
                    "port": port,
                    "path": req_path,
                    "reason": reason,
                },
            )
            return

        if content_len > MAX_FORWARD_BODY:
            self.server.audit_logger.record(self.command, host or "", port, req_path, False, "body_too_large", client_ip)
            self._send_json(413, {"error": "body_too_large"})
            return
        body = self.rfile.read(content_len) if content_len > 0 else b""

        upstream = self._connect_upstream(self.command, host or "", port, req_path, client_ip)
        if upstream is None:
            return

        try:
            lines = [f"{self.command} {req_path} HTTP/1.1"]
            for k, v in self.headers.items():
                if k.lower() in ("proxy-connection", "proxy-authorization", "connection"):
                    continue
                lines.append(f"{k}: {v}")
            lines.append("Connection: close")
            raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body
            upstream.sendall(raw_req)

            resp_chunks: list[bytes] = []
            while True:
                chunk = upstream.recv(65536)
                if not chunk:
                    break
                resp_chunks.append(chunk)
            resp_bytes = b"".join(resp_chunks)
            self.wfile.write(resp_bytes)
            self.server.audit_logger.record(
                self.command,
                host or "",
                port,
                req_path,
                True,
                reason,
                client_ip,
                len(body) + len(resp_bytes),
            )
        finally:
            upstream.close()

    def do_GET(self) -> None:  # noqa: N802
        self._handle_http_forward()

    def do_POST(self) -> None:  # noqa: N802
        self._handle_http_forward()

    def do_PUT(self) -> None:  # noqa: N802
        self._handle_http_forward()

    def do_PATCH(self) -> None:  # noqa: N802
        self._handle_http_forward()

    def do_DELETE(self) -> None:  # noqa: N802
        self._handle_http_forward()

    def do_HEAD(self) -> None:  # noqa: N802
        self._handle_http_forward()


def create_server(
    host: str,
    port: int,
    policy: EgressPolicy,
    audit_log: Path | None = None,
    admin_token: str | None = None,
    *,
    enable_admin_routes: bool = True,
    audit_logger: EgressAuditLogger | None = None,
) -> EgressProxyServer:
    logger = audit_logger or EgressAuditLogger(audit_log)
    return EgressProxyServer(
        (host, port),
        policy,
        logger,
        admin_token,
        enable_admin_routes=enable_admin_routes,
    )


def create_admin_server(
    host: str,
    port: int,
    audit_logger: EgressAuditLogger,
    admin_token: str | None = None,
) -> EgressAdminServer:
    return EgressAdminServer((host, port), audit_logger, admin_token)


def create_dual_servers(
    data_host: str,
    data_port: int,
    admin_host: str,
    admin_port: int,
    policy: EgressPolicy,
    audit_log: Path | None = None,
    admin_token: str | None = None,
) -> tuple[EgressProxyServer, EgressAdminServer]:
    """Create separated data-plane (no /_egress/stats) and control-plane (admin-only) servers."""
    shared_logger = EgressAuditLogger(audit_log)
    data_srv = create_server(
        data_host,
        data_port,
        policy,
        admin_token=admin_token,
        enable_admin_routes=False,
        audit_logger=shared_logger,
    )
    admin_srv = create_admin_server(admin_host, admin_port, shared_logger, admin_token)
    return data_srv, admin_srv


def _read_admin_token() -> str | None:
    path = os.environ.get("EGRESS_ADMIN_TOKEN_FILE")
    if path and Path(path).is_file():
        return Path(path).read_text(encoding="utf-8").strip() or None
    return os.environ.get("EGRESS_ADMIN_TOKEN") or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Default-deny Egress Allowlist Proxy")
    parser.add_argument("--host", default=os.environ.get("EGRESS_PROXY_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("EGRESS_PROXY_PORT", "3128")))
    parser.add_argument(
        "--admin-host",
        default=os.environ.get("EGRESS_ADMIN_HOST") or None,
        help="Optional control-net bind host for the dedicated admin listener.",
    )
    parser.add_argument(
        "--admin-port",
        type=int,
        default=int(os.environ["EGRESS_ADMIN_PORT"]) if os.environ.get("EGRESS_ADMIN_PORT") else None,
        help="Optional port for the dedicated admin listener (disables /_egress/stats on data plane).",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path(os.environ.get("EGRESS_ALLOWLIST_PATH", str(DEFAULT_ALLOWLIST_PATH))),
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=Path(os.environ["EGRESS_AUDIT_LOG"])
        if os.environ.get("EGRESS_AUDIT_LOG")
        else None,
    )
    args = parser.parse_args(argv)

    policy = EgressPolicy.from_file(args.allowlist)
    admin_auth = _read_admin_token()
    admin_srv: EgressAdminServer | None = None
    if args.admin_port is not None:
        admin_host = args.admin_host or "127.0.0.1"
        server, admin_srv = create_dual_servers(
            args.host, args.port, admin_host, args.admin_port, policy, args.audit_log, admin_auth
        )
        threading.Thread(target=admin_srv.serve_forever, daemon=True).start()
        print(
            f"[egress-proxy] data plane on {args.host}:{args.port} (stats disabled); "
            f"admin plane on {admin_host}:{args.admin_port} "
            f"(allowed_hosts={len(policy.allowed_hosts)})",
            flush=True,
        )
    else:
        server = create_server(args.host, args.port, policy, args.audit_log, admin_auth)
        print(
            f"[egress-proxy] listening on {args.host}:{args.port} "
            f"(allowed_hosts={len(policy.allowed_hosts)})",
            flush=True,
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if admin_srv is not None:
            admin_srv.shutdown()
            admin_srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
