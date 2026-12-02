#!/usr/bin/env python3
"""
log_server.py - UDP log capture for PS5 probes.

Listens on 0.0.0.0:8080 (the port Luac0re payloads log to) and writes every
line to stdout and to a JSONL file for later mining.

Usage:
    python log_server.py [--port 8080] [--out results.jsonl]
"""
import argparse
import socket
import time


def main() -> None:
    ap = argparse.ArgumentParser(description="Capture UDP logs from PS5 probe payloads")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--out", default=None, help="append lines to this file too")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", args.port))
    print(f"[log_server] listening on udp/{args.port} (Ctrl-C to stop)")

    out_fh = None
    if args.out:
        out_fh = open(args.out, "a", encoding="utf-8", errors="replace")

    while True:
        try:
            data, addr = sock.recvfrom(65535)
            ts = time.strftime("%H:%M:%S", time.localtime())
            line = data.decode("utf-8", errors="replace")
            for chunk in line.splitlines():
                if not chunk:
                    continue
                print(f"[{ts}] {addr[0]} {chunk}", flush=True)
                if out_fh:
                    out_fh.write(chunk + "\n")
                    out_fh.flush()
        except KeyboardInterrupt:
            break
        except OSError as e:
            print(f"[log_server] error: {e}")


if __name__ == "__main__":
    main()
