#!/usr/bin/env python3
import socket, threading, time

LAPTOP = "desktop-o73o209.tail433497.ts.net"
LAPTOP_PORT = 11434
LISTEN = 11434


def pipe(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def handle(client):
    upstream = None
    last = None
    for attempt in range(3):
        try:
            addr = socket.getaddrinfo(LAPTOP, LAPTOP_PORT, socket.AF_INET,
                                      socket.SOCK_STREAM)[0][4]
            upstream = socket.create_connection(addr, timeout=10)
            upstream.settimeout(None)
            break
        except Exception as e:
            last = e
            if attempt < 2:
                time.sleep(1)
    if upstream is None:
        print(f"relay: cannot reach {LAPTOP}: {last}", flush=True)
        client.close()
        return
    threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
    pipe(upstream, client)
    client.close()
    upstream.close()


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", LISTEN))
    server.listen(128)
    print(f"relay: 0.0.0.0:{LISTEN} -> {LAPTOP}:{LAPTOP_PORT} "
          f"(re-resolves per connection)", flush=True)
    while True:
        conn, _ = server.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
