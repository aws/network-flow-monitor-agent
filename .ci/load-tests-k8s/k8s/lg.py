#!/usr/bin/env python3
"""TCP load for the EKS perf test. One file, four modes (argv[1]):

server  accept, echo back, keep the connection until the peer closes.
client  hold CONC long-lived connections (ping every 10 s) and open RATE short connections per
        second to TARGET, a ClusterIP Service, so kube-proxy DNATs each one (a conntrack NEW event).
reuse   PORTS workers, each bound to its own fixed source port, connect, exchange a line and close
        with RST every INTERVAL seconds, so the same 5-tuple comes back quickly (NAT fast reuse).
scrape  GET the agent's OpenMetrics endpoint on this node every INTERVAL seconds (hostNetwork pod).
"""
import asyncio, os, random, socket, struct, sys, time, urllib.request

MODE = sys.argv[1]
PORT = int(os.environ.get("PORT", "7000"))


async def serve():
    async def handle(r, w):
        try:
            while data := await r.read(512):
                w.write(data)
                await w.drain()
        except Exception:
            pass
        finally:
            w.close()

    srv = await asyncio.start_server(handle, "0.0.0.0", PORT, backlog=4096)
    async with srv:
        await srv.serve_forever()


def target():
    # Resolve once: a lookup per connection would load CoreDNS instead of conntrack.
    return socket.gethostbyname(os.environ["TARGET"])


async def client():
    host = target()
    conc = int(os.environ.get("CONC", "0"))
    rate = float(os.environ.get("RATE", "0"))
    stats = {"ok": 0, "err": 0, "open": 0}

    async def longlived():
        while True:
            try:
                r, w = await asyncio.open_connection(host, PORT)
                stats["open"] += 1
                try:
                    while True:
                        w.write(b"ping\n")
                        await w.drain()
                        await r.read(64)
                        await asyncio.sleep(10 + random.random())
                finally:
                    stats["open"] -= 1
                    w.close()
            except Exception:
                stats["err"] += 1
                await asyncio.sleep(1)

    async def short():
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, PORT), 5)
            w.write(b"hi\n")
            await w.drain()
            await asyncio.wait_for(r.read(64), 5)
            w.close()
            stats["ok"] += 1
        except Exception:
            stats["err"] += 1

    for i in range(conc):
        asyncio.create_task(longlived())
        if i % 200 == 0:
            await asyncio.sleep(0.05)
    batch = max(1, int(rate / 20))
    nxt = last = time.monotonic()
    while True:
        if rate > 0:
            for _ in range(batch):
                asyncio.create_task(short())
            nxt += batch / rate
            await asyncio.sleep(max(0, nxt - time.monotonic()))
        else:
            await asyncio.sleep(1)
        if time.monotonic() - last > 30:
            last = time.monotonic()
            print(f"{time.time():.0f} {stats}", flush=True)


async def reuse():
    host = target()
    ports = int(os.environ.get("PORTS", "100"))
    base = int(os.environ.get("BASE_PORT", "40000"))
    interval = float(os.environ.get("INTERVAL", "0.2"))
    stats = {"ok": 0, "err": 0}
    loop = asyncio.get_running_loop()

    async def worker(sport):
        await asyncio.sleep(random.random() * interval)
        while True:
            s = socket.socket()
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                # Linger 0: close sends RST and skips TIME_WAIT, so the port is free at once.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s.setblocking(False)
                s.bind(("0.0.0.0", sport))
                await asyncio.wait_for(loop.sock_connect(s, (host, PORT)), 5)
                await loop.sock_sendall(s, b"hi\n")
                await asyncio.wait_for(loop.sock_recv(s, 64), 5)
                stats["ok"] += 1
            except Exception:
                stats["err"] += 1
            finally:
                s.close()
            await asyncio.sleep(interval)

    for i in range(ports):
        asyncio.create_task(worker(base + i))
    while True:
        await asyncio.sleep(30)
        print(f"{time.time():.0f} {stats}", flush=True)


def scrape():
    url = "http://" + os.environ.get("OM_ADDRESS", "127.0.0.1") + ":" + os.environ.get("OM_PORT", "9109") + "/metrics"
    interval = float(os.environ.get("INTERVAL", "15"))
    while True:
        try:
            with urllib.request.urlopen(url, timeout=10) as r:
                r.read()
        except Exception:
            pass  # no agent on the node between blocks
        time.sleep(interval)


if MODE == "scrape":
    scrape()
else:
    asyncio.run({"server": serve, "client": client, "reuse": reuse}[MODE]())
