#!/usr/bin/env python3
"""TCP load for the EKS perf test, run in pods (python image, from a ConfigMap).

lg.py server   echo back until the peer closes.
lg.py client   to TARGET (a ClusterIP, so kube-proxy DNATs every connection): 2000 long-lived
               connections pinged every 10 s, 500 new connections/s, and 100 fixed source ports
               reconnecting every 0.2 s with an RST close (the same 5-tuple back quickly: NAT reuse).
"""
import asyncio, os, random, socket, struct, sys

PORT = 7000
# The pod's own IP (downward API, status.podIP): both the server and the client sockets bind to it,
# never to every interface. The clusters are IPv4 only, so the primary pod IP is the only one.
POD_IP = os.environ.get("POD_IP") or sys.exit("POD_IP is not set")


async def serve():
    async def handle(r, w):
        try:
            while data := await r.read(512):
                w.write(data)
                await w.drain()
        except Exception:
            pass
        w.close()

    async with await asyncio.start_server(handle, POD_IP, PORT, backlog=4096) as srv:
        await srv.serve_forever()


async def client(target):
    host = socket.gethostbyname(target)  # once: a lookup per connection would load CoreDNS
    loop = asyncio.get_running_loop()

    async def longlived():
        while True:
            try:
                r, w = await asyncio.open_connection(host, PORT)
                while True:
                    w.write(b"ping\n")
                    await w.drain()
                    await r.read(64)
                    await asyncio.sleep(10 + random.random())
            except Exception:
                await asyncio.sleep(1)

    async def short():
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, PORT), 5)
            w.write(b"hi\n")
            await asyncio.wait_for(r.read(64), 5)
            w.close()
        except Exception:
            pass

    async def reuse(sport):
        await asyncio.sleep(random.random() * 0.2)
        while True:
            s = socket.socket()
            try:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                # Linger 0: close sends RST and skips TIME_WAIT, so the port is free at once.
                s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                s.setblocking(False)
                s.bind((POD_IP, sport))
                await asyncio.wait_for(loop.sock_connect(s, (host, PORT)), 5)
                await loop.sock_sendall(s, b"hi\n")
                await asyncio.wait_for(loop.sock_recv(s, 64), 5)
            except Exception:
                pass
            s.close()
            await asyncio.sleep(0.2)

    for i in range(2000):
        asyncio.create_task(longlived())
        if i % 200 == 0:
            await asyncio.sleep(0.05)
    for port in range(40000, 40100):
        asyncio.create_task(reuse(port))
    while True:  # 500 new connections/s in batches of 25
        for _ in range(25):
            asyncio.create_task(short())
        await asyncio.sleep(0.05)


asyncio.run(serve() if sys.argv[1] == "server" else client(sys.argv[2]))
