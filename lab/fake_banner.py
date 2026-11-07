"""Fake legacy services for the hotspot lab: banners only, no login, no shell.

Usage: python fake_banner.py telnet 2323
       python fake_banner.py ftp 2121

Anything a client sends is read (max 1 KB per line) and discarded. Nothing is
executed, stored or logged except the connecting IP.
"""

import asyncio
import sys

MAX_CLIENTS = 20
TIMEOUT_S = 15

# Telnet: IAC DO TERMINAL-TYPE, DO WINDOW-SIZE, DO X-DISPLAY, DO NEW-ENVIRON
# (what Linux/BusyBox telnetd sends first, so nmap -sV recognises telnet),
# then a BusyBox-style login prompt.
TELNET_GREETING = b"\xff\xfd\x18\xff\xfd\x20\xff\xfd\x23\xff\xfd\x27"
TELNET_BANNER = b"\r\nBusyBox v1.36.1 built-in shell\r\n\r\nlogin: "

FTP_BANNER = b"220 (vsFTPd 2.3.4)\r\n"

slots = asyncio.Semaphore(MAX_CLIENTS)


async def telnet(reader, writer):
    writer.write(TELNET_GREETING)
    await writer.drain()
    # Send the prompt only after the client answers the negotiation, so a
    # passive reader (nmap's NULL probe) sees exactly the telnetd greeting.
    if not await reader.read(64):
        return
    writer.write(TELNET_BANNER)
    await writer.drain()
    for _ in range(3):  # three login attempts, always refused
        line = await reader.readline()
        if not line:
            return
        writer.write(b"\r\nPassword: ")
        await writer.drain()
        if not await reader.readline():
            return
        writer.write(b"\r\nLogin incorrect\r\nlogin: ")
        await writer.drain()


async def ftp(reader, writer):
    writer.write(FTP_BANNER)
    await writer.drain()
    for _ in range(10):
        line = await reader.readline()
        if not line:
            return
        cmd = line[:4].upper()
        if cmd.startswith(b"QUIT"):
            writer.write(b"221 Goodbye.\r\n")
            await writer.drain()
            return
        if cmd.startswith(b"USER"):
            writer.write(b"331 Please specify the password.\r\n")
        else:
            writer.write(b"530 Login incorrect.\r\n")
        await writer.drain()


HANDLERS = {"telnet": telnet, "ftp": ftp}


def make_server(handler):
    async def serve(reader, writer):
        peer = writer.get_extra_info("peername")
        if slots.locked():
            writer.close()
            return
        async with slots:
            print(f"connection from {peer[0]}", flush=True)
            try:
                await asyncio.wait_for(handler(reader, writer), TIMEOUT_S)
            except (asyncio.TimeoutError, ConnectionError, ValueError):
                pass
            finally:
                writer.close()

    return serve


async def main(mode, port):
    server = await asyncio.start_server(
        make_server(HANDLERS[mode]), "0.0.0.0", port, limit=1024
    )
    print(f"fake {mode} listening on {port}", flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] not in HANDLERS:
        sys.exit("usage: fake_banner.py {telnet|ftp} PORT")
    asyncio.run(main(sys.argv[1], int(sys.argv[2])))
