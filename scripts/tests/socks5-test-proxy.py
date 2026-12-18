#!/usr/bin/env python3
"""CI-only SOCKS5 CONNECT relay for SmartDNS DoT tests.

IPv4, IPv6, and IDNA domain destinations on TCP/443 and TCP/853 are permitted. Domain
names are resolved by the CI host when opening the upstream connection. This lets the
container exercise HTTPS startup probes and real DoT tunnels through an explicit Mihomo
proxy route, without real proxy credentials or a DIRECT exception.
"""
import argparse
import asyncio
import ipaddress
import logging
import struct


async def reply(writer, code):
    writer.write(b"\x05" + bytes([code]) + b"\x00\x01\x00\x00\x00\x00\x00\x00")
    await writer.drain()


def decode_destination(address_type, raw):
    if address_type == 1:
        return str(ipaddress.IPv4Address(raw))
    if address_type == 4:
        return str(ipaddress.IPv6Address(raw))
    if address_type == 3:
        if not raw:
            raise ValueError("empty SOCKS5 domain name")
        return raw.decode("ascii")
    raise ValueError(f"unsupported SOCKS5 address type: {address_type}")


async def read_destination(reader, address_type):
    if address_type == 1:
        raw = await reader.readexactly(4)
    elif address_type == 4:
        raw = await reader.readexactly(16)
    elif address_type == 3:
        length = (await reader.readexactly(1))[0]
        if length == 0:
            raise ValueError("empty SOCKS5 domain name")
        raw = await reader.readexactly(length)
    else:
        raise ValueError(f"unsupported SOCKS5 address type: {address_type}")
    return decode_destination(address_type, raw)


async def handle(reader, writer):
    upstream_writer = None
    try:
        version, method_count = await reader.readexactly(2)
        if version != 5:
            return
        methods = await reader.readexactly(method_count)
        if 0 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x00")
        await writer.drain()
        version, command, _reserved, address_type = await reader.readexactly(4)
        if version != 5 or command != 1:
            await reply(writer, 7)
            return
        try:
            host = await read_destination(reader, address_type)
        except (ValueError, UnicodeError):
            await reply(writer, 8)
            return
        port = struct.unpack("!H", await reader.readexactly(2))[0]
        if port not in (443, 853):
            await reply(writer, 2)
            return
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=8
            )
        except (OSError, asyncio.TimeoutError):
            await reply(writer, 5)
            return
        await reply(writer, 0)

        async def relay(source, destination):
            try:
                while True:
                    chunk = await source.read(65536)
                    if not chunk:
                        break
                    destination.write(chunk)
                    await destination.drain()
            finally:
                destination.close()

        await asyncio.gather(
            relay(reader, upstream_writer),
            relay(upstream_reader, writer),
            return_exceptions=True,
        )
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        if upstream_writer is not None:
            upstream_writer.close()
        writer.close()
        try:
            await writer.wait_closed()
        except ConnectionError:
            pass


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="0.0.0.0:1080")
    args = parser.parse_args()
    host, port_text = args.listen.rsplit(":", 1)
    server = await asyncio.start_server(handle, host, int(port_text))
    logging.info("CI SOCKS5 TCP/443+853 relay listening on %s:%s", host, port_text)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
