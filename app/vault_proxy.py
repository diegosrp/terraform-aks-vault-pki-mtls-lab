import asyncio
import os
from urllib.parse import urlsplit


async def forward(reader, writer):
    """Relay bytes unchanged in one direction, closing the destination on EOF."""
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


async def handle_client(reader, writer):
    """Connect to private Vault and relay both directions without terminating TLS."""
    address = urlsplit(os.environ["VAULT_ADDRESS"])
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(
            address.hostname, address.port
        )
    except OSError as error:
        print(f"Vault connection failed: {error}", flush=True)
        writer.close()
        await writer.wait_closed()
        return

    await asyncio.gather(
        forward(reader, upstream_writer),
        forward(upstream_reader, writer),
    )


async def main():
    """Listen inside the proxy pod for kubectl port-forward connections."""
    server = await asyncio.start_server(handle_client, "0.0.0.0", 8200)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
