import asyncio
import json
import uuid

from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed

HEARTBEAT_TIMEOUT = 45  # three missed server pings means the connection is dead, even if TCP hasn't noticed


class ResilientClient:
    def __init__(self, url: str) -> None:
        self.url = url
        self.last_id: str | None = None  # the last message received; the server replays everything after it
        self.outbox: dict[str, str] = {}  # sent but not acknowledged; resent after every reconnect
        self.websocket = None

    async def publish(self, data: str) -> None:
        msg_id = str(uuid.uuid4())
        self.outbox[msg_id] = data
        if self.websocket:
            try:
                await self._send(msg_id, data)
            except ConnectionClosed:
                pass  # It stays in the outbox and goes out on the next connection.

    async def run(self, on_message) -> None:
        # connect() as an async iterator reconnects with exponential backoff and jitter. It retries
        # refused connections, timeouts and 5xx answers, which is what a deploy in progress looks like.
        async for websocket in connect(self.url, open_timeout=10):
            try:
                await websocket.send(json.dumps({"type": "resume", "last_id": self.last_id}))
                self.websocket = websocket
                for msg_id, data in list(self.outbox.items()):
                    await self._send(msg_id, data)
                while True:
                    event = json.loads(await asyncio.wait_for(websocket.recv(), HEARTBEAT_TIMEOUT))
                    if event["type"] == "message":
                        self.last_id = event["id"]
                        await on_message(event["data"])
                    elif event["type"] == "ack":
                        self.outbox.pop(event["msg_id"], None)
            except (ConnectionClosed, TimeoutError) as error:
                # 1012 (service restart) is what the server sends on SIGTERM during a deploy.
                print(f"disconnected ({error!r}), reconnecting")
            finally:
                self.websocket = None
                await websocket.close()

    async def _send(self, msg_id: str, data: str) -> None:
        await self.websocket.send(json.dumps({"type": "publish", "msg_id": msg_id, "data": data}))
