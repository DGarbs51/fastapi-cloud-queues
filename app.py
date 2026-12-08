"""A FastAPI WebSocket that survives deploys, scale-downs and network drops on Laravel Cloud.

Messages live in a Redis stream, not in process memory, so a client that reconnects to another instance
after a deploy resumes from the last message it saw. See README.md for the protocol.
"""

import asyncio
import os
import socket
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from redis.asyncio import Redis

STREAM = "ws:messages"
HEARTBEAT_SECONDS = 15  # well under the idle timeouts of the proxies between the browser and the app
# redis-py's default 5s socket timeout would cut off the blocking XREAD below, so allow the block plus slack.
redis = Redis.from_url(os.environ.get("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True,
                       socket_timeout=HEARTBEAT_SECONDS + 10)
INSTANCE = socket.gethostname()  # the pod name on Cloud, so the page can show which instance it reached

app = FastAPI()


@app.get("/")
async def index() -> FileResponse:
    return FileResponse(Path(__file__).with_name("index.html"))


@app.get("/up")
async def up() -> dict:
    return {"ok": True, "instance": INSTANCE}


@app.post("/api/publish")
async def publish(count: int = 5) -> dict:
    """Publish messages over HTTP, so the page can add messages while its own WebSocket is down."""
    for i in range(min(count, 20)):
        await redis.xadd(STREAM, {"data": f"published over HTTP by {INSTANCE} ({i + 1}/{count})", "msg_id": ""},
                         maxlen=10_000, approximate=True)
    return {"published": min(count, 20)}


@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket) -> None:
    await websocket.accept()
    connection = {"silent": False}
    try:
        # The client's first message says where it left off: {"type": "resume", "last_id": "..." | null}.
        hello = await asyncio.wait_for(websocket.receive_json(), timeout=10)
        last_id = hello.get("last_id") or await latest_id()
        await websocket.send_json({"type": "welcome", "instance": INSTANCE, "resumed_after": last_id})
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(send_messages(websocket, last_id, connection))
            tasks.create_task(receive_messages(websocket, connection))
    except* (WebSocketDisconnect, asyncio.TimeoutError):
        pass  # The client left, the handshake stalled, or the server is shutting down. The client reconnects.


async def latest_id() -> str:
    newest = await redis.xrevrange(STREAM, count=1)
    return newest[0][0] if newest else "0-0"


async def send_messages(websocket: WebSocket, last_id: str, connection: dict) -> None:
    """Send everything after last_id, then new messages as they arrive. Send a ping when it's quiet."""
    while True:
        result = await redis.xread({STREAM: last_id}, block=HEARTBEAT_SECONDS * 1000, count=100)
        if connection["silent"]:
            continue  # Simulated dead connection: the socket stays open but nothing reaches the client.
        if not result:
            await websocket.send_json({"type": "ping"})
            continue
        for message_id, fields in result[0][1]:
            await websocket.send_json({"type": "message", "id": message_id, **fields})
            last_id = message_id


async def receive_messages(websocket: WebSocket, connection: dict) -> None:
    while True:
        event = await websocket.receive_json()
        if event.get("type") == "publish":
            # Clients resend unacknowledged messages after reconnecting, so store each msg_id once.
            if await redis.set(f"ws:seen:{event['msg_id']}", 1, nx=True, ex=3600):
                await redis.xadd(STREAM, {"data": event["data"], "msg_id": event["msg_id"]},
                                 maxlen=10_000, approximate=True)
            if not connection["silent"]:
                await websocket.send_json({"type": "ack", "msg_id": event["msg_id"]})
        elif event.get("type") == "simulate" and event.get("scenario") == "restart":
            # What uvicorn does to every open WebSocket when Cloud sends SIGTERM during a deploy.
            await websocket.close(code=1012, reason="simulated restart")
            raise WebSocketDisconnect(1012)
        elif event.get("type") == "simulate" and event.get("scenario") == "silent":
            connection["silent"] = True
