# WebSocket resilience on Laravel Cloud

A FastAPI WebSocket that keeps working through everything Laravel Cloud does to a long-lived connection:
deploys, scale-downs, a reconnect that lands on another instance, and network paths that die silently. Open
the page and use its buttons to cause each interruption and watch the client recover without losing or
duplicating a message.

This branch is a standalone app. It shares nothing with `main`.

## How it survives each interruption

| Interruption | What happens | How the app handles it |
|---|---|---|
| Deploy or scale-down | New connections go to the new instance. Open WebSockets stay on the old one for about a minute (30s drain, then the shutdown), then drop without a close frame (1006). Uvicorn's 1012 close on `SIGTERM` didn't reach clients in testing | The client reconnects on any close, with exponential backoff and full jitter, so clients cut off together don't all reconnect at once |
| Reconnect reaches another instance | The new instance has none of the old one's memory | Messages live in a Redis stream. The client sends the last stream id it saw and the server replays everything after it |
| Message in flight during a drop | The client can't tell whether the server stored it | The client keeps every message until the server acknowledges it and resends the rest after reconnecting. The server stores each `msg_id` once |
| Connection dies without closing | TCP can take minutes to notice | The server sends a ping after 15s of quiet. The client gives up after 45s without any message and reconnects |

## Scenarios on the page

- **Simulate deploy**: the server closes the socket with 1012, uvicorn's close on `SIGTERM`. A real deploy ends with 1006 instead (see above); the client recovers the same way.
- **Drop connection**: the browser closes the socket itself.
- **Go silent**: the server keeps the socket open but stops sending, and stops acknowledging. The page reconnects after 45s and resends the unacknowledged messages; the server drops the copies.
- **Offline for 10s**: 5 messages are published over HTTP and you send 3 while disconnected. On reconnect the 5 replay and the 3 go out.
- **Burst + deploy**: 20 messages with a simulated deploy after the 5th.

The stat cards count duplicates and messages that were acknowledged but never came back. Both should stay at 0.

To test a real deploy, keep the page open (or run `check.py`) and redeploy the environment. The instance name in
the header changes when the client reaches the new instance.

## Protocol

Client to server, as JSON text frames on `/ws`:

- `{"type": "resume", "last_id": "<stream id>" | null}`, first, on every connection
- `{"type": "publish", "msg_id": "<uuid>", "data": "<text>"}`
- `{"type": "simulate", "scenario": "restart" | "silent"}`, demo only

Server to client:

- `{"type": "welcome", "instance": "<pod>", "resumed_after": "<stream id>"}`
- `{"type": "message", "id": "<stream id>", "msg_id": "<uuid or empty>", "data": "<text>"}`
- `{"type": "ack", "msg_id": "<uuid>"}`
- `{"type": "ping"}`

## Cloud settings

- Attach a Valkey cache. Cloud sets `REDIS_URL`.
- Start command, with a shutdown deadline under the environment's graceful shutdown timeout (30s by default):

  ```sh
  uvicorn app:app --host :: --port $PORT --timeout-graceful-shutdown 20
  ```

## Run locally

```sh
REDIS_URL=redis://localhost:6379/0 uv run uvicorn app:app --port 8000
```

`client.py` is the same client logic in Python. `check.py` publishes and subscribes through a deployed app and
reports whether every message arrived once and in order; deploy the environment while it runs:

```sh
uv run python check.py wss://your-app.laravel.cloud/ws --seconds 300
```
