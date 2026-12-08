"""Publish and subscribe through a deployed app for a while, then report whether every message arrived once.

Run it, then deploy the environment (or scale it down) while it runs:

    uv run python check.py wss://your-app.laravel.cloud/ws --seconds 300
"""

import argparse
import asyncio
import time

from client import ResilientClient


async def main(url: str, seconds: int) -> None:
    run = f"check-{int(time.time())}"
    subscriber, publisher = ResilientClient(url), ResilientClient(url)
    received: list[int] = []

    async def on_message(data: str) -> None:
        prefix, _, number = data.rpartition(" ")
        if prefix == run:
            received.append(int(number))

    tasks = [asyncio.create_task(subscriber.run(on_message)), asyncio.create_task(publisher.run(lambda _: asyncio.sleep(0)))]
    while not (subscriber.websocket and publisher.websocket):
        await asyncio.sleep(0.1)

    sent = 0
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        await publisher.publish(f"{run} {sent}")
        sent += 1
        if sent % 50 == 0:
            print(f"{seconds - int(deadline - time.monotonic())}s: sent {sent}, received {len(received)}, "
                  f"unacked {len(publisher.outbox)}", flush=True)
        await asyncio.sleep(0.2)

    drain = time.monotonic() + 120
    while (len(received) < sent or publisher.outbox) and time.monotonic() < drain:
        await asyncio.sleep(0.5)
    for task in tasks:
        task.cancel()

    missing = sorted(set(range(sent)) - set(received))
    duplicates = len(received) - len(set(received))
    ok = received == list(range(sent)) and not publisher.outbox
    print(f"sent {sent}, received {len(received)}, missing {len(missing)}, duplicates {duplicates}, "
          f"unacked {len(publisher.outbox)}, in order and exactly once: {ok}")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("url")
    parser.add_argument("--seconds", type=int, default=120)
    args = parser.parse_args()
    asyncio.run(main(args.url, args.seconds))
