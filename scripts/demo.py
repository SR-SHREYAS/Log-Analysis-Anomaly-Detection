"""Send a small normal-to-anomalous log sequence to the ingestion API."""

import json
import os
import time
import urllib.request


API_URL = os.getenv("INGESTION_URL", "http://localhost:8080/ingest")


def send(level, message):
    key = os.environ.get("INGESTION_API_KEY")
    if not key:
        raise SystemExit("Set INGESTION_API_KEY to an active organization ingestion key.")
    payload = json.dumps(
        {"service": "demo-service", "level": level, "message": message}
    ).encode()
    request = urllib.request.Request(
        API_URL, data=payload, headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        },
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        print(f"{response.status}: {level.upper()} {message}")


def main():
    for level, message in [
        ("info", "Demo health check completed"),
        ("info", "Demo request completed"),
        ("warning", "Demo latency exceeded warning threshold"),
        ("error", "Demo database connection refused anomaly"),
    ]:
        send(level, message)
        time.sleep(0.25)


if __name__ == "__main__":
    main()
