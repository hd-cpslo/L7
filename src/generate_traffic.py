import json
import random
import sys
import time


def generate(pattern_name, seed, output_path):
    with open("config/traffic_patterns.json") as patterns_file:
        patterns = json.load(patterns_file)
        
    streams = patterns[pattern_name]
    missing_path_fraction = patterns["missing_path_fraction"]
    rng = random.Random(seed)

    events = []
    for stream in streams:
        seconds_between_requests = 1 / stream["rate"]
        timestamp = stream["start"] + rng.random() * seconds_between_requests

        while timestamp < stream["end"]:
            path = "/missing" if rng.random() < missing_path_fraction else "/"
            events.append({
                "timestamp": round(timestamp, 3),
                "client_id": stream["client_id"],
                "method": "GET",
                "path": path,
                "label": stream["label"],
            })
            timestamp += seconds_between_requests

    events.sort(key=lambda event: (event["timestamp"], event["client_id"]))

    with open(output_path, "w") as output_file:
        json.dump(events, output_file, indent=1)

    start_time = min(stream["start"] for stream in streams)
    end_time = max(stream["end"] for stream in streams)
    duration = end_time - start_time
    events_per_client = {}

    for event in events:
        events_per_client[event["client_id"]] = events_per_client.get(event["client_id"], 0) + 1

    rate_per_client = {client_id: round(count / duration, 2) for client_id, count in events_per_client.items()}

    print(json.dumps({
        "pattern": pattern_name,
        "seed": seed,
        "total_events": len(events),
        "clients": len(events_per_client),
        "duration_seconds": duration,
        "aggregate_rate": round(len(events) / duration, 2),
        "rate_per_client": rate_per_client,
    }))
    return events


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Necessary arguments: {attack_pattern} {output_json_path} {seed}")
        sys.exit(1)

    generate(sys.argv[1], int(sys.argv[3]) if len(sys.argv) >= 4 else time.time(), sys.argv[2])
