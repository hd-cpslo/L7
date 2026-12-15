from collections import deque


class RollingWindow:
    def __init__(self, window_seconds):
        self.window_seconds = window_seconds
        self.events = deque()

    def remove_old(self, now):
        window_start = now - self.window_seconds
        
        while self.events and self.events[0]["timestamp"] <= window_start:
            self.events.popleft()

    def measure(self, client_id):
        client_count = 1
        unique_clients = {client_id}
        error_count = 0
        rate_limited_count = 0
        blocked_count = 0

        for event in self.events:
            unique_clients.add(event["client_id"])
            if event["client_id"] == client_id:
                client_count += 1

            if 400 <= event["status_code"] < 500:
                error_count += 1

            if event["decision"] == "rate_limited":
                rate_limited_count += 1

            if event["decision"] == "blocked":
                blocked_count += 1

        window_total = len(self.events) + 1
        error_rate = round(error_count / len(self.events), 3) if self.events else 0

        return {
            "client_window_count": client_count,
            "window_total": window_total,
            "aggregate_rate": window_total / self.window_seconds,
            "unique_sources": len(unique_clients),
            "error_rate": error_rate,
            "window_rate_limited": rate_limited_count,
            "window_blocked": blocked_count,
        }

    def add(self, timestamp, client_id, status_code, decision):
        self.events.append({"timestamp": timestamp, "client_id": client_id, "status_code": status_code, "decision": decision})
