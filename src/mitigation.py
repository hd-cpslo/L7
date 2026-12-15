BLOCK_EXPIRED = "block_expired"
BECAME_SUSPICIOUS = "became_suspicious"
BECAME_BLOCKED = "became_blocked"
RECOVERED_TO_NORMAL = "recovered_to_normal"

NEW_EPISODE = "new_episode"
REPEAT_OFFENSE = "repeat_offense"


class Mitigator:
    def __init__(self, config):
        self.allowlist = config["allowlist"]
        self.rate_limit_per_second = config["rate_limit_per_second"]
        self.block_cooldown_seconds = config["block_cooldown_seconds"]
        self.violations_before_block = config["violations_before_block"]
        self.repeat_offense_interval = config["repeat_offense_interval_seconds"]
        self.recovery_seconds = config["recovery_seconds"]
        self.clients = {}

    def get_client(self, client_id):
        if client_id not in self.clients:
            self.clients[client_id] = {
                "state": "allowlisted" if client_id in self.allowlist else "normal",
                "violation_count": 0,
                "in_violation_episode": False,
                "last_violation_time": None,
                "last_over_threshold_time": None,
                "blocked_until": None,
                "recent_admitted_times": [],
            }

        return self.clients[client_id]

    def decide(self, now, client_id, over_threshold):
        client = self.get_client(client_id)
        reasons = []
        violation_type = None

        if client["state"] == "allowlisted":
            return "allowlisted", client["state"], reasons, violation_type

        if client["state"] == "blocked" and now >= client["blocked_until"]:
            client["state"] = "suspicious"
            client["recent_admitted_times"] = []
            client["last_over_threshold_time"] = now
            reasons.append({"type": BLOCK_EXPIRED, "new_state": "suspicious"})

        if over_threshold:
            client["last_over_threshold_time"] = now

            if not client["in_violation_episode"]:
                violation_type = NEW_EPISODE
            elif now - client["last_violation_time"] >= self.repeat_offense_interval:
                violation_type = REPEAT_OFFENSE

            client["in_violation_episode"] = True

            if client["state"] == "blocked":
                violation_type = None

            if violation_type is not None:
                client["violation_count"] += 1
                client["last_violation_time"] = now

                if client["state"] == "normal":
                    client["state"] = "suspicious"
                    reasons.append({"type": BECAME_SUSPICIOUS, "violation_count": client["violation_count"]})

                if client["violation_count"] >= self.violations_before_block:
                    client["state"] = "blocked"
                    client["blocked_until"] = now + self.block_cooldown_seconds
                    reasons.append({"type": BECAME_BLOCKED, "violation_count": client["violation_count"],
                                    "blocked_until": round(client["blocked_until"], 3)})
        else:
            client["in_violation_episode"] = False
            quiet_time = now - client["last_over_threshold_time"] if client["last_over_threshold_time"] is not None else 0

            if client["state"] == "suspicious" and quiet_time >= self.recovery_seconds:
                client["state"] = "normal"
                client["violation_count"] = 0
                reasons.append({"type": RECOVERED_TO_NORMAL, "quiet_seconds": round(quiet_time, 3)})

        if client["state"] == "normal":
            return "allowed", client["state"], reasons, violation_type
        if client["state"] == "blocked":
            return "blocked", client["state"], reasons, violation_type

        one_second_ago = now - 1
        client["recent_admitted_times"] = [t for t in client["recent_admitted_times"] if t > one_second_ago]

        if len(client["recent_admitted_times"]) < self.rate_limit_per_second:
            client["recent_admitted_times"].append(now)
            return "allowed", client["state"], reasons, violation_type
        
        return "rate_limited", client["state"], reasons, violation_type
