GLOBAL_ALERT_RAISED = "raised"
GLOBAL_ALERT_CLEARED = "cleared"


class Detector:
    def __init__(self, config):
        self.per_source_threshold = config["per_source_threshold"]
        self.global_threshold = config["global_threshold"]
        self.global_alert_active = False

    def rule_a(self, metrics):
        return metrics["client_window_count"] > self.per_source_threshold

    def rule_b(self, now, metrics):
        over_threshold = metrics["window_total"] > self.global_threshold
        alert = None
        if over_threshold != self.global_alert_active:
            alert = {"timestamp": now, "rule": "B",
                     "event": GLOBAL_ALERT_RAISED if over_threshold else GLOBAL_ALERT_CLEARED,
                     "measurement": metrics["window_total"], "threshold": self.global_threshold}
        self.global_alert_active = over_threshold
        return alert
