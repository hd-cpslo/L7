import json
import sys

from detector import Detector
from metrics import RollingWindow
from mitigation import Mitigator

REQUIRED_FIELDS = ["timestamp", "client_id", "method", "path"]
STATUS_CODES = {"rate_limited": 429, "blocked": 403}


def find_error(event, previous_timestamp):
    if not isinstance(event, dict):
        return "event is not an object"
    for field in REQUIRED_FIELDS:
        if field not in event:
            return "missing field " + field
    if type(event["timestamp"]) not in (int, float) or event["timestamp"] < 0:
        return "timestamp must be a non-negative number"
    if previous_timestamp is not None and event["timestamp"] < previous_timestamp:
        return "timestamp goes backwards"
    for field in ["client_id", "method", "path"]:
        if type(event[field]) != str or event[field] == "":
            return field + " must be a non-empty string"
    return None


def status_code_for(decision, path):
    if decision in STATUS_CODES:
        return STATUS_CODES[decision]
    return 200 if path == "/" else 404


def run(input_path, config_path, log_path):
    with open(config_path) as config_file:
        config = json.load(config_file)
    with open(input_path) as input_file:
        input_events = json.load(input_file)

    window = RollingWindow(config["window_seconds"])
    detector = Detector(config)
    mitigator = Mitigator(config)
    decision_log = []
    alerts = []
    malformed_events = []
    previous_timestamp = None

    for index, event in enumerate(input_events):
        error = find_error(event, previous_timestamp)
        if error:
            malformed_events.append({"index": index, "error": error, "event": event})
            continue
        now = event["timestamp"]
        client_id = event["client_id"]
        previous_timestamp = now

        window.remove_old(now)
        metrics = window.measure(client_id)
        triggered_rules = []

        global_alert = detector.rule_b(now, metrics)
        if global_alert:
            alerts.append(global_alert)
        if detector.global_alert_active:
            triggered_rules.append("B")

        over_threshold = detector.rule_a(metrics)
        if over_threshold:
            triggered_rules.append("A")
        decision, state, reasons, violation_type = mitigator.decide(now, client_id, over_threshold)
        if violation_type:
            alerts.append({"timestamp": now, "rule": "A", "event": violation_type, "client_id": client_id,
                           "measurement": metrics["client_window_count"],
                           "threshold": config["per_source_threshold"]})

        status_code = status_code_for(decision, event["path"])
        window.add(now, client_id, status_code, decision)

        log_entry = {"index": index, "timestamp": now, "client_id": client_id, "method": event["method"],
                     "path": event["path"], "status_code": status_code, "decision": decision, "state": state,
                     "rules": triggered_rules, "reasons": reasons}
        log_entry.update(metrics)
        decision_log.append(log_entry)

    with open(log_path, "w") as log_file:
        json.dump(decision_log, log_file, indent=1)
    with open(log_path.replace(".json", "_alerts.json"), "w") as alerts_file:
        json.dump(alerts, alerts_file, indent=1)
    with open(log_path.replace(".json", "_malformed.json"), "w") as malformed_file:
        json.dump(malformed_events, malformed_file, indent=1)
    print(input_path, "->", log_path, ":", len(decision_log), "processed,",
          len(malformed_events), "malformed,", len(alerts), "alerts")
    return decision_log, alerts


if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("Necessary arguments: <input.json> <config.json> <log.json>")
        sys.exit(1)
    run(sys.argv[1], sys.argv[2], sys.argv[3])
