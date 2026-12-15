import csv
import json
import sys

import generate_traffic
import process_events

EXPERIMENTS = [
    ["A: Normal", "normal", "settings.json"],
    ["B: Flash crowd", "burst", "settings.json"],
    ["C: Mixed attack", "mixed_attack", "settings.json"],
    ["D1: Strict", "mixed_attack", "strict.json"],
    ["D2: Lenient", "mixed_attack", "lenient.json"],
]


def is_admitted(log_entry):
    return log_entry["status_code"] in (200, 404)


def ratio(part, whole):
    if whole == 0:
        return "N/A"
    return round(part / whole, 4)


def load_labels(dataset_path):
    with open(dataset_path) as dataset_file:
        return [event.get("label") for event in json.load(dataset_file)]


def evaluate(experiment_name, decision_log, alerts, labels):
    decision_counts = {"allowed": 0, "allowlisted": 0, "rate_limited": 0, "blocked": 0}
    legit_total = legit_admitted = attack_total = attack_denied = 0
    first_attack_time = None
    attack_clients = set()

    for log_entry in decision_log:
        decision_counts[log_entry["decision"]] += 1
        if labels[log_entry["index"]] == "legitimate":
            legit_total += 1
            if is_admitted(log_entry):
                legit_admitted += 1
        else:
            attack_total += 1
            attack_clients.add(log_entry["client_id"])
            if not is_admitted(log_entry):
                attack_denied += 1
            if first_attack_time is None:
                first_attack_time = log_entry["timestamp"]

    detection_time = "N/A"
    if first_attack_time is not None:
        for alert in alerts:
            is_global_raise = alert["rule"] == "B" and alert["event"] == "raised"
            is_attacker_alert = alert.get("client_id") in attack_clients
            if (is_global_raise or is_attacker_alert) and alert["timestamp"] >= first_attack_time:
                detection_time = round(alert["timestamp"] - first_attack_time, 3)
                break

    false_positives = legit_total - legit_admitted
    false_negatives = attack_total - attack_denied
    alerted_sources = {alert["client_id"] for alert in alerts if alert["rule"] == "A"}

    return {
        "experiment": experiment_name,
        "events": len(decision_log),
        "allowed": decision_counts["allowed"] + decision_counts["allowlisted"],
        "rate_limited": decision_counts["rate_limited"],
        "blocked": decision_counts["blocked"],
        "alerted_sources": len(alerted_sources),
        "detection_time_s": detection_time,
        "legit_success_rate": ratio(legit_admitted, legit_total),
        "attack_mitigation_rate": ratio(attack_denied, attack_total),
        "false_positives": false_positives,
        "false_positive_rate": ratio(false_positives, legit_total),
        "false_negatives": false_negatives if attack_total else "N/A",
        "false_negative_rate": ratio(false_negatives, attack_total),
    }


def write_timeseries(csv_path, decision_log, alerts, labels):
    total_seconds = int(decision_log[-1]["timestamp"]) + 1
    rows = [{"second": second, "legitimate": 0, "attack": 0, "admitted": 0, "denied": 0,
             "rule_A_alerts": 0, "rule_B_active": 0} for second in range(total_seconds)]

    for log_entry in decision_log:
        row = rows[int(log_entry["timestamp"])]
        row[labels[log_entry["index"]]] += 1
        if is_admitted(log_entry):
            row["admitted"] += 1
        else:
            row["denied"] += 1
        if "B" in log_entry["rules"]:
            row["rule_B_active"] = 1
    for alert in alerts:
        if alert["rule"] == "A":
            rows[int(alert["timestamp"])]["rule_A_alerts"] += 1

    with open(csv_path, "w", newline="") as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)


seed = int(sys.argv[1]) if len(sys.argv) > 1 else 42
for pattern_name in ["normal", "burst", "mixed_attack"]:
    generate_traffic.generate(pattern_name, seed, "data/" + pattern_name + ".json")

results = []
for experiment_name, dataset_name, config_name in EXPERIMENTS:
    output_name = experiment_name.split(":")[0] + "_" + dataset_name
    dataset_path = "data/" + dataset_name + ".json"
    decision_log, alerts = process_events.run(dataset_path, "config/" + config_name,
                                              "logs/" + output_name + "_decisions.json")
    labels = load_labels(dataset_path)
    results.append(evaluate(experiment_name, decision_log, alerts, labels))
    write_timeseries("results/" + output_name + ".csv", decision_log, alerts, labels)

with open("results/experiment_summary.csv", "w", newline="") as summary_file:
    writer = csv.DictWriter(summary_file, fieldnames=list(results[0].keys()))
    writer.writeheader()
    writer.writerows(results)
    
for result in results:
    print(result)
