# Lab 7

## Run Command

```bash
uv run src/run_experiments.py 7 # Used Python 3.14 on my computer for the simulation
# 7 can be any seed number, used to create repeatable results
```

## Configurations

[./config](./config) contains configurable settings for request handling, with a default, lenient mode, and strict mode for detection. [./config/traffic_patterns.json](./config/traffic_patterns.json) can be used to change the behavior at which requests are sent.

**Resetting** the data can be done by removing all of the files in the [./results](./results) and [./logs](./logs) directories, although new runs overwrite old data, so it isn't necessary to perform resets after each simulation.

## Data Information

**Label Isolation:** The event processor never reads the label parameter when evaluating a request to make a decision. The labels are only used for comparing the accuracy of the detector.

Results from [./results/experiment_summary.csv](./results/experiment_summary.csv)

| Experiment | Events | Allowed | Rate-Limited | Blocked | Alerted Sources | Detection Time (s) | Legitimate Success Rate | Attack Mitigation Rate |
|---|---|---|---|---|---|---|---|---|
| A: Normal | 210 | 210 | 0 | 0 | 0 | N/A | 1.0 | N/A |
| B: Flash crowd | 312 | 286 | 26 | 0 | 3 | N/A | 0.9167 | N/A |
| C: Mixed attack | 1650 | 345 | 211 | 1094 | 2 | 2.0 | 1.0 | 0.9158 |
| D1: Strict | 1650 | 105 | 0 | 1545 | 4 | 0.667 | 0.3778 | 0.986 |
| D2: Lenient | 1650 | 645 | 511 | 494 | 2 | 4.0 | 1.0 | 0.7053 |

[**Graphs**](./report/graph.pdf)
