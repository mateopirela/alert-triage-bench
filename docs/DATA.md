# Data: where the alerts come from and how to credit them

Everything starts from one public data set, the **AIT Alert Data Set** (AIT-ADS), by Max Landauer,
Florian Skopik and Markus Wurzenberger of the AIT Austrian Institute of Technology:
[zenodo.org/records/8263181](https://zenodo.org/records/8263181), CC BY 4.0.

The authors simulated eight small companies, each with mail, web, file sharing and VPN servers and
staff who read mail and edit files for four to six days. In each one they ran the same kind of
attack: scan the network, break into a WordPress site, crack a password, become root, steal files
through DNS. Three detectors watched the logs: Wazuh, Suricata and AMiner. The result is 2,655,821
alerts and a file, `labels.csv`, with the start and end of each attack step.

## In the repo

| File | What it is | Made by |
|---|---|---|
| `data/bench/dev.jsonl` | 99 alerts from the network `russellmitchell`, used to write the prompts and the simple rules | `scripts/02_build_test_set.py` |
| `data/bench/test.jsonl` | 304 alerts from the other seven networks: 101 attacks, 203 benign | `scripts/02_build_test_set.py` |
| `data/bench/label_check.csv` | 100 test alerts read a second time | by reading, see [METHOD.md](METHOD.md#checking-the-labels) |
| `data/derived/census.csv` | How often each rule fired in each network, by label and by time | `scripts/02_build_test_set.py` |
| `results/answers/` | Every answer of every model: verdict, confidence, reason, tokens, time, searches | `scripts/04_run_model.py` |
| `results/summary.json`, `results/tables.md` | The scores | `scripts/05_score.py` |
| `examples/my_alerts.jsonl` | Six alerts in the format for testing your own | |

Each line of `dev.jsonl` and `test.jsonl` has:

| Field | Meaning | Does a model see it? |
|---|---|---|
| `id`, `network` | Our number and the simulated company | no |
| `label` | `attack` or `benign` | no |
| `reason` | Why it has that label (see [METHOD.md](METHOD.md#labels)) | no |
| `rule` | The detector's rule, also inside `alert` | yes |
| `ref` | File and line in the original data set | no |
| `alert` | Time, detector, rule, description, severity, host, addresses, log line | yes |
| `nearby` | Other alerts in that network, 10 minutes before to 5 minutes after, grouped by rule and host | yes |

## Not in the repo

| File | Size | How to get it |
|---|---|---|
| `data/raw/ait_ads.zip`, `labels.csv` | 96 MB | `python scripts/01_download.py`, which checks the MD5 sums and the number of alerts |
| `data/raw/index.sqlite` | 960 MB | `python scripts/02_build_test_set.py`. Only needed to run models in search mode |

## What was changed

The alerts of the three detectors were brought to one set of fields. Log lines are cut at 1,500
characters in the alert and at 240 in the nearby alerts. The labels are new. Some fields of the
originals that could give the answer away, or say nothing, were left out: AMiner's `TrainingMode`,
Wazuh's running counter `firedtimes`, compliance tags.

## What was left out on purpose

The raw logs behind the alerts are a different data set,
[AIT Log Data Set V2](https://zenodo.org/records/5789064). Its license does not allow commercial
use, so nothing here was made from it. The [code that made the alerts](https://github.com/ait-aecid/alert-data-set)
is GPL-3.0; nothing was copied from it.

## Credit

If you publish something made with these alerts, the authors ask you to cite:

- Landauer, M., Skopik, F., Wurzenberger, M. (2024): *Introducing a New Alert Data Set for
  Multi-Step Attack Analysis.* Proceedings of the 17th Cyber Security Experimentation and Test
  Workshop. [doi:10.1145/3675741.3675748](https://doi.org/10.1145/3675741.3675748)
- Landauer, M., Skopik, F., Frank, M., Hotwagner, W., Wurzenberger, M., Rauber, A. (2023):
  *Maintainable Log Datasets for Evaluation of Intrusion Detection Systems.* IEEE Transactions on
  Dependable and Secure Computing 20(4), 3466-3482.
  [doi:10.1109/TDSC.2022.3201582](https://doi.org/10.1109/TDSC.2022.3201582)
