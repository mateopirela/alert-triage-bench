# Run it again, step by step

Each step says what it does, which script runs it, and what to expect.

**Contents**

- [Quick start](#quick-start)
- [Step 1: download the alerts](#step-1-download-the-alerts)
- [Step 2: build the test set](#step-2-build-the-test-set)
- [Step 3: rules with no model](#step-3-rules-with-no-model)
- [Step 4: ask a model](#step-4-ask-a-model)
- [Step 5: score](#step-5-score)
- [Step 6: figures](#step-6-figures)
- [Step 7: check](#step-7-check)
- [Add a model](#add-a-model)
- [Your own alerts](#your-own-alerts)
- [Open problems](#open-problems)

## Quick start

Python 3.11 or newer, on macOS or Linux.

```bash
git clone https://github.com/mateopirela/alert-triage-bench.git
cd alert-triage-bench
make setup          # creates .venv and installs the requirements
make reproduce      # steps 3, 5, 6 and 7 from the saved answers: under a minute, no API key
```

The last lines should all read `PASS`. Steps 1 and 2 rebuild the test set from the originals
(`make rebuild`). Step 4 asks the models again and costs money.

## Step 1: download the alerts

`scripts/01_download.py` gets two files from Zenodo (96 MB), compares their MD5 sums with the
published ones and counts the alerts.

Expect: `checksums match; 2,655,821 alerts (expected 2,655,821); 79 attack steps`.

## Step 2: build the test set

`scripts/02_build_test_set.py` brings the three detectors to one format, labels every alert
([how](METHOD.md#labels)), draws the development and test sets ([how](METHOD.md#the-draw)) and writes
the search index. About 90 seconds on 6 cores, 4 GB of memory, 1 GB of disk.

Expect 99 development alerts (32 attacks) and 304 test alerts (101 attacks), and no change in git:

```bash
make rebuild        # steps 1 and 2, then git diff, which should be empty
```

## Step 3: rules with no model

`scripts/03_baselines.py` scores five methods that use no model.

| Method | F1 expected |
|---|---|
| Always say benign | 0.00 |
| Severity level 1 or higher is an attack | 0.16 |
| Rule lookup learned on the development network | 0.40 |
| Best rule lookup possible, fitted on the test answers | 0.00 |
| Seven keywords | 0.57 |

It also runs the rule lookup on all the alerts of the seven networks, where it gets 0.998. That
number is the reason this test set exists.

## Step 4: ask a model

```bash
python scripts/04_run_model.py --model gpt-oss-120b --mode single
python scripts/04_run_model.py --model claude-haiku-5-5 --mode agent
```

`--mode single` is one question per alert. `--mode agent` adds the search tool and needs steps 1 and
2 first. Add `--split dev --limit 20` for a cheap trial. Answers go to `results/answers/`, one line
per alert. A run that stops continues where it was; delete the file to start over.

- Open models run on Amazon Bedrock with your AWS credentials, in `us-west-2` and `us-east-1`.
- Claude uses `ANTHROPIC_API_KEY` or the sign-in of `ant auth login`.

A new run will not give the same answers word for word. Expect the F1 to move by a few hundredths.

## Step 5: score

`scripts/05_score.py` compares the saved answers with the labels and writes `results/summary.json`,
[`results/tables.md`](../results/tables.md) and the table in the README.

## Step 6: figures

`scripts/06_figures.py` draws the three figures in `figures/`.

## Step 7: check

`tests/check_results.py` compares everything with the published numbers in `tests/expected.json`.

## Add a model

1. Add it to `models.json` with its price per million tokens. `backend` is `bedrock`, `anthropic` or
   `openai`; the last one works with any OpenAI-compatible server and takes a `base_url`.
2. Run step 4 in both modes.
3. `make score figures`, then `python tests/check_results.py --accept`.
4. Open a pull request with the answer files. Please do not change the prompts for one model.

## Your own alerts

```bash
python scripts/try_your_alerts.py my_alerts.jsonl --base-url http://localhost:11434/v1 --model qwen3.5:9b
```

Runs the same question on alerts you have already labeled, with a model on your own computer, any
OpenAI-compatible service, or Claude. With a local model nothing leaves your machine. One JSON object
per line:

```json
{"alert": {"rule": "...", "description": "...", "log": "..."}, "label": "attack"}
{"alert": {"rule": "..."}, "label": "benign", "nearby": [{"description": "...", "count": 4}]}
```

`alert` can have any fields. `nearby`, the other alerts around that time, is optional and helps.
[`examples/my_alerts.jsonl`](../examples/my_alerts.jsonl) has six to try with. The result looks like
this:

```
openai.gpt-oss-120b on my_alerts.jsonl: 6 of 6 alerts answered
  F1 1.00 (95% interval 1.00 to 1.00)
  attacks missed 0 of 3, false alarms 0 of 3, no verdict 0
  cost $0.40 per 1,000 alerts
```

Use at least 50 alerts of each kind, or the interval will be too wide to learn anything. Pick alerts
from rules that fire on both attacks and daily work; if a rule always means the same thing, you do not
need a model for it.

## Open problems

- **A security analyst has not reviewed the labels.** The most useful contribution. See
  [METHOD.md](METHOD.md#checking-the-labels).
- **Real alerts.** The companies here are simulated. Results on real ones, even just the numbers, are
  welcome.
- **More models.** Qwen3.5 9B, which did best in the paper that prompted this test, is missing: it was
  not offered by the service used here.
- **Alerts that need history.** Most models miss the CPU spikes and the stopped theft program, even with
  search.
- **Several runs per model**, to know how much the answers move.
