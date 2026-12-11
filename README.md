# Can a model tell a real attack from a false alarm?

Security teams get thousands of alerts a day and most are false alarms. Several companies now sell AI
that reads them first. This repository measures how well different models do that job, and what each
alert costs.

In October 2026 a paper ([arXiv:2610.10608](https://arxiv.org/abs/2610.10608)) reported that a small open
model, Qwen3.5 9B, reached an F1 of 0.95 at this when it followed a strict investigation procedure. I
found no code or test set linked from it, and the only closed model in it was GPT-4.1. So here is a
test with everything published: 304 alerts with their labels, the instructions, and every answer from
nine models.

**Start here:**

| I want to… | Read |
|---|---|
| see what was found | [Results](#results) below |
| know how far to trust it | [Limits](#limits) below |
| run it on my own alerts | [Your own alerts](#your-own-alerts): one command, works with a model on your own computer |
| re-run it myself | [docs/REPLICATION.md](docs/REPLICATION.md): each step, its script and the numbers to expect |
| know how the labels and scores were made | [docs/METHOD.md](docs/METHOD.md) |
| know where the data comes from | [docs/DATA.md](docs/DATA.md) |
| review the labels as a security analyst | [docs/REVIEW.md](docs/REVIEW.md): 20 alerts, no answers shown |
| read it in Spanish | [docs/handoff_es.md](docs/handoff_es.md) |

## Results

F1 is one number for both kinds of error: 1.0 is perfect, and calling everything harmless gives 0. In
brackets, the 95% interval. "One question" shows the model the alert and the other alerts around that
time. "Search first" also lets it look through four to six days of alerts before it decides.

<!-- results table, written by scripts/05_score.py -->
| Model | Open weights | F1, one question | Attacks missed | False alarms | Cost per 1,000 alerts | F1 if it can search first | Cost with search |
|---|---|---|---|---|---|---|---|
| Claude Opus 5.5 | no | **0.94** (0.90 to 0.97) | 11% | <1% | $20.92 | 0.97 | $47.57 |
| Claude Sonnet 5.5 | no | **0.92** (0.88 to 0.96) | 8% | 4% | $9.46 | 0.92 | $14.91 |
| Claude Haiku 5.5 | no | **0.87** (0.83 to 0.91) | 9% | 9% | $0.63 | 0.85 | $1.51 |
| gpt-oss-120b | yes, 117B | **0.82** (0.77 to 0.87) | 13% | 13% | $0.65 | 0.86 | $1.84 |
| DeepSeek V3.2 | yes, 685B | **0.81** (0.76 to 0.87) | 13% | 13% | $2.08 | 0.85 | $37.80 |
| gpt-oss-20b | yes, 21B | **0.71** (0.65 to 0.77) | 17% | 25% | $0.36 | 0.74 | $0.51 |
| Qwen3 32B | yes, 33B | **0.67** (0.62 to 0.73) | 15% | 33% | $0.62 | 0.67 | $1.41 |
| Ministral 3 8B | yes, 8B | **0.61** (0.56 to 0.66) | 17% | 45% | $0.64 | 0.62 | $2.50 |
| Nemotron Nano 9B v2 | yes, 9B | **0.61** (0.56 to 0.65) | 15% | 47% | $0.37 | 0.61 | $0.61 |
| *No model: seven keywords* | | 0.57 | 60% | 0% | | | |
| *No model: rule number lookup* | | 0.40 | 66% | 18% | | | |
<!-- end of results table -->

![F1 and cost of each model](figures/scores.png)

What the numbers say:

- **Finding the attack is the easy part.** Every model, down to 8 billion parameters, recognized nearly
  all of the scans, the commands sent by the attacker and the stolen files. What separates the models is
  false alarms: from 1 in 203 ordinary alerts (Opus 5.5) to almost half of them (the two smallest).
- **The small open models did not match the expensive ones here.** The models of 8B to 33B got 0.61 to
  0.71. That does not refute the paper: there, the model followed a longer procedure with three roles,
  and the model that did best in it is not in this test.
- **The cheapest closed model costs the same as the open ones.** Claude Haiku 5.5 and gpt-oss-120b cost
  about $0.64 per 1,000 alerts and got 0.87 and 0.82. With 304 alerts that gap is at the edge of what can
  be measured (p = 0.05). Opus 5.5 costs 33 times as much as Haiku 5.5.
- **Opus 5.5 refused 4 of the 304 alerts** in the one-question mode, because its safety filter declined to
  discuss them. They count as wrong. Without them its F1 is 0.96. It refused none in search mode.
- **Letting a model search first helped less than I expected.** Opus 5.5 went from 0.94 to 0.97, mostly
  because it stopped refusing, at twice the price. gpt-oss-120b went from 0.82 to 0.86 (p = 0.05). For the
  other seven the difference could be chance. DeepSeek V3.2 searched six times per alert, and its cost went
  up 18 times.

![Attacks missed and false alarms, with and without search](figures/one_question_or_search.png)

![Share of alerts judged right, by kind of alert](figures/by_kind.png)

All the tables, with scores by network and by kind of alert, are in [results/tables.md](results/tables.md).

## Two things the data taught first

**A rule number can fake a good result.** Every alert says which rule fired. Learn on one company which
rules mean trouble, apply that list to the other seven, and you get an F1 of **0.998 on 2.6 million
alerts with no model**. Most of the attack alerts in this public data set come from rules that fire
during the scans and almost never otherwise. The 304 alerts here come from rules that fire on both
attacks and daily work, and on them the same list gets 0.40.

**The published attack times are not labels.** The data set gives the start and end of each attack step.
The attacker was also stealing files through DNS for days, and 203 of the 204 alerts that show it fall
outside all of those times. Anyone using the times as labels counts them as harmless. The labels here
use what each alert says ([how](docs/METHOD.md#labels)).

## Limits

- **The companies are simulated, and all were attacked with the same script.** A model that does well
  here has seen one attacker. Nothing here says how it does on your alerts.
- **The labels were written by an AI, and no security analyst has reviewed them.** Claude Opus 5.5
  wrote the labeling rules and this code, and it is also one of the models tested. 100 labels were read a
  second time and all matched, but the same AI did both, so that is a check for slips and not an
  independent review. [docs/REVIEW.md](docs/REVIEW.md) is there for a person to do one.
- **Some models noticed the simulation.** The simulated staff browse with "HeadlessChrome". Claude Opus
  5.5 wrote in 27 of its 304 one-question reasons that the traffic looked simulated, Sonnet 5.5 in 11. No
  real company offers that hint. Leaving out the ordinary alerts with that browser does not change the
  order of the models in the one-question mode ([table](results/tables.md#f1-when-the-two-known-weak-spots-are-left-out)).
- **A third of these alerts are attacks.** In a real queue it is far less. With 1 attack in 100 alerts,
  even a model with 4% false alarms would be wrong in about 4 of every 5 alerts it flags.
- **13 of the 101 attacks say almost nothing by themselves.** Most runs find 2 or fewer of them, and
  the best finds 7.
- **The alerts have been public since 2023**, so a model may have seen them in training.
- **One run per model**, with one set of instructions for all. A model could do better with
  instructions written for it.
- **Qwen3.5 9B is missing.** The service used for the open models did not offer it.

## Your own alerts

Take alerts you have already judged, write one per line in a JSONL file, and run:

```bash
python scripts/try_your_alerts.py my_alerts.jsonl --base-url http://localhost:11434/v1 --model qwen3.5:9b
```

`--base-url` can be any OpenAI-compatible server (Ollama, vLLM, llama.cpp or a paid service), and
`--claude claude-haiku-5-5` uses Claude. With a model on your own computer, your alerts stay there. The
format is in [docs/REPLICATION.md](docs/REPLICATION.md#your-own-alerts), and
[examples/my_alerts.jsonl](examples/my_alerts.jsonl) has six to try.

## Re-run it

Python 3.11 or newer, on macOS or Linux.

```bash
git clone https://github.com/mateopirela/alert-triage-bench.git
cd alert-triage-bench
make setup          # virtual environment with the requirements
make reproduce      # every table and figure from the saved answers, under a minute, no API key
```

The last step prints a list of checks; all should read `PASS`. `make rebuild` downloads the original
alerts (96 MB) and builds the test set again. Asking the models again costs money:
[step 4](docs/REPLICATION.md#step-4-ask-a-model).

## Related work

- [Tsegai et al. 2026](https://arxiv.org/abs/2610.10608), the paper above. It uses the same source of
  alerts, with agents that investigate in a live system, mostly in one of the eight networks.
- [SecAlertBench](https://github.com/Dxsssu/SecAlertBench): 8,322 alerts from three real companies and 16
  models.
- [Simbian-1 Forester](https://simbian.ai/research/forester), December 2026: a 27B open model trained
  with reinforcement learning to hunt for attacks in raw logs. Their benchmark asks how much of an attack
  a model finds with no alert to start from. This one asks for a decision on a single alert.
- [Eilertsen et al. 2026](https://arxiv.org/abs/2604.25846): an LLM workflow that investigates alerts with
  fixed queries.

## Repository layout

```
README.md                  this page
.github/workflows/         GitHub Actions: runs `make reproduce` on every change to main
LICENSE                    MIT for code; CC BY 4.0 for text and results; the alerts keep their own credit
CITATION.cff               how to cite this work
Makefile                   make setup | reproduce | check | test | rebuild
models.json                the models, where they run and their prices

docs/
  REPLICATION.md           step by step, with expected results
  METHOD.md                labels, draw, prompts, scores, limits
  DATA.md                  where the alerts come from and how to credit them
  REVIEW.md                20 alerts without answers, for a person to judge
  handoff_es.md            project summary, in Spanish

src/alertbench/
  normalize.py             three detectors to one format
  labels.py                attack, benign or unclear
  context.py               what a model sees; the search tool
  prompts.py               the instructions
  models.py                Claude, Amazon Bedrock, OpenAI-compatible servers
  run.py                   asks and saves the answers
  score.py                 F1, intervals, cost

scripts/                   one script per step, in order:
  01_download.py             the original alerts, with checksums
  02_build_test_set.py       label, draw, index
  03_baselines.py            rules with no model
  04_run_model.py            ask one model (costs money)
  05_score.py                scores and tables
  06_figures.py              figures
  try_your_alerts.py         the same test on your own alerts
  make_review_sheet.py       docs/REVIEW.md
  search_server.py           serves the search tool from another machine

tests/                     unit tests, and check_results.py against the published numbers
data/bench/                the alerts and their labels
data/derived/              how often each rule fired
results/                   every answer of every model, scores, tables
figures/                   charts
```

## Contributing

Issues and pull requests are welcome, especially on the
[open problems](docs/REPLICATION.md#open-problems): a review of the labels by a security analyst, results
on real alerts, more models. Please run `make reproduce` before a pull request that changes results.

## License and citation

Code: MIT. Text, figures and results: CC BY 4.0. The alerts are excerpts from the
[AIT Alert Data Set](https://zenodo.org/records/8263181) by Landauer, Skopik and Wurzenberger (CC BY 4.0);
cite them too ([how](docs/DATA.md#credit)). To cite this repository use [CITATION.cff](CITATION.cff).
