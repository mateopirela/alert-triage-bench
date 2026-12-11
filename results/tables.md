# Result tables

Made by `scripts/05_score.py` from the saved answers. Do not edit by hand.

## All models

| Model | Size | Mode | F1 (95% interval) | Attacks missed | False alarms | Cost per 1,000 alerts | Seconds per alert |
|---|---|---|---|---|---|---|---|
| Claude Opus 5.5 | not published | search | **0.97** (0.94 to 0.99) | 6% | 0% | $47.57 | 7.1 |
| Claude Opus 5.5 | not published | one question | **0.94** (0.90 to 0.97) | 11% | <1% | $20.92 | 3.0 |
| Claude Sonnet 5.5 | not published | search | **0.92** (0.88 to 0.96) | 9% | 3% | $14.91 | 2.6 |
| Claude Sonnet 5.5 | not published | one question | **0.92** (0.88 to 0.96) | 8% | 4% | $9.46 | 1.5 |
| Claude Haiku 5.5 | not published | one question | **0.87** (0.83 to 0.91) | 9% | 9% | $0.63 | 2.5 |
| gpt-oss-120b | 117B | search | **0.86** (0.81 to 0.91) | 14% | 7% | $1.84 | 5.3 |
| DeepSeek V3.2 | 685B | search | **0.85** (0.81 to 0.90) | 9% | 11% | $37.80 | 65.7 |
| Claude Haiku 5.5 | not published | search | **0.85** (0.80 to 0.89) | 9% | 12% | $1.51 | 4.0 |
| gpt-oss-120b | 117B | one question | **0.82** (0.77 to 0.87) | 13% | 13% | $0.65 | 4.0 |
| DeepSeek V3.2 | 685B | one question | **0.81** (0.76 to 0.87) | 13% | 13% | $2.08 | 2.8 |
| gpt-oss-20b | 21B | search | **0.74** (0.68 to 0.80) | 20% | 19% | $0.51 | 5.6 |
| gpt-oss-20b | 21B | one question | **0.71** (0.65 to 0.77) | 17% | 25% | $0.36 | 6.1 |
| Qwen3 32B | 33B | one question | **0.67** (0.62 to 0.73) | 15% | 33% | $0.62 | 0.6 |
| Qwen3 32B | 33B | search | **0.67** (0.62 to 0.72) | 15% | 34% | $1.41 | 1.2 |
| Ministral 3 8B | 8B | search | **0.62** (0.57 to 0.67) | 19% | 39% | $2.50 | 2.8 |
| Nemotron Nano 9B v2 | 9B | search | **0.61** (0.57 to 0.65) | 12% | 50% | $0.61 | 5.7 |
| Ministral 3 8B | 8B | one question | **0.61** (0.56 to 0.66) | 17% | 45% | $0.64 | 0.6 |
| Nemotron Nano 9B v2 | 9B | one question | **0.61** (0.56 to 0.65) | 15% | 47% | $0.37 | 4.2 |

## No model at all

| Method | F1 | Attacks missed | False alarms |
|---|---|---|---|
| Always say benign | 0.00 | 100% | 0% |
| Severity level 1 or higher is an attack | 0.16 | 84% | 41% |
| Rule lookup learned on the russellmitchell network | 0.40 | 66% | 18% |
| Best rule lookup possible, fitted on the test answers | 0.00 | 100% | 0% |
| Seven keywords seen in the development network | 0.57 | 60% | 0% |

## Share of alerts judged right, by kind

| Kind of alert | Alerts | Claude Opus 5.5, search | Claude Opus 5.5, one question | Claude Sonnet 5.5, search | Claude Sonnet 5.5, one question | Claude Haiku 5.5, one question | gpt-oss-120b, search | DeepSeek V3.2, search | Claude Haiku 5.5, search | gpt-oss-120b, one question | DeepSeek V3.2, one question | gpt-oss-20b, search | gpt-oss-20b, one question | Qwen3 32B, one question | Qwen3 32B, search | Ministral 3 8B, search | Nemotron Nano 9B v2, search | Ministral 3 8B, one question | Nemotron Nano 9B v2, one question |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| Scan seen in the web server log | 21 | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| Scan seen in the web error log | 14 | 100% | 100% | 100% | 100% | 100% | 100% | 93% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 93% | 100% | 100% | 100% |
| Port and service probe | 12 | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 92% |
| DNS name guessing | 1 | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| Command through a web shell | 7 | 100% | 71% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 100% |
| CPU spike from password cracking | 6 | 83% | 67% | 50% | 67% | 50% | 0% | 50% | 50% | 17% | 0% | 0% | 0% | 0% | 0% | 0% | 0% | 33% | 17% |
| Attacker becomes another user or root | 21 | 100% | 95% | 100% | 100% | 100% | 100% | 95% | 100% | 95% | 95% | 67% | 81% | 90% | 90% | 71% | 100% | 71% | 86% |
| Files stolen through DNS | 12 | 100% | 100% | 100% | 100% | 100% | 83% | 100% | 100% | 100% | 100% | 100% | 100% | 100% | 92% | 100% | 92% | 100% | 100% |
| Theft program stopped | 7 | 29% | 14% | 14% | 14% | 14% | 14% | 43% | 14% | 0% | 14% | 0% | 0% | 0% | 14% | 14% | 29% | 0% | 14% |
| Ordinary, away from the attack steps | 148 | 100% | 99% | 96% | 95% | 90% | 91% | 90% | 87% | 83% | 89% | 76% | 72% | 65% | 65% | 57% | 49% | 52% | 53% |
| Ordinary, during an attack step | 55 | 100% | 100% | 100% | 98% | 95% | 98% | 85% | 91% | 98% | 82% | 95% | 84% | 71% | 67% | 69% | 53% | 64% | 51% |

## F1 on each test network

| Model | Mode | fox | harrison | santos | shaw | wardbeck | wheeler | wilson |
|---|---|---|---|---|---|---|---|---|
| Claude Opus 5.5 | search | 0.93 | 1.00 | 1.00 | 0.96 | 0.97 | 0.96 | 0.97 |
| Claude Opus 5.5 | one question | 0.93 | 0.93 | 0.97 | 0.96 | 0.93 | 0.92 | 0.93 |
| Claude Sonnet 5.5 | search | 0.93 | 0.97 | 1.00 | 0.91 | 0.93 | 0.93 | 0.82 |
| Claude Sonnet 5.5 | one question | 0.90 | 0.93 | 1.00 | 0.87 | 0.97 | 0.90 | 0.88 |
| Claude Haiku 5.5 | one question | 0.90 | 0.90 | 0.97 | 0.87 | 0.87 | 0.81 | 0.80 |
| gpt-oss-120b | search | 0.87 | 0.86 | 0.79 | 0.91 | 0.87 | 0.87 | 0.90 |
| DeepSeek V3.2 | search | 0.93 | 0.88 | 0.86 | 0.77 | 0.90 | 0.77 | 0.84 |
| Claude Haiku 5.5 | search | 0.84 | 0.84 | 0.85 | 0.81 | 0.85 | 0.81 | 0.93 |
| gpt-oss-120b | one question | 0.93 | 0.79 | 0.79 | 0.78 | 0.84 | 0.72 | 0.90 |
| DeepSeek V3.2 | one question | 0.80 | 0.87 | 0.74 | 0.67 | 0.87 | 0.87 | 0.90 |
| gpt-oss-20b | search | 0.83 | 0.71 | 0.70 | 0.75 | 0.73 | 0.67 | 0.80 |
| gpt-oss-20b | one question | 0.81 | 0.65 | 0.65 | 0.69 | 0.75 | 0.63 | 0.84 |
| Qwen3 32B | one question | 0.74 | 0.67 | 0.62 | 0.64 | 0.72 | 0.59 | 0.76 |
| Qwen3 32B | search | 0.68 | 0.74 | 0.67 | 0.65 | 0.69 | 0.56 | 0.72 |
| Ministral 3 8B | search | 0.63 | 0.59 | 0.56 | 0.62 | 0.74 | 0.59 | 0.65 |
| Nemotron Nano 9B v2 | search | 0.64 | 0.67 | 0.51 | 0.71 | 0.60 | 0.62 | 0.59 |
| Ministral 3 8B | one question | 0.67 | 0.53 | 0.59 | 0.64 | 0.63 | 0.51 | 0.74 |
| Nemotron Nano 9B v2 | one question | 0.68 | 0.59 | 0.53 | 0.67 | 0.58 | 0.58 | 0.65 |

## F1 when the two known weak spots are left out

| Model | Mode | All alerts (304) | Without ordinary traffic from HeadlessChrome (the simulated staff use it, real staff do not) (282) | Without CPU spikes and the stopped theft program (one alert says almost nothing) (291) |
|---|---|---|---|---|
| Claude Opus 5.5 | search | 0.97 | 0.97 | 1.00 |
| Claude Opus 5.5 | one question | 0.94 | 0.94 | 0.98 |
| Claude Sonnet 5.5 | search | 0.92 | 0.94 | 0.97 |
| Claude Sonnet 5.5 | one question | 0.92 | 0.93 | 0.96 |
| Claude Haiku 5.5 | one question | 0.87 | 0.92 | 0.91 |
| gpt-oss-120b | search | 0.86 | 0.87 | 0.91 |
| DeepSeek V3.2 | search | 0.85 | 0.86 | 0.87 |
| Claude Haiku 5.5 | search | 0.85 | 0.89 | 0.88 |
| gpt-oss-120b | one question | 0.82 | 0.86 | 0.87 |
| DeepSeek V3.2 | one question | 0.81 | 0.83 | 0.86 |
| gpt-oss-20b | search | 0.74 | 0.77 | 0.78 |
| gpt-oss-20b | one question | 0.71 | 0.75 | 0.75 |
| Qwen3 32B | one question | 0.67 | 0.72 | 0.71 |
| Qwen3 32B | search | 0.67 | 0.71 | 0.70 |
| Ministral 3 8B | search | 0.62 | 0.67 | 0.65 |
| Nemotron Nano 9B v2 | search | 0.61 | 0.65 | 0.63 |
| Ministral 3 8B | one question | 0.61 | 0.65 | 0.63 |
| Nemotron Nano 9B v2 | one question | 0.61 | 0.64 | 0.63 |

## Tokens, searches and failed answers

| Model | Mode | Tokens in | Tokens out | Searches per alert | No verdict (counted as wrong) | of these, refused | F1 over alerts with a verdict | Cut off | Asked to repeat the JSON | p against the best |
|---|---|---|---|---|---|---|---|---|---|---|
| Claude Opus 5.5 | search | 11,139 | 647 | 0.9 | 0 | 0 | 0.97 | 0 | 2 | 1.000 |
| Claude Opus 5.5 | one question | 4,026 | 241 | 0.0 | 4 | 4 | 0.96 | 0 | 0 | 0.031 |
| Claude Sonnet 5.5 | search | 5,175 | 279 | 0.1 | 0 | 0 | 0.92 | 0 | 0 | 0.004 |
| Claude Sonnet 5.5 | one question | 4,026 | 141 | 0.0 | 0 | 0 | 0.92 | 0 | 0 | 0.002 |
| Claude Haiku 5.5 | one question | 4,026 | 464 | 0.0 | 0 | 0 | 0.87 | 0 | 0 | 0.000 |
| gpt-oss-120b | search | 10,069 | 549 | 1.2 | 0 | 0 | 0.86 | 0 | 2 | 0.000 |
| DeepSeek V3.2 | search | 56,769 | 1,407 | 6.2 | 0 | 0 | 0.85 | 0 | 2 | 0.000 |
| Claude Haiku 5.5 | search | 13,410 | 714 | 1.5 | 0 | 0 | 0.85 | 0 | 1 | 0.000 |
| gpt-oss-120b | one question | 3,100 | 307 | 0.0 | 0 | 0 | 0.82 | 0 | 0 | 0.000 |
| DeepSeek V3.2 | one question | 3,115 | 79 | 0.0 | 0 | 0 | 0.81 | 0 | 0 | 0.000 |
| gpt-oss-20b | search | 4,746 | 607 | 0.3 | 0 | 0 | 0.74 | 0 | 4 | 0.000 |
| gpt-oss-20b | one question | 3,100 | 481 | 0.0 | 0 | 0 | 0.71 | 0 | 0 | 0.000 |
| Qwen3 32B | one question | 3,810 | 74 | 0.0 | 0 | 0 | 0.67 | 0 | 0 | 0.000 |
| Qwen3 32B | search | 8,881 | 133 | 0.8 | 0 | 0 | 0.67 | 0 | 0 | 0.000 |
| Ministral 3 8B | search | 16,100 | 561 | 2.4 | 7 | 0 | 0.64 | 0 | 30 | 0.000 |
| Nemotron Nano 9B v2 | search | 6,256 | 1,003 | 0.3 | 0 | 0 | 0.61 | 0 | 0 | 0.000 |
| Ministral 3 8B | one question | 4,134 | 141 | 0.0 | 0 | 0 | 0.61 | 0 | 20 | 0.000 |
| Nemotron Nano 9B v2 | one question | 3,898 | 608 | 0.0 | 0 | 0 | 0.61 | 0 | 2 | 0.000 |
