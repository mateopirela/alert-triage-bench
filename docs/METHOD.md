# Method: how the test was built and scored

**Contents**: [Labels](#labels) · [Checking the labels](#checking-the-labels) ·
[Why the rule number had to stop working](#why-the-rule-number-had-to-stop-working) ·
[The draw](#the-draw) · [What a model gets](#what-a-model-gets) · [Scores](#scores) ·
[Cost and time](#cost-and-time) · [Limits](#limits)

## Labels

The original data set says when each attack step began and ended. Using the time alone as the label
goes wrong in both directions:

- **Ordinary work goes on during an attack.** At least 13,413 alerts inside the attack windows are
  mail logins, antivirus updates and other daily traffic.
- **Some of the attack is outside the windows.** The attacker's program copied customer files out
  through DNS for days. The step called `dnsteal` covers the hour after that program was stopped, so
  203 of the 204 alerts that contain stolen data fall outside every window.
- **The attacker shares an address with the staff.** Both come in through the company VPN, so the
  source address does not settle it either.

`src/alertbench/labels.py` therefore asks for evidence in the alert itself.

An alert is **attack** if one of these holds:

| Kind | Evidence |
|---|---|
| Scan in the web server log | The browser name is WPScan, Nmap, or the fixed one the tool `dirb` uses |
| Scan in the web error log | Error caused by the attacker's address on a web server during a scan step |
| Port and service probe | A connection that says nothing or breaks off, from the attacker's address, during the service scan |
| DNS name guessing | Query for a random 24-letter name during the network scan |
| Command through a web shell | Request to the uploaded PHP file with a command in it |
| CPU spike from password cracking | CPU at 90% or more on the attacked server while the password was being cracked |
| Attacker becomes another user or root | `su` or `sudo` on the attacked server during that step, or a command run from the upload folder |
| Files stolen through DNS | The query name carries a piece of a file |
| Theft program stopped | The system service that did the stealing is stopped |

An alert is **benign** if it is more than 30 minutes away from every attack step and shows none of
the above, or if it happened during an attack but is clearly daily traffic: a mail login that the
same user made from the same address at least 20 times on quiet days, a network pair with at least
50 alerts on quiet days, an antivirus update, a user who also mistypes the password on quiet days.

Anything else was left out: 11,223 of 2,655,821 alerts. Four AMiner rules that count how often
things happen are never used as benign, because the log line they quote can be innocent while the
cause is the attack.

## Checking the labels

100 of the 304 test alerts were drawn at random and read again, without the label, with the alert
and the alerts around it. All 100 matched (`data/bench/label_check.csv`).

The same AI did both: Claude Opus 5.5, in the session that built this repository, wrote the labeling
rules and then did the second reading. It is also one of the models tested. So this is a consistency
check that catches slips in the code, and not an independent human review. No security analyst has
reviewed the labels yet. [REVIEW.md](REVIEW.md) has 20 of these alerts with their evidence and no label,
for a person to judge.

## Why the rule number had to stop working

Take the rule number of each alert, note in one network whether that rule fired mostly on attacks,
and use this list on the other seven networks. On the full data set that gets an **F1 of 0.998**
with no model at all (0.993 if the labels are the original time windows). Nine out of ten attack
alerts come from one rule, "web server 400 error", which fired 1.57 million times during the scans
and 256 times outside them.

So a score on a plain sample of this data set says very little: a system can get it right by knowing
which rule fired. The test set is drawn so that this shortcut fails.

## The draw

- **Development:** one network, `russellmitchell`. The prompts and the keyword list were tried on this
  network only and then frozen before any test alert was sent to a model. The labeling rules needed
  all eight networks, so whoever wrote the prompts had already seen alerts from the others.
- **Test:** the other seven networks.
- For every rule, the test set has at least as many benign alerts as attacks. The best possible list
  of rule numbers, fitted on the test answers themselves, can do no better than call everything benign.
- Each network gives a fixed number of attacks of each kind, up to 16, as far as they exist.
- A quarter of the benign alerts happened during an attack. About 15% come from rules that sound
  alarming, such as "brute force attack" on a user who forgot a password.
- 19 of the benign alerts have the DNS theft in plain sight among the alerts around them. The alert
  itself is ordinary, and the instructions say that such an alert is still benign.
- Copies count once: two alerts with the same log line after removing numbers, paths and codes are
  not both taken from one network and rule.

The draw is seeded. `make rebuild` downloads the originals and gives the same files.

## What a model gets

The exact text is in `src/alertbench/prompts.py`. Every model gets the same.

- **One question:** the instructions, the alert, and up to 20 groups of other alerts from 10 minutes
  before to 5 minutes after. The model answers once.
- **With search:** the same, plus a tool that searches all alerts of that network by text, host, rule
  and time, up to 8 times. The model decides whether to use it.

The answer is a small JSON object with the verdict, a confidence and a reason. If it is missing, the
model is asked once more for the JSON. An alert without a verdict after that counts as wrong, and so does a
refusal: a model's safety filter can decline a question about an attack. `results/tables.md` counts
them and has the F1 without them. Settings
are the provider's defaults, except that Claude's effort is set to `medium`. No sampling temperature
is set, so a second run will differ a little.

## Scores

"Attack" is the positive class.

- **Attacks missed:** share of the 101 attacks called benign.
- **False alarms:** share of the 203 benign alerts called attack.
- **F1:** one number for both errors. 1.0 is perfect; calling everything benign gives 0.
- **95% interval:** from 2,000 redraws of the alerts. It covers the luck of which alerts were drawn.
  It does not cover the fact that the seven networks were attacked with the same script.
- **p against the best** in `results/tables.md`: exact McNemar test on the same alerts.

A third of this test is attacks. In a real queue it is far less, so most of what a model flags there
would be false alarms even at the rates measured here. With 1 attack in 100 alerts, a model that
finds 87% of attacks and has 13% false alarms is right in about 1 of every 16 alerts it flags.

## Cost and time

Cost is the list price of the tokens used, from `models.json`, on 10 December 2026: Amazon Bedrock
on-demand prices in US regions for the open models, Anthropic's API prices for Claude. In search mode
Claude's prompt cache was on, and its lower price is counted. Running an open model on your own
hardware will cost something else. Seconds per alert is the median time the model worked, without
waiting for rate limits.

## Limits

1. The networks are simulated and all eight were attacked with the same tools. A model that does
   well here has seen one attacker.
2. The simulated staff browse with "HeadlessChrome". A careful analyst would find that suspicious, and
   some models instead took it as a sign of a simulation: Claude Opus 5.5 said so in 27 of its 304
   one-question reasons and Sonnet 5.5 in 11. 22 of the benign test alerts show it. `results/tables.md`
   has the scores without them.
3. 13 of the 101 attacks (CPU spikes and the stopped theft program) say almost nothing by themselves.
   Finding them takes a search through the history, and most models miss most of them.
   `results/tables.md` has the scores without them.
4. The alerts have been public since 2023, so a model may have seen them in training. The labels used
   here are new.
5. The labels were written and checked by an AI, see above.
6. 304 alerts separate 0.6 from 0.8. They do not separate 0.82 from 0.81.
7. One run per model.
8. The models see alerts only. A real analyst can open the machine, ask the user and look at raw logs.
