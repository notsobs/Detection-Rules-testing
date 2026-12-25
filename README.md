# Detection Rules with Automated Testing

[![Rule tests](https://github.com/notsobs/Detection-Rules-testing/actions/workflows/tests.yml/badge.svg)](https://github.com/notsobs/Detection-Rules-testing/actions/workflows/tests.yml) ![Python 3.14](https://img.shields.io/badge/python-3.14-3776AB?style=flat-square&logo=python&logoColor=white) ![Sigma rules: 5](https://img.shields.io/badge/sigma%20rules-5-7C3AED?style=flat-square) ![Tests: 27 passing](https://img.shields.io/badge/tests-27%20passing-22C55E?style=flat-square) ![Level: Intermediate](https://img.shields.io/badge/level-intermediate-F59E0B?style=flat-square)

My earlier labs had detection queries that worked once, on the attack I had just run. Here, five Sigma rules are tested like code. Each one runs against labelled attack and normal events, and the tests also break the rules on purpose to check that someone would notice.

```mermaid
flowchart LR
    R["📜 5 Sigma rules"] --> V{"Valid and<br/>documented?"}
    V -- no --> F["❌ Build fails"]
    V -- yes --> Q["Convert to SQL"]
    E["🧪 34 labelled cases<br/>attacks + normal activity"] --> T
    Q --> T{"Behaves as<br/>written down?"}
    T -- no --> F
    T -- yes --> S["🔎 Splunk queries"]
    S -. "manual, not done yet" .-> L["Check in the lab SIEM"]
```

The events are **synthetic**, written by hand while my lab is being rebuilt. The Splunk queries have **not been run in Splunk yet**.

## The rules

| Rule | Needs | ATT&CK | Known miss |
| --- | --- | --- | --- |
| [Encoded PowerShell](rules/windows/encoded_powershell.yml) | Sysmon event 1 | T1059.001 | Script decoded inside PowerShell |
| [Scheduled task from a user folder](rules/windows/scheduled_task_user_path.yml) | Sysmon event 1 | T1053.005 | `Register-ScheduledTask` |
| [Startup entry to a script or user folder](rules/windows/run_key_persistence.yml) | Sysmon event 13 | T1547.001 | Programs in `ProgramData` |
| [SSH password spraying](rules/linux/ssh_password_spraying.yml) | sshd log | T1110.003 | One account every 15 minutes |
| [SSH login after a failure burst](rules/linux/ssh_burst_then_success.yml) | sshd log | T1110.001, T1078 | Repeated lines folded by rsyslog |

An ATT&CK ID says what a rule is about. It doesn't mean the technique is covered.

## Run it

Python 3.14 (the version I tested):

```bash
python -m pip install -r requirements.txt
python detect.py validate          # syntax and documentation
python detect.py test              # rules against example events
python detect.py convert --check   # are the Splunk queries current?
```

## Sample result

```text
ssh_burst_then_success
  ok    caught                five failures, then a login
  ok    quiet                 login first, failures afterwards
  ok    quiet                 two typos, then a login
  ok    quiet                 login eleven minutes after the burst
  ok    quiet                 failures and login belong to different accounts
  ok    quiet                 login from a different address
  ok    known false positive  user finally remembers the password
  ok    known miss            failures folded together by the logger
```

The second case is one my [first Splunk query](https://github.com/notsobs/SSH-bruteforce-detection) got wrong: it counted failures and successes but never checked which came first. Every rule also has at least one false positive and one miss written down as a test, so its limits are visible.

## Tests

```bash
python -m unittest discover -s tests
```

27 tests. One of them makes 17 deliberate breaks, such as removing a filter or changing a threshold, and fails if the example events don't notice. GitHub Actions runs the same offline checks on every push.

## Limits

- Matching is proven on synthetic events in SQLite, not on real logs or in Splunk.
- The Splunk index and source names are guesses about my lab until I check them.
- The SSH login-after-burst query is written by hand, because the converter's output isn't valid in Splunk.
- Thresholds are not tuned against real traffic.

**Next:** run the five queries in my rebuilt lab and replace the synthetic events with sanitized real ones.

## More

[REPORT.md](REPORT.md) covers design decisions and results, [examples/](examples/) has every labelled case with its reason, and [evidence/](evidence/EVIDENCE.md) has the recorded runs.
