# Report: Detection Rules with Automated Testing

This report records what the rules look for, how they were tested, what the results show and what is still unproven. The README is the short version. Every result quoted here was actually run; see the [evidence index](evidence/EVIDENCE.md).

## Scope and environment

| Item | Value |
| --- | --- |
| Host | Windows 11 Pro, Git Bash |
| Python | 3.14.10 |
| Sigma tools | pySigma 2.5.0, Splunk backend 3.3.0, SQLite backend 2.4.0 |
| Input data | Synthetic events in `examples/` |
| Lab VMs and Splunk | Not used. The lab is being rebuilt. |

The plan prefers telemetry from projects 02 and 03, which are not built yet. The brief allows a labelled synthetic path in that case, so that is what this is.

There are two kinds of check, and only the first is done:

| Check | Status | What it shows |
| --- | --- | --- |
| Offline tests | Done, automated | The rule logic matches the events it should, and ignores the ones it should |
| Splunk integration | **Not done**, manual | Whether the queries run and the field names exist in a real index |

## The five behaviours

| Rule | Telemetry and settings | Fields used |
| --- | --- | --- |
| `encoded_powershell` | Sysmon event 1 (process creation) | `Image`, `OriginalFileName`, `CommandLine` |
| `scheduled_task_user_path` | Sysmon event 1 | `Image`, `OriginalFileName`, `CommandLine` |
| `run_key_persistence` | Sysmon event 13, with Run and RunOnce included in the Sysmon config | `TargetObject`, `Details` |
| `ssh_password_spraying` | `/var/log/auth.log` | message text, `src_ip`, `user` |
| `ssh_burst_then_success` | `/var/log/auth.log` | message text, `src_ip`, `user` |

If the log source is missing or misconfigured, a rule is silent. That silence looks exactly like "nothing happened."

## Design decisions

### 1. Test the rule, not a copy of it

The easy way to test a rule is to rewrite its logic in Python and test that. The copy can be right while the rule is wrong. Here pySigma converts the actual rule file to SQL, and the SQL runs on the example events in an in-memory SQLite database.

*What could make this wrong:* SQLite and Splunk are different engines. The same rule can behave differently in Splunk, which is why the integration check still matters.

### 2. A misspelled field is an error

A rule with `ComandLine` instead of `CommandLine` never matches, and a benign test would happily pass. The event table therefore has a fixed list of columns. An unknown field stops the run with an error, in rules and in examples.

### 3. One regex for the tests and for Splunk

The SSH examples are raw log lines, not ready-made fields. The regex that extracts `user` and `src_ip` lives in [configs/props.conf](configs/props.conf), written for Splunk, and the tests read that same file.

An attacker chooses the username, so one test logs in as `x from 10.0.0.1 port 22 ssh2`. The regex must still report the real source address.

### 4. Sliding windows, not time buckets

"Five accounts in ten minutes" can be counted in two ways. The Splunk converter's default cuts time into fixed buckets such as 19:00 to 19:10. A spray from 19:07 to 19:13 is then split into two smaller groups, and neither reaches five.

The queries use the converter's `streamstats` option instead, which looks back ten minutes from each event. An example case crosses a bucket boundary, and a test checks that the generated query contains no fixed buckets.

### 5. One handwritten query

For `ssh_burst_then_success` the converter puts `stats` or `streamstats` inside `multisearch`, which accepts only streaming searches that run on each event separately. With the sliding-window option it also writes `by _time by src_ip user`, which is a syntax error. That query is written by hand in [ssh_burst_then_success.spl](queries/splunk/ssh_burst_then_success.spl).

A test checks that it uses the same threshold and time limits as the rule. **Nothing checks its logic yet**, because that needs Splunk. It is the first thing to verify in the lab.

### 6. Order and identity in the SSH rule

My first Splunk query counted failures and successes per address and account. It would fire if someone logged in normally and then mistyped a password five times. The new rule requires five failures first, then a success for the same account and address within ten minutes. Each of those conditions has a benign case that differs only in that one point.

### 7. Limits are test cases too

Each case has a label (malicious or benign) and an expected result, which gives four outcomes:

| | Rule matches | Rule stays quiet |
| --- | --- | --- |
| **Malicious** | caught | known miss |
| **Benign** | known false positive | quiet |

Known misses and false positives are written down and tested. If a later change fixes one, the test fails and the documentation has to be updated.

## Test methods and results

`python -m unittest discover -s tests`: **27 tests, all passed**.

| File | Tests | What it shows |
| --- | --- | --- |
| `test_events.py` | 8 | Log parsing, the hostile username, missing UTC offset, unknown fields |
| `test_validate.py` | 7 | Broken YAML, a condition naming a missing selection, missing notes or technique, duplicate ID, and a rule without examples all fail validation |
| `test_rules.py` | 4 | All 34 cases behave as written; the window includes exactly 10:00 and excludes 10:01; a misspelled field is an error |
| `test_convert.py` | 7 | Committed queries are current; a rule change makes them stale; sliding window; the handwritten query is never overwritten |
| `test_regressions.py` | 1 | 17 deliberate breaks, each noticed by at least one example |

| Rule | Caught | Quiet | Known false positive | Known miss |
| --- | --- | --- | --- | --- |
| `encoded_powershell` | 3 | 2 | 1 | 1 |
| `scheduled_task_user_path` | 2 | 2 | 1 | 1 |
| `run_key_persistence` | 2 | 2 | 1 | 1 |
| `ssh_password_spraying` | 2 | 3 | 1 | 1 |
| `ssh_burst_then_success` | 1 | 5 | 1 | 1 |

These counts describe cases I designed. They are not a detection rate.

**A gap the tests found.** The first version of the validator accepted a condition that named a selection that doesn't exist, as long as every real selection was also used. pySigma only notices when it converts the rule. I made the test stricter, watched it fail, and added a conversion step to validation.

**ATT&CK tags** were checked once against the current online list (ATT&CK 20.2) with no problems. That check needs the network, so it is not part of the automated tests.

## CI

[tests.yml](.github/workflows/tests.yml) runs the offline checks on each push and pull request. Actions are pinned to full commit hashes and the token is read-only. The job is named "Offline tests (SQLite, no SIEM)" so a green badge can't be mistaken for a Splunk test. It uses no secrets.

## Limitations

- No real logs, no Splunk run, no false-positive rate.
- Index, source and sourcetype names in `configs/` are assumptions about my lab.
- The rules see only what the log source records. Command lines can be obfuscated in ways these patterns don't cover.
- The SSH rules group by address, so shared addresses cause false alarms and distributed attacks are missed.
- The SSH regex expects ISO 8601 timestamps with an offset in the examples, as Ubuntu 24.04 writes them. Splunk handles timestamps itself.

## Checking the queries in Splunk later

1. Confirm the index, source and sourcetype names, and correct `configs/` if needed.
2. Install `props.conf` and check that `user` and `src_ip` appear on a known failed login.
3. Run each query over a harmless positive test and a normal comparison.
4. Compare the handwritten query with the eight SSH burst cases in `examples/`.
5. Record the results in `evidence/` as a separate integration run.
