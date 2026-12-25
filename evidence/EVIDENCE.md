# Evidence index

Everything listed here was produced by the commands shown, on the date shown. All input is synthetic. No lab VM, live sensor or SIEM was involved.

## Environment

| Item | Value |
| --- | --- |
| OS | Windows 11 Pro (10.0.26300) |
| Shell | Git Bash |
| Python | 3.14.10 |
| Sigma tools | pySigma 2.5.0, pySigma-backend-splunk 3.3.0, pySigma-backend-sqlite 2.4.0 |

E1 to E4 ran in a clean copy of the repository files with a new virtual environment.

## Runs

| ID | Collected (UTC) | Command | Result |
| --- | --- | --- | --- |
| E1 | 2026-12-25T11:46:56Z | `python detect.py validate` | No problems: [validate.txt](validate.txt) |
| E2 | 2026-12-25T11:46:56Z | `python detect.py test` | 34 cases, all as expected: [test.txt](test.txt) |
| E3 | 2026-12-25T11:46:56Z | `python detect.py convert --check` | Queries current: [convert-check.txt](convert-check.txt) |
| E4 | 2026-12-25T11:46:56Z | `python -m unittest discover -s tests -v` | 27 tests, OK: [unittest.txt](unittest.txt) |
| E5 | 2026-12-25 | Manual: removed `and flag` from `encoded_powershell.yml` in a scratch copy and ran the three `detect.py` checks | All three exited with code 1. Output not kept. |
| E6 | 2026-12-25 | Manual: pySigma's online ATT&CK tag check (ATT&CK 20.2) | No issues in 8 rule definitions. Output not kept. |

**Not done:** running any query in Splunk. There is no integration evidence yet.

## Input files

| File | SHA-256 |
| --- | --- |
| `examples/encoded_powershell.yml` | `0170fc24710ca920a3e7e6eacd4e11866e83288bc396076b58d225ff0127de04` |
| `examples/run_key_persistence.yml` | `8af005e7f69c72c35ac8a6048fe99f578703698fbd36ade37efb3485dd7318e9` |
| `examples/scheduled_task_user_path.yml` | `2b86515176f9b5125e943b57a55438d74215cb6dd00f7eaeaab3ce9d704fc18f` |
| `examples/ssh_burst_then_success.yml` | `b659e3549a51398224f67340e80d2b28e7dc32baf4ae35985b8b2b308613966d` |
| `examples/ssh_password_spraying.yml` | `505dfff29f0fdd67e41374add3de38afbc13915b782f8a41c0ca2ff8a81c158f` |
| `configs/props.conf` | `bde9765e2fc8df7042a475d938546a181baa8609f1c897214a29b594dae2d6a1` |
| `configs/splunk-pipeline.yml` | `d0576e67ef806862107e8febaea477fb15c1ac6f662949404a1fe208351cfcc1` |

## Sample identifiers

- **Lab addresses:** `192.168.56.104` (lab attacker), `192.168.56.20` (normal user) and `192.168.56.1` (shared address) are private host-only addresses.
- **Accounts:** `LAB\analyst`, `labadmin`, `student1` and the others exist only in these files.
- **Encoded commands:** every Base64 PowerShell value decodes to `Write-Output "lab test"`.
- **Programs:** `labmarker.exe`, LabChat, LabMusic, LabBackup and LabDeploy are invented names.
