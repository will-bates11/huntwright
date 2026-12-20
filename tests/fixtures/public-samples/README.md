# Public log samples

Logs written by someone else, kept to check that Huntwright reads and judges them the same
way from one change to the next. `tests/test_public_samples.py` states what each file must
be stored as and exactly which alerts it must raise.

The files are from [security-log-samples](https://github.com/logtriage-cyber/security-log-samples)
by LogTriage (https://logtriage.app), commit `ba094e84e3d0c5d7c66b3431baf3de98db529727`,
licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). They are copied
unchanged, under the paths they have in that repository's `samples` folder. That licence
covers these files; the rest of this repository is MIT.

| Source | Malicious | Benign |
| --- | --- | --- |
| AWS CloudTrail | `cloudtrail_iam_escalation.json` | `cloudtrail_normal_operations.json` |
| Entra ID sign-ins (Microsoft Graph export) | `azure_brute_force.json`, `azure_mfa_bypass.json` | `azure_normal_corporate.json` |
| Okta System Log | `okta_credential_stuffing.json` | `okta_normal_logins.json` |
| Kubernetes audit | `k8s_exec_secret_exfil.json` | `k8s_normal_operations.json` |
| Sysmon event XML | `sysmon_attack.xml` | `sysmon_normal.xml` |

Every name, address and account in them is invented by their author.

To add a sample, copy it in under its upstream path, add a line to `SAMPLES` in the test,
and list it above. A sample that should alert and does not is still added, with the alerts
it raises today and the number of the issue that tracks the miss.
