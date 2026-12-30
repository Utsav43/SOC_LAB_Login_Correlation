# SOC Home Lab — Login Correlation (Detecting a Successful Brute-Force)

A follow-on to the brute-force detection project. Instead of flagging failed logins alone, this detection **correlates** failures and a success from the same source to catch a brute-force that actually worked — a likely account compromise.

## The Idea

A failed brute-force leaves only failures (Event ID 4625). A *successful* one leaves many failures **followed by a success** (Event ID 4624) from the same attacker IP. Linking the two events is what tells an analyst the account was compromised, not just probed.

| Event ID | Meaning |
|----------|---------|
| 4625 | Failed logon |
| 4624 | Successful logon |
| Logon Type 3 | Logon over the network (how a remote attacker connects) |

## Lab

- Attacker: Kali Linux — 192.168.82.128
- Victim: Windows 11 — 192.168.82.129
- SIEM: Ubuntu + Splunk — 192.168.82.131

The brute-force attack and its logs were generated in the [previous project](https://github.com/Utsav43/soc_lab_bruteforce-detection); this project analyzes that telemetry.

## 1. The Noise Problem

Raw successful logons across the environment — hundreds of normal events:
```
index=main EventCode=4624
```
![Raw successful logons — the noise](01-raw-4624.png)

## 2. Filter to Network Logons

Narrowing to `Logon_Type=3` (network logons) cuts the noise down to the handful that matter for a remote attack:
```
index=main EventCode=4624 Logon_Type=3
```
![Filtered to network logons](02-filtered-type3.png)

## 3. The Correlation Rule

Count failures and successes per source IP, and flag any source with several failures **and** at least one success — the compromise pattern:
```
index=main (EventCode=4625 OR EventCode=4624)
| stats count(eval(EventCode=4625)) as fails, count(eval(EventCode=4624)) as success by Source_Network_Address
| where fails >= 3 AND success >= 1
```
![Correlation detection — attacker IP flagged](03-correlation.png)

The rule flagged **192.168.82.128** (the Kali attacker) with multiple failures followed by a success — a brute-force that succeeded.

## What This Demonstrates

- **Correlation** — linking two different event types to tell a single story, rather than alerting on one event in isolation.
- **Noise reduction** — filtering hundreds of benign logons down to the few that matter (Logon Type 3).
- **Analyst reasoning** — distinguishing a failed attack from a successful compromise.

## Next Steps

- Add a time-window constraint so the failures and success must occur close together.
- Save as a scheduled Splunk alert.
- Enrich with the targeted account name to prioritize high-value accounts.
