# ARTEX — SentinelOne detections

SentinelOne (Deep Visibility / S1QL 2.0) detection rules for the **ARTEX** agentic-AI
attack framework and the intrusion activity reported alongside it.

This is the SentinelOne companion to the multi-SIEM detection packs at
**[stopartex.com](https://stopartex.com)**. All indicators here are drawn from public
threat intelligence (see [Sources](#sources)); nothing in this repo is derived from a
Custodian360 customer environment.

Maintained by [Custodian360](https://custodian360.com).

---

## What's here

Eight host-based rules written as SentinelOne Custom Detection / STAR rules in S1QL 2.0,
targeting on-host markers (process creation, file creation, DNS) rather than network
signatures alone. Each rule is a self-contained YAML file under [`detections/`](detections/).

| Rule | What it catches |
|------|-----------------|
| [`artex-agent-exec-markers`](detections/artex-agent-exec-markers.yaml) | The ARTEX agent's per-task execution-wrapper artifacts: `ARTEX_EXEC_BASH`, `__artex-exec-drop`, `/artex-exec-`, `artex-probe-` test files, the `.artex_id` marker. |
| [`artex-disguised-edge-tasks`](detections/artex-disguised-edge-tasks.yaml) | Scheduled tasks impersonating the Microsoft Edge updater but carrying the specific malicious GUIDs (dropper + SQL Server stage). |
| [`artex-p5-nemesiis-persistence`](detections/artex-p5-nemesiis-persistence.yaml) | NemesIIS (CVE-2026-142748) **ARTEX-P5** loader persistence: `WinComponent`/`WinWatchdog` tasks, `WinComponent.lnk`, `winsvc.exe` implant, `ARTEX-P5-*` status markers. |
| [`artex-payload-host-domains`](detections/artex-payload-host-domains.yaml) | Resolution of / reference to ~19 confirmed ARTEX C2 / payload domains (`xcai.pro` (FBI FLASH), `nginxmysql.com`, `darkrelay.stream`, the `artex.*` set, …); OOB/shared domains deliberately excluded. |
| [`artex-temp-staging-sideload`](detections/artex-temp-staging-sideload.yaml) | NemesIIS defense-impairment stage: signed `zoom.exe` + unsigned `WINMM.dll` sideload from `C:\Windows\Temp\`. |
| [`bloodalchemy-artx5v-sideload`](detections/bloodalchemy-artx5v-sideload.yaml) | BLOODALCHEMY (VAPOR PANDA) loader: the `C:\ProgramData\artx5v\` working folder and a renamed `svchost.exe` outside System32/SysWOW64. |
| [`zz9911-credential-stealer`](detections/zz9911-credential-stealer.yaml) | The `zz9911` / "DEUTZ SerDia" DPAPI / VPN-config credential collector family and its `zz9911probe` staging folder and `/zz9911b/` endpoints. |
| [`artex-operator-workspace-webshells`](detections/artex-operator-workspace-webshells.yaml) | ARTEX operator/staging host artifacts (`/opt/ARTEX/`, `/artex_data/`, `/artex_skills/`, `artx-ngx` persistence) + the IIS/web shells agents plant (`artx877*.aspx`, `artexrune8437f3` WP plugin, …). |

Each YAML carries its own `description`, `severity`, MITRE context in prose, and a note on
expected false positives.

## Rule format

Each file maps to the fields you set when creating a SentinelOne Custom Detection rule:

```yaml
id:            # stable slug
name:          # rule name as it appears in the console
description:   # what it catches, provenance, and FP guidance
severity:      # High across this pack
status:        # Draft — soak before promoting to Active (see below)
queryLang:     "2.0"
s1ql:          # the Deep Visibility / S1QL 2.0 query
```

These are rule definitions, not an auto-deploy harness — paste the `s1ql` into a Custom
Detection rule in the SentinelOne console (or wire the YAML into your own DaC pipeline)
and set scope to match your estate.

## Before you activate

**Every rule ships as `status: Draft` on purpose.** Soak each one against your own
telemetry before promoting it to Active.

- **Exclude your own offensive tooling.** Several rules key on `ARTEX`/`artex` markers.
  Sanctioned ARTEX-family tooling, red-team infrastructure, or authorised probes — including
  Custodian360's own CAIT — will match. Allow-list that infrastructure first.
- **Known broad branches.** The `svchost`-outside-System32 branch in
  `bloodalchemy-artx5v-sideload` and the `\Windows\Temp\` branch in
  `artex-temp-staging-sideload` can fire on some installers. Keep them in Draft and
  allow-list before activating.
- **Reputation indicators age out.** `artex-payload-host-domains` and the exact-GUID task
  rule track a live campaign; review and retire them as the activity subsides.
- **Scope.** Set each rule's account/site scope to match your estate before promotion.

## Sources

Indicators are drawn from public reporting on ARTEX and associated campaigns, including
CipherCortex / stopartex.com, ThreatDefence, Cisco Talos, N-able, Sophos, and CrowdStrike,
plus the NemesIIS (CVE-2026-142748) advisories. The host-marker and domain refresh is
consolidated from the daily [`CipherCortex/artex-iocs`](https://github.com/CipherCortex/artex-iocs)
feed (which aggregates FBI FLASH-20261113-001, SentinelOne, Unit 42, Microsoft, SOCRadar,
Eye Security, Security Joes, VulnCheck, Etugen, Lupovis, NVISO, JFrog, BI.ZONE and others).
Per-indicator attribution is noted in each rule's `description`.

> **Scope note.** This repo stays a curated set of *host-behavioural* S1QL rules. The feed's
> bulk IP / hash / host indicators (thousands, rotating) are better consumed as a SentinelOne
> watchlist synced from the feed than hard-coded here; ARTEX user-agents and HTTP headers are
> proxy-layer and belong in the network-SIEM packs at stopartex.com, not in host EDR rules.

## Contributing

Issues and PRs welcome — especially additional public IOCs, false-positive reports from
soaking, and S1QL refinements. Please cite a public source for any new indicator.

## License

[MIT](LICENSE) © 2026 Custodian360
