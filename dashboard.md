<h1 align="center">CVE Remediation Dashboard</h1>

**payments-service** needs a patch before the next feature release. **fraud-service** can wait for the next release.

<table>
<thead>
<tr>
<th>#</th>
<th>Application</th>
<th>Decision</th>
<th>CVE</th>
<th>Priority</th>
<th>Exploitation</th>
<th>Automatable</th>
<th>System Exposure</th>
<th>Human Impact</th>
</tr>
</thead>
<tbody>
<tr><td rowspan="5" valign="top">1</td><td rowspan="5" valign="top"><a href="https://github.com/anurag-saran/payments-service">payments-service</a></td><td rowspan="5" valign="top"><img alt="Out-of-Cycle" src="https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square"></td><td><a href="https://access.redhat.com/security/cve/CVE-2022-45688"><code>CVE-2022-45688</code></a> (7.5 HIGH)</td><td><img alt="Out-of-Cycle" src="https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square"></td><td>Public PoC</td><td>Yes</td><td rowspan="5" valign="top">Open*</td><td rowspan="5" valign="top">High*</td></tr>
<tr><td><a href="https://access.redhat.com/security/cve/CVE-2023-51074"><code>CVE-2023-51074</code></a> (5.3 MEDIUM)</td><td><img alt="Out-of-Cycle" src="https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square"></td><td>Public PoC†</td><td>Yes†</td></tr>
<tr><td><a href="https://access.redhat.com/security/cve/CVE-2023-5072"><code>CVE-2023-5072</code></a> (7.5 HIGH)</td><td><img alt="Scheduled" src="https://img.shields.io/badge/Scheduled-a16207?style=flat-square"></td><td>None</td><td>Yes</td></tr>
<tr><td><a href="https://access.redhat.com/security/cve/CVE-2022-40152"><code>CVE-2022-40152</code></a> (6.5 MEDIUM)</td><td><img alt="Scheduled" src="https://img.shields.io/badge/Scheduled-a16207?style=flat-square"></td><td>Public PoC</td><td>No</td></tr>
<tr><td><a href="https://access.redhat.com/security/cve/CVE-2025-41249"><code>CVE-2025-41249</code></a> (7.5 HIGH)</td><td><img alt="Scheduled" src="https://img.shields.io/badge/Scheduled-a16207?style=flat-square"></td><td>None</td><td>No</td></tr>
<tr><td rowspan="1" valign="top">2</td><td rowspan="1" valign="top"><a href="https://github.com/anurag-saran/fraud-service">fraud-service</a></td><td rowspan="1" valign="top"><img alt="Scheduled" src="https://img.shields.io/badge/Scheduled-a16207?style=flat-square"></td><td><a href="https://access.redhat.com/security/cve/CVE-2022-40152"><code>CVE-2022-40152</code></a> (6.5 MEDIUM)</td><td><img alt="Scheduled" src="https://img.shields.io/badge/Scheduled-a16207?style=flat-square"></td><td>Public PoC</td><td>No</td><td rowspan="1" valign="top">Open</td><td rowspan="1" valign="top">Medium†</td></tr>
</tbody>
</table>

## 1. [payments-service](https://github.com/anurag-saran/payments-service) ![Out-of-Cycle](https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square)

Patch before the next feature release.

[Open pull request](https://github.com/anurag-saran/payments-service/pulls?q=is%3Apr+is%3Aopen+label%3Alightwell)

<details>
<summary>5 CVEs · libraries</summary>

| Library | Now → Lightwell | CVE | Exploitation | Automatable | System Exposure | Human Impact | Decision |
|---------|-----------------|-----|--------------|-------------|-----------------|--------------|----------|
| json | 20220320 → 20220320.0.0.rhlw-00003 | [`CVE-2022-45688`](https://access.redhat.com/security/cve/CVE-2022-45688) (7.5 HIGH) | Public PoC | Yes | Open* | High* | ![Out-of-Cycle](https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square) |
| json | 20220320 → 20220320.0.0.rhlw-00003 | [`CVE-2023-5072`](https://access.redhat.com/security/cve/CVE-2023-5072) (7.5 HIGH) | None | Yes | Open* | High* | ![Scheduled](https://img.shields.io/badge/Scheduled-a16207?style=flat-square) |
| json-path | 2.7.0 → 2.7.0.rhlw-00001 | [`CVE-2023-51074`](https://access.redhat.com/security/cve/CVE-2023-51074) (5.3 MEDIUM) | Public PoC† | Yes† | Open* | High* | ![Out-of-Cycle](https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square) |
| woodstox-core | 6.0.3 → 6.0.3.rhlw-00001 | [`CVE-2022-40152`](https://access.redhat.com/security/cve/CVE-2022-40152) (6.5 MEDIUM) | Public PoC | No | Open* | High* | ![Scheduled](https://img.shields.io/badge/Scheduled-a16207?style=flat-square) |
| spring-core | 5.3.18 → 5.3.18.rhlw-00010 | [`CVE-2025-41249`](https://access.redhat.com/security/cve/CVE-2025-41249) (7.5 HIGH) | None | No | Open* | High* | ![Scheduled](https://img.shields.io/badge/Scheduled-a16207?style=flat-square) |

Updates with no CVE: commons-io 2.11.0 → 2.11.0.rhlw-00001, httpclient 4.5.12 → 4.5.12.rhlw-00001, jackson-databind 2.13.4 → 2.13.4.rhlw-00001, snakeyaml 1.30 → 1.33.0.rhlw-00001.

</details>

## 2. [fraud-service](https://github.com/anurag-saran/fraud-service) ![Scheduled](https://img.shields.io/badge/Scheduled-a16207?style=flat-square)

Take it in the next release.

[Open pull request](https://github.com/anurag-saran/fraud-service/pulls?q=is%3Apr+is%3Aopen+label%3Alightwell)

<details>
<summary>1 CVE · libraries</summary>

| Library | Now → Lightwell | CVE | Exploitation | Automatable | System Exposure | Human Impact | Decision |
|---------|-----------------|-----|--------------|-------------|-----------------|--------------|----------|
| woodstox-core | 6.0.3 → 6.0.3.rhlw-00001 | [`CVE-2022-40152`](https://access.redhat.com/security/cve/CVE-2022-40152) (6.5 MEDIUM) | Public PoC | No | Open | Medium† | ![Scheduled](https://img.shields.io/badge/Scheduled-a16207?style=flat-square) |

Updates with no CVE: commons-fileupload 1.4.0 → 1.4.0.rhlw-00001, logback-classic 1.2.11 → 1.2.11.rhlw-00001.

</details>

## Decision key

| Decision | When |
|----------|------|
| ![Immediate](https://img.shields.io/badge/Immediate-b91c1c?style=flat-square) | Act now |
| ![Out-of-Cycle](https://img.shields.io/badge/Out--of--Cycle-c2410c?style=flat-square) | Security patch, ahead of the feature release |
| ![Scheduled](https://img.shields.io/badge/Scheduled-a16207?style=flat-square) | Next planned release |
| ![Defer](https://img.shields.io/badge/Defer-15803d?style=flat-square) | Track. No patch this cycle |

* Selected for this demo, in place of a CMDB record. Applies to System Exposure and Human Impact.

† The source record had no value. This is the cautious default.
