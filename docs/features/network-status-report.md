<!-- page: ../features/network-status-report.md -->
# Network status report

Report date: 2026-12-26. Test runs from 2026-12-19 to 2026-12-25, both days included.

This page is made by a program from [the sheet](../sheets/network-status.nxs) and
[its template](../sheets/network-status.md.in); don't edit it by hand. How to make a new one:
[network-status](../commands/network-status.md).

- Test runs archived: **184**
- Passed: **161** (87.5%)
- Partly passed: **6**, failed: **16**, set aside as invalid: **1**

A failed run is not a fault in the released code by itself: runs are archived when a change is still being worked on
too, and a later run of the same area shows whether it was repaired. Each run is in [HistoryTest](../../HistoryTest/README.md).

## By day

Days without archived runs are left out.

| Day        | Passed | Partial | Failed | Invalid | Runs | Share |
| ---------- | ------ | ------- | ------ | ------- | ---- | ----- |
| 2026-12-19 | 7      | 4       | 1      | 0       | 12   | 58.3% |
| 2026-12-20 | 11     | 1       | 0      | 0       | 12   | 91.7% |
| 2026-12-21 | 28     | 0       | 2      | 1       | 31   | 90.3% |
| 2026-12-22 | 115    | 1       | 13     | 0       | 129  | 89.1% |

## By area

The areas with the most runs first.

| Area               | Passed | Partial | Failed | Invalid | Runs | Share |
| ------------------ | ------ | ------- | ------ | ------- | ---- | ----- |
| gateway            | 49     | 0       | 2      | 0       | 51   | 96.1% |
| bench              | 23     | 0       | 0      | 0       | 23   | 100%  |
| reach              | 7      | 0       | 3      | 0       | 10   | 70%   |
| fleet              | 6      | 0       | 3      | 0       | 9    | 66.7% |
| node               | 9      | 0       | 0      | 0       | 9    | 100%  |
| node-go            | 7      | 0       | 2      | 0       | 9    | 77.8% |
| site               | 7      | 0       | 1      | 0       | 8    | 87.5% |
| docs               | 6      | 0       | 0      | 1       | 7    | 85.7% |
| hub                | 7      | 0       | 0      | 0       | 7    | 100%  |
| security-scan      | 4      | 0       | 2      | 0       | 6    | 66.7% |
| sast               | 4      | 0       | 0      | 0       | 4    | 100%  |
| ci                 | 2      | 0       | 0      | 0       | 2    | 100%  |
| embodied-gap-board | 1      | 0       | 1      | 0       | 2    | 50%   |
| image-scan         | 0      | 2       | 0      | 0       | 2    | 0%    |
| teleport           | 1      | 0       | 1      | 0       | 2    | 50%   |
| 32 smaller areas   | 28     | 4       | 1      | 0       | 33   | 84.8% |

## Nodes

From one saved status answer of a gateway, when the maker of the report gave one: cluster names and counts only.

| Cluster         | Nodes | Online |
| --------------- | ----- | ------ |
| no answer saved | 0     | 0      |

## Security

The sheet is data: `nexus-sheet` reads its formulas with its own small parser and runs nothing in it as code (CWE-94).
Text from the test index enters a cell only if it matches a list of plain characters (CWE-1236, NIST SI-10, OWASP ASVS
V5), and no node name, address or key is taken from the status answer (CWE-200).
