# PS Vita DevKit SDK operation inventory

This inventory maps DevKit SDK commands, API methods, capture options and
native protocol requests to their Linux entry points and evidence. It uses
the SDK 3.570 distribution, the shipped tools and their guides, and results
from the 3.65 DevKit. Each inventory lists its source versions. The
[verification log](../PARITY.md) preserves individual investigations, including
earlier unsuccessful attempts. Use the operation tables and the [remaining
work audit](REMAINING.md) for current classifications. See [retail hardware
tests](../../RETAIL.md#status) for the separate PCH-2000 results.

| Inventory | Rows | Live | Offline | Partial | Blocked | SDK limit | Excluded |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| [CPU Razor, Occam and DTrace](cpu.md) | 648 | 407 | 148 | 5 | 0 | 73 | 15 |
| [Razor GPU and Sulpha](gpu-audio.md) | 587 | 251 | 289 | 3 | 0 | 34 | 10 |
| [Target Manager, controllers, Event Viewer and Battery Monitor](target.md) | 474 | 347 | 99 | 0 | 8 | 13 | 7 |
| [Debugger and crash handling](debug.md) | 479 | 250 | 158 | 3 | 1 | 29 | 38 |
| Total | 2,188 | 1,255 | 694 | 11 | 9 | 149 | 70 |

**1,949 of 1,969 in-scope rows verified (98.98%).** Live and Offline both
count as verified. Partial and Blocked stay in the denominator. SDK limit and
Excluded are outside it. All four tables have zero Missing and zero Unverified
rows. Individual rows can group aliases or related operations.

For current [dump analysis commands](../../README.md#core-dumps-and-controller-captures),
use `vita-analyze core`, `vita-analyze gpucrash`, `vita-coreview` or `psp2ctrl`.
The historical evidence includes results from the former `parse_core.py`
reader. Its flags and output fields are specific to those runs.

The Target Manager cross-check maps all 352 methods and callbacks in the
shipped interop assembly to rows in the target, debugger and CPU inventories.
These include the 305 method headings in the v3.600 API reference. CLR
collection enumerators follow the collection's iteration entry. The command
cross-check covers the 70 `psp2ctrl` verbs from the guide and all 101 verb
names in the shipped executable. It also covers 31 full-mode `psp2run`
options and 17 compatibility-mode selectors.

The capture audit covers all 54 native GPU trace groups, the 14 stock GPU
replay requests, and the Razor and Sulpha profiling entry points in the SDK
headers. The CPU inventory checks the stock Occam command and option
descriptors, 32 DTrace CLI switch forms and 68 DTrace option names. The
debugger inventory checks the Core Dump Viewer's command dispatch and the
75 Core File API members it references.
The [Target Manager live check](../PARITY.md#protocol-owners) records protocol owner
names, registration ages and forced disconnects on `memoryhunter`.

Read each state at the scope described in its evidence column.

| State | Evidence |
| --- | --- |
| Live | A DevKit run verified the stated operation. |
| Offline | Host tests, saved captures or native readers verified the stated behavior. |
| Partial | The implementation or verified coverage covers some of the SDK operation. |
| Missing | The review found no Linux equivalent for the operation. |
| SDK limit | The stock SDK or the applicable DevKit firmware constrains the operation. |
| Unverified | The available evidence leaves the operation's behavior or coverage unresolved. |
| Blocked | The available implementation or native route is in place. Acceptance requires a specific unavailable device, configuration or original artifact. |
| Excluded | The operation falls outside the agreed scope. |

The goal covers the PS Vita DevKit. Windows GUI, Visual Studio integration,
compiled GXP replacement, DevNet, and Sony SDK symbol-store and source
catalogue integration are excluded. Local VitaSDK ELF symbolization is in scope.
