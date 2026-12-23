# pqfoundry-console

`crates/pqfoundry-console` is a host-only terminal console for the PQFoundry
provisioning ceremony. It drives `pqfoundry_ceremony::CeremonyCoordinator`
directly (no FFI) and never re-implements quorum, policy, attestation, or audit
logic: every verdict displayed comes from the ceremony crate.

Like the other host tools it is outside the `no_std` targets, the Miri/Kani
sets, and the firmware size budgets. It has no silicon behind it: the device
panel reads the same software device model the firmware model uses.

## Quick start

```bash
# Interactive console (needs a TTY)
cargo run -p pqfoundry-console

# Headless: same state, line-oriented, no raw mode or alternate screen
cargo run -p pqfoundry-console -- --plain

# Replay a script through the same reducer the TUI uses
cargo run -p pqfoundry-console -- --script ceremony.script --plain

# Custody-record JSON
cargo run -p pqfoundry-console -- --script ceremony.script --json
```

Non-TTY stdout, `--plain`, and `--json` never enter raw mode or the
alternate screen.

## Panes

| Pane | Contents |
| --- | --- |
| CEREMONY | Lifecycle state badge (`DRAFT`, `COLLECTING`, `APPROVED`, `REJECTED`, `EXECUTED`), `t-of-n` policy, rejection budget, transcript digest, audit head and verify status, last message |
| QUORUM | Approvals against threshold, remaining approvals, rejections, distinct signers, eligible custodians, `MET`/`NOT MET`, and `retry allowed` after a failed finalize |
| APPROVALS | One row per submitted approval: position, signer (short id), role, decision, attestation state (`pending`/`verified`/`invalid`), and `DUP` when a duplicate signer was refused |
| AUDIT | Head digest, chain verify status, and one row per entry: index, short digest, payload label, per-entry verify word |
| DEVICE (read-only) | Signing-index counter and reservation, OTP burned bits, PUF enrollment state, demo CSR digest and length, from the `pqfoundry-device` software model |
| EVENTS | Typed events and errors in order: `info`, `ceremony`, `quorum`, `policy`, `audit`, `attestation`, `device`, `error` |

At 80x24 the header, quorum, approvals, audit summary, and footer are drawn.
At 100x30 and above the device panel and events pane appear as well.

A failed quorum or policy check leaves the ceremony in `COLLECTING`. The state
badge then reads `COLLECTING (retry allowed)`; it is never shown as terminal.

## Keys

| Key | Action |
| --- | --- |
| `q`, Ctrl-C | Quit |
| `:` | Command prompt |
| `c` | Command prompt prefilled with `create t=2 n=3 ` |
| `b` | Begin collecting |
| `s` | Command prompt prefilled with `submit ` |
| `p` | Command prompt prefilled with `paste ` |
| `f` | Finalize; asks `y`/`n` before running |
| `x` | Execute; prompts for a digest prefix |
| `r` | Reject; asks `y`/`n` before running |
| `v` | Verify the audit chain |
| `e` | Export the custody record |
| `?` | Help overlay |
| Tab | Cycle focus: approvals, audit, events |
| Up/Down, PgUp/PgDn, Home/End | Scroll the focused pane |

`finalize` and `execute` cannot run from a key press alone: finalize needs the
`y` confirmation and execute needs a typed digest prefix (at least 8 hex
digits of the transcript digest). `reject` is also confirmed because it is
terminal.

## Commands

The `:` prompt and `--script` share one grammar; `#` starts a comment line in
a script.

```text
create t=2 n=3 [max-rejections=0] [serial=NAME] [epoch=1]
begin
submit FILE
paste signer=<32 hex> role=<role> decision=<approve|reject> attestation=<128 hex> [digest=<64 hex>]
finalize confirm
execute <digest-prefix>
reject confirm
verify
export [FILE]
help
```

`finalize`, `execute`, and `reject` demand the explicit `confirm` token or
the typed digest prefix in the grammar itself, so a script cannot perform
them accidentally.

### Approval records

One record per line, fields in any order. Roles are `custodian`,
`security-officer` (or `officer`), and `auditor`. With `digest` omitted the
approval binds to the current ceremony transcript. `submit FILE` reads every
non-blank, non-comment line.

The attestation is opaque signature material. The console checks it through
the ceremony crate's `ApprovalVerifier` boundary, displays only
`verified`/`invalid`, and never prints the bytes. The bundled
`ConsoleVerifier` is a demo: it accepts attestations whose first byte is
`0x42` and rejects everything else. A real deployment supplies the platform
ML-DSA verifier; this repository has no ML-DSA implementation.

## Headless behavior

`--plain` prints stable `key: value` lines for the same state the TUI shows:
ceremony header, quorum, approvals, audit entries, device panel, typed events,
message, and export result. `--json` prints the custody-record document
(`"format": "pqfoundry-custody/1"`) with digests, counts, labels, and
attestation *states* only.

Exit codes:

| Code | Meaning |
| ---: | --- |
| 0 | Clean run: every command succeeded |
| 1 | At least one command failed (including a retryable quorum failure) |
| 2 | Usage error, unreadable script, JSON failure, or terminal failure |

A retryable ceremony failure still exits 1 in a script: the ceremony can
continue, but the command did fail.

## Accessibility

Keyboard-only. Colour is optional (`NO_COLOR` or `--no-color`), `--ascii`
selects ASCII borders and gauge glyphs, and every state is a word, never a
colour alone. The layout is tested at 80x24 and 120x40.

## Limitations

- One ceremony per process; there is no persistence or resume.
- The device panel is read-only and backed by the software device model. No
  PUF, OTP, or accelerator hardware is attached, and no provisioning action
  is performed on it.
- The demo verifier does not implement ML-DSA, and this is not threshold
  signing: quorum counts distinct approvals.
- Not certified, validated, or silicon-tested in any sense. See
  [`assurance.md`](assurance.md).

## Example screen

Captured from a 120x40 terminal after `c` (create, prefilled `t=2 n=3`),
Enter and `b` (begin):

```text
╭CEREMONY──────────────────────────────────────────────────────────────────────────────────────────────────────────────╮
│state: COLLECTING   policy: 2-of-3   max-rejections: 0                                                                │
│transcript: e4b3e72199341dec..   audit-head: 64921f120a4c9265..                                                       │
│message: begin: state=COLLECTING                                                                                      │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
╭QUORUM──────────────────────────────────────────╮╭APPROVALS───────────────────────────────────────────────────────────╮
│[░░░░░░░░░░░░]  0 of 2 approvals                ││no approvals submitted                                              │
│remaining: 2   rejections: 0   distinct signers:││                                                                    │
│0                                               ││                                                                    │
│eligible: 3   submitted: 0                      ││                                                                    │
│status: NOT MET                                 ││                                                                    │
│last error: -                                   ││                                                                    │
╰────────────────────────────────────────────────╯╰────────────────────────────────────────────────────────────────────╯
╭AUDIT  head: 64921f120a4c9265..  verify: verified─────────────────────────────────────────────────────────────────────╮
│#   digest             label                verify                                                                    │
│0   13290440e0c11b34.. ceremony-created     ok                                                                        │
│1   64921f120a4c9265.. ceremony-begin       ok                                                                        │
╰──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────╯
╭DEVICE (read-only)──────────────────────────────────╮╭EVENTS──────────────────────────────────────────────────────────╮
│index: counter=0 reserved=-                         ││begin: state=COLLECTING                                        │
│otp: burned=0/256                                   ││                                                                    │
│puf: unenrolled                                     ││                                                                    │
│csr: 2cf48d14510b8962.. len=167                     ││                                                                    │
│note: software model, no hardware attached          ││                                                                    │
╰────────────────────────────────────────────────────╯╰────────────────────────────────────────────────────────────────╯
```

Pane meanings:

- **CEREMONY**: state badge, policy (`t-of-n`), max rejections, transcript
  digest, audit head and the last coordinator message.
- **QUORUM**: approval bar, remaining approvals, rejections, distinct signers,
  eligible/submitted counts and MET/NOT MET. A failed quorum stays
  `COLLECTING` with `(retry allowed)`.
- **APPROVALS**: signer, role, decision, attestation state and a `DUP` marker.
- **AUDIT**: append-only chain with per-entry verification and the chain head.
- **DEVICE (read-only)**: the software device model - index counter and
  reservation, OTP bits, PUF state, demo CSR. No hardware is attached and the
  console never signs or burns from this pane.
- **EVENTS**: typed log (ceremony, quorum, policy, audit, attestation, device,
  error).
