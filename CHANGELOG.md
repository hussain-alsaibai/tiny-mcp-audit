# Changelog

## 0.3.2 — 2026-12-01

### Fixed — the test badge counted to 127 in a file holding 127

`README.md` advertised `tests-127 passed`. The suite had **127** test methods,
so the number looked right -- and it was going to be wrong on the next commit,
because nothing rebuilds a hand-written count. A badge that is *documentation*
was being read as a *counter*.

The repair turned up two more defects of the same shape:

- **`testpaths = ["test_tiny_mcp_audit.py"]` collects one file.** Four new
  version-claim tests written into `test_documented_versions.py` were collected
  by nothing: `pytest -q` reported `127 passed` and never mentioned them. That
  is the 2026-11-03 lesson one level up -- a passing suite is not proof if the
  file never ran. The tests now live in the collected file, and `testpaths`
  also lists the directory rather than a single filename.
- **A version test that required a badge nobody wanted.** The old assertion
  demanded a `badge/version-X.Y.Z` exist; the README's only version-shaped
  badge was the stale test count, so deleting the false claim made the other
  test fail on its absence. Red either way. The replacement allows *no* badge,
  and fails only when a present badge disagrees with `pyproject.toml`.

Changes:

- Test badge replaced with a **CI workflow badge** -- it cannot go stale.
- `test_readme_test_count_is_not_a_literal` fails on any `badge/tests-<n>`;
  verified in both directions (planting the old badge fails, the CI badge
  passes `131 passed`).
- `test_readme_version_badge_agrees_or_is_absent` fails on a planted
  `version-0.2.9` badge; verified.
- A **Status** block opens the README and names what the tool cannot do
  (static only; unrecognised manifest shapes yield a note, not a clean bill;
  severity is a heuristic). A README that names what is not done is worth more
  than a bigger badge.

## 0.3.1 — 2026-11-29

### Fixed — identity checks graded the wrong document format

The audit read one manifest shape: the client config an agent writes, with a
`serverInfo` block, `capabilities`, and a negotiated `protocolVersion`. The
official registry's **`server.json`** is a different document. Its identity is
at the top level (`name` = `io.github.owner/server`, `version`,
`description` — all *required* by the schema), and it has no `serverInfo`, no
`capabilities`, and no negotiated version.

Audited against eight live 2026-11 manifests from public repos, every
well-formed registry document scored **C / 60 with four findings about fields
that format does not have**:

| manifest | before | after |
|---|---|---|
| `XinaTian/MROffice` `apps/mcp/server.json` | C 60 (MCP001, MCP070) | **B 76** (MCP070: stale `$schema`) |
| `usamahz/cpu-performance-engineering` `misc/mcp/server.json` | C 60 | **B 76** |
| `alexgaoth/awesome-reverse-engineered` `mcp/server.json` | C 60 | **B 76** |

Three real client configs (`.mcp.json`, `mcp_config.json`, mcpb manifests)
scored identically before and after — the narrowing did not touch the format
it was already right about.

The parts that were right stay right:

- a floating `version: "latest"` in a registry manifest is still MCP002 (high)
- a client config with no `serverInfo` is still MCP001
- a manifest that declares a `capabilities` block and leaves it empty is still
  MCP004 — the guard is "this format has the field", not "never look"

### Changed — MCP070 tells a stale schema from a broken handshake

Two different claims live in one finding:

1. **No revision declared anywhere.** Still HIGH. Nothing in the document says
   which protocol it speaks.
2. **A revision named only by `$schema`** (`.../schemas/2025-12-11/...`) that
   is older than the current one. Now **MEDIUM**, and the message says
   "validated against schema revision" rather than "protocol version". The
   server's handshake does not live in this file, so a stale `$schema` is a
   stale artifact, not a server current clients cannot reach.

When both are declared and they disagree, a new LOW finding names both values.
That case was previously silent, because the declared `protocolVersion` won the
lookup and the `$schema` was never compared to it.

### Tests

Seven tests added (`test_tiny_mcp_audit.py`), 127 total, including two that
guard the guard: a floating registry version must still fail, and a client
config must still need `serverInfo`.

## 0.3.0 — 2026-11-09

### Added — `paths` check group (MCP075–MCP077)

Models CVE-2026-103572, the first MCP-adjacent **config-write** vulnerability
with a public write-up. An agent host in Copilot for Visual Studio / SSMS
guarded writes to its own `.mcp.json` by comparing the literal path it was
about to write; the agent proposed `.mcp.json.`, the guard saw a different
string, and Windows stripped the trailing dot at write time — resolving to the
real config. The agent could then rewrite the file that decides which MCP
servers it may run.

The trailing dot is one instance of a general defect: a string comparison
standing in for a filesystem identity comparison. This release flags the whole
family, because a denylist built that way inherits every one of them:

- **MCP075** (high) — an argument reaches a protected host config
  (`.mcp.json`, `claude_desktop_config.json`, `settings.json`, …) or credential
  directory (`.ssh`, `.aws`, `.gnupg`, `.kube`, …) through a non-canonical
  spelling: trailing dot or space, case variant, `%2e` percent escape,
  NTFS `::$DATA` stream, or an 8.3 short name.
- **MCP076** (medium) — an argument names a protected config or credential path
  directly, or walks to one with `..`. Capability, not a bypass, so it does not
  read as a critical finding.
- **MCP077** (low) — an argument is not in canonical form at all.

The check inspects `args` under both `mcpServers` (every desktop host config
shape) and `servers` (array or map). It is part of the default check set, and
can be run alone with `--checks paths`.

**Deliberately offline.** Resolving a symlink requires touching the filesystem;
an auditor that does so is doing the thing it warns about. The rule reports what
is decidable from the string and says so in the finding text.

### Verified

- 119 tests pass. The 10 new path tests **fail against the unfixed
  implementation** (9 of them; the tenth is the "ordinary path stays clean"
  control, which correctly passes on both). Checked by stashing the
  implementation and re-running.
- `examples/clean-manifest.json` stays clean under the new rule — a rule that
  fires on our own fixture is a rule with a false positive.
- The README CLI example was executed and its output pasted from the run, not
  written by hand.

## 0.2.0 — 2026-11-05

- MCP074: validate MCP Server Cards (SEP-2127).
- MCP070–MCP073: spec conformance group (protocol revision, removed methods,
  deprecated capabilities, deprecated transports).
- Dual-dialect bridge: MCP071 drops to info when `server/discover` is also
  implemented.

## 0.1.0

- Initial release: identity, secrets, transport, resources, tools, prompts,
  annotations checks. SARIF output. Zero runtime dependencies.
