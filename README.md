# @shrug/imap

Provider-agnostic IMAP inspection and gated-write model for swamp, built on the
`imapflow` library. It pulls a mailbox's structure, message metadata, and (on
demand) full message bodies, and -- behind a dry-run gate -- applies keyword,
move, folder-creation, and cross-account copy (IMAP APPEND) changes.

It is a real typed primitive, not a shell/CLI wrapper: all IMAP traffic goes
through imapflow behind a single injectable client seam, so unit tests run
against a synthetic in-memory client and never touch a live server.

## Read methods (read-only)

Read methods open every mailbox with `readOnly: true` (IMAP EXAMINE, not
SELECT), so the server itself refuses mutation through the session.

- `listFolders` -- enumerate the folder tree (IMAP LIST) and attach each
  folder's message count and total size (IMAP STATUS). Writes a `folders`
  snapshot resource.
- `sync` -- fetch message ENVELOPES plus a fixed set of HEADERS ONLY (never
  bodies): From, To, Cc, Subject, Date, Message-ID, In-Reply-To, References,
  List-ID, List-Unsubscribe, List-Post, Reply-To, Auto-Submitted, Precedence --
  together with flags and size. Writes one `snapshot` resource per folder, each
  marked `headersOnly: true`. Fans out over multiple folders in one run.
  Arguments: `folder` (string or string array; defaults to `defaultFolder`),
  `limit` (cap the most-recent N messages per folder).
- `fetchMessage` -- the one read method that pulls FULL bodies, for a single
  folder per call (an IMAP UID is unique only within one folder + UIDVALIDITY).
  It uses a pre-fetch SIZE GATE: one `{uid, size}` fetch partitions the UID set
  against `MAX_BODY_BYTES` (1 MiB), then a single source fetch pulls only the
  under-cap UIDs -- never a per-UID loop, and an over-cap body is never
  buffered. Bodies decode with `postal-mime` into one `messageBody` record per
  UID (decoded headers, `text`/`html`, attachment METADATA ONLY, deduped
  http/https links, an `error` witness). Per-message decode is isolated so one
  malformed message cannot abort the batch. Arguments: `folder`, `uids` (array,
  capped at `MAX_FETCH_UIDS` = 25), optional `uidValidity` (fail-closed if it
  drifts). Caveats: stored `html` is UNSANITIZED (no renderer is in scope);
  `messageBody` records have a finite 30-day lifetime; over-cap messages report
  `truncated: true` with null bodies and the server-reported `sourceBytes`.
  Optional `persistRaw: true` (default false) ALSO captures each in-scope
  message's EXACT raw RFC822 source into a `rawSource` record -- the faithful
  input `append` consumes. The capture has its OWN whole-message cap
  (`MAX_RAW_BYTES` = 25 MiB), NOT the 1 MiB body cap, and does its OWN source
  fetch, so it captures the 1-25 MiB mail `messageBody` withholds; an over-cap
  message is WITNESSED (`withheld: true`), a server that returns no source is
  witnessed (`error: SOURCE_NOT_RETURNED`), never silently dropped. `rawSource`
  records carry `sha256` (content identity), `flags`, an absolute
  `internalDate`, and a finite 30-day lifetime; `sourceBase64` is never logged.

## Write methods (gated)

Every write method defaults to `dryRun: true`, which produces a would-affect
preview and mutates nothing. `dryRun: false` is the only mutating path. Writes
are UIDVALIDITY-guarded (fail-closed on drift), fan out a single STORE/MOVE per
group rather than looping per UID, and verify the result with a post-mutation
re-FETCH that surfaces any discrepancies. Mutating opens use an imapflow mailbox
lock and release (never CLOSE on a read-write box, which would implicit-expunge
`\Deleted` mail).

- `addKeywords` / `removeKeywords` -- STORE custom IMAP keywords (tags) across a
  UID set. Keyword grammar is validated (the `\`-flag namespace and non-ASCII
  are rejected).
- `move` -- MOVE a UID set to a destination folder; absent-from-source UIDs are
  reported in a distinct `missingFromSource` bucket.
- `applyTagPlan` -- read the latest `tagPlan` record from a
  `@shrug/mail-ontology` instance and apply it over the same safety core, fanned
  out by `(folder,
  keyword)` and `(folder, destination)` group.
- `createFolder` -- ensure a LIST of mailbox paths exist in one call (imapflow
  `mailboxCreate`), idempotent on `ALREADYEXISTS`, verified by a post-creation
  re-LIST. Mailbox-level, so it needs no UID/uidValidity machinery.
- `append` -- the ONE message-CREATING write: IMAP APPEND a staged raw-RFC822
  set INTO `destFolder` of THIS (destination) account, preserving each message's
  flags and INTERNALDATE. Cross-account by design -- the raw bytes come from
  `rawSource` records produced by a SOURCE instance (`sourceModel`; captured via
  `fetchMessage persistRaw`), read cross-model with `readModelData`, NEVER from
  this connection. COPY-ONLY: it never touches the source account. Key
  properties:
  - **Identity is sha256 CONTENT**, not Message-ID (a null/absent Message-ID is
    safe). The resolved set is de-duped by sha256 intra-batch, and any sha256
    already landed is SKIPPED (a re-run is safe).
  - **Cumulative, cross-run ledger.** The landed-content set is the UNION of
    `items[].sha256` across ALL prior `appended` records for a
    `(destModel, destFolder)` -- each run writes its evidence under a UNIQUE
    per-run key (never overwriting). The `appended` ledger is durable (infinite
    lifetime) >= the `rawSource` 30-day window, so ledger expiry can never
    reopen the duplicate window. `destModel` names THIS instance for that
    self-read.
  - **SINGLE-WRITER precondition on `destFolder`:** the ledger detects only this
    instance's own appends -- out-of-band / other-instance placement is NOT
    detected. The migration owns the dest folder, runs serial batches, with no
    concurrent append.
  - **Fail-closed on any non-full capture.** It demands a POSITIVELY-verified
    full capture per item (sha256 present AND error unset AND `withheld=false`
    AND `truncated=false` AND source present); ANY withheld / no-source /
    truncated / missing item refuses the WHOLE call (append 0). `dryRun=true`
    reports that as an explicit WILL-REFUSE verdict (offending uids + reasons)
    with no actionable `wouldAppendCount`, so the preview a human approves
    MATCHES what apply does. Also refuses on a `sourceUidValidity` mismatch and
    aborts before any append on an `expectedShas` mismatch.
  - **One APPEND per command.** IMAP has no multi-message APPEND, so `append`
    loops the APPEND (bounded by its OWN low cap `MAX_APPEND_UIDS` = 25, since
    each UID carries a full source payload, NOT the 1000-wide `MAX_UIDS`); it
    selects only the requested UIDs from the `rawSource` corpus. `\Recent` and
    `\*` are stripped from the initial flags (server-assigned / non-settable);
    stripped flags are witnessed. Verified by the APPENDUID (RFC 4315 UIDPLUS)
    re-FETCH; a server returning no UIDPLUS records the landing `unverifiable`
    honestly in `discrepancies[]`. On a mid-loop APPEND throw the record
    persists `appendedSoFar` + `error` before rethrowing.

  > **Backfill precondition (large migrations):** `readModelData` eagerly
  > materializes the source instance's whole `rawSource` corpus before `append`
  > selects the requested UIDs. `MAX_APPEND_UIDS` bounds only the per-call
  > append set, not what the read loads, so a large backfill MUST keep the LIVE
  > `rawSource` corpus small -- capture, append, and let the 30-day lifetime
  > expire each small window before staging the next. Residual duplicate windows
  > the ledger cannot catch at backfill time (a lost ack, a hard kill before the
  > ledger write, datastore-sync visibility between serial runs) are mitigated
  > by the per-run append-only ledger plus a `swamp data datastore sync --pull`
  > before each run.
  >
  > **Pre-backfill live verify (one unverified seam):** the capture-to-append
  > byte path is proven faithful at the unit level (the captured base64 is
  > decoded and byte-compared; `sha256` is computed over the same bytes), but
  > the real default adapter hands a `Uint8Array` to imapflow's `client.append`,
  > which is exercised by no unit test (the live dryRun is deferred). Before any
  > real backfill, run a live `append` dryRun/apply on a throwaway message and
  > re-FETCH its source, comparing the landed message's sha256 against the
  > captured `rawSource.sha256`, to confirm the adapter preserves the exact
  > bytes. (A separate pre-existing caveat: like `messageBody`/`attachment`,
  > `rawSource` keys on `folderSlug(folder)`, so two source folders that
  > collapse to the same slug would share a key -- a theoretical collision
  > inherited from the existing keying scheme, not specific to append.)

## Example

Snapshot a folder's headers, then pull two full bodies from it (read-only):

```
# Enumerate folders with counts/sizes
swamp behavior run @shrug/imap sync <instance> --input folder=INBOX --input limit=50

# Fetch full bodies for specific UIDs in one folder (size-gated, EXAMINE)
swamp behavior run @shrug/imap fetchMessage <instance> \
  --input folder=INBOX --input uids='[101, 102]'

# Preview a keyword tag write without mutating (dryRun defaults true)
swamp behavior run @shrug/imap addKeywords <instance> \
  --input folder=INBOX --input uids='[101]' --input keywords='["cat/finance"]'

# Cross-account copy: (1) capture raw source on the SOURCE instance, then
# (2) preview an APPEND into the DEST instance (dryRun defaults true, zero mutation)
swamp behavior run @shrug/imap fetchMessage <source-instance> \
  --input folder=INBOX --input uids='[101, 102]' --input persistRaw=true
swamp behavior run @shrug/imap append <dest-instance> \
  --input destFolder=Archive --input destModel=<dest-instance> \
  --input sourceModel=<source-instance> --input sourceFolder=INBOX \
  --input uids='[101, 102]'
```

## Configuration

Global arguments:

| Field           | Required | Default | Notes                                       |
| --------------- | -------- | ------- | ------------------------------------------- |
| `host`          | yes      | --      | IMAP server hostname, e.g. imap.example.com |
| `port`          | no       | `993`   | IMAP port (993 = implicit TLS)              |
| `user`          | yes      | --      | Mailbox login, e.g. user@example.com        |
| `password`      | yes      | --      | Sensitive; resolve from a vault via CEL     |
| `secure`        | no       | `true`  | Implicit TLS (true for 993)                 |
| `defaultFolder` | no       | `INBOX` | Folder scanned by `sync` with no `folder`   |

The `password` is marked sensitive and must be resolved from a swamp vault with
a CEL expression -- never inlined in the model definition:

```
password: ${{ vault.get("my-mailbox", "password") }}
```

The `password` global is the only secret; everything else (`host`, `port`,
`user`, `secure`) is plain connection configuration.
