# SUTD attendance — candidate Heroku portal with whole-record capture

This candidate updates the **existing** `sutd-attendance` app at
`https://sutd-attendance-bddd96522da2.herokuapp.com`. Keep its existing managed
PostgreSQL database, accounts, passwords, enrolled browser keys, classes and
attendance history. Do not create another database or run administrator bootstrap
for an already working installation. AI inference and classroom playback remain
on Lucas Pi 5; the Pi connects outward to this HTTPS address.

This folder is the website/API source. It must contain no training audio,
datasets, tests, evaluation reports, real databases, invitation tokens, private
keys or model weights. The updated Pi runtime is distributed separately in an
owner-authorized encrypted package. The old Pi runtime cannot decode the new
variable-position recording protocol simply by changing its server address.

## Activation gate and preserved default

`ATTENDANCE_V2_ENABLED=0` is the default. This keeps the original V1 capture flow.
The new whole-record flow requires **all** of the following before activation:

- An updated Pi worker and verified temporal model/rule export with matching
  exact identities on the Pi and server.
- Verified database capacity and a deliberately configured raw recording budget.
  Setting a logical budget does not allocate extra managed database storage.
- Browser, native Pi audio, stop-event recovery and actual workload checks.
  Software tests and generated-noise accuracy are not physical classroom or
  100-student throughput measurements.

If V2 is enabled but storage or model configuration is missing, the UI reports
it as unavailable. It does not silently accept V1 submissions in a V2 round.
Explicit V2 selection replaces the legacy capture flag: V2 can run with
`ATTENDANCE_CAPTURE_ENABLED=0` once its own gates pass. Microphone headers,
feature flags, readiness, uploads and cloud admission use that same selection.
When selected V2 is unconfigured, an enabled legacy flag does not bypass it.
This document does not authorize live activation, purchases or deployment.
The receiver remains an experimental candidate for supervised engineering
trials with lecturer review, rather than an accepted unattended classroom
release. Keep both V2 activation gates off until a deliberate trial is approved.

## Existing Heroku configuration

Keep the existing `DATABASE_URL` supplied by Heroku and the existing private
`ATTENDANCE_BRIDGE_TOKEN`. Do not print either value or commit them to GitHub.
Keep `device.pem` and Cloudflare AES/signing secrets on the authorized Pi/owner
side; they do not belong in the cloud repository.

The exact homepage may be opened from an external link as a top-level browser
document. Cross-site API calls, embedded frames and state-changing requests
remain blocked. Use the configured HTTPS origin; the navigation exception does
not permit a different Host or a mismatched Origin header.

| Name | Value |
| --- | --- |
| `ATTENDANCE_ORIGIN` | `https://sutd-attendance-bddd96522da2.herokuapp.com` |
| `ATTENDANCE_PI_DEVICE_ID` | Single ID (`pi-classroom-01`) or comma-separated list (`pi-classroom-01,pi-classroom-02`) |
| `ATTENDANCE_BRIDGE_TOKENS` | Optional JSON map `{device_id: token}` overriding `ATTENDANCE_BRIDGE_TOKEN` per Pi |
| `ATTENDANCE_CAPTURE_ENABLED` | `1` |
| `ATTENDANCE_PLAYBACK_MODE` | `pi_alsa` |
| `WEB_CONCURRENCY` | `1` |
| `OPENBLAS_NUM_THREADS`, `OMP_NUM_THREADS`, `MKL_NUM_THREADS` | `1` |
| `ATTENDANCE_MIN_SCORE_RAW` | `0.5` for the unchanged V1 rule |
| `ATTENDANCE_V2_ENABLED` | `0` until the gates above pass |
| `ATTENDANCE_V2_STORAGE_READY` | `0` until actual storage is verified |
| `ATTENDANCE_V2_STORAGE_BYTES` | Logical reservation budget; default `4294967296` |
| `ATTENDANCE_V2_MODEL_ID` | Exact SHA256 of the final exported manifest file |
| `ATTENDANCE_V2_RULE_ID` | Exact SHA256 of the final operating rule file |
| `ATTENDANCE_V2_MIN_SCORE_RAW` | Default `0.5`; a new raw score, not a calibrated probability |
| `ATTENDANCE_V2_WAIT_SECONDS` | Default `300`; maximum `300` |
| `ATTENDANCE_V2_UPLOAD_SECONDS` | Default `180` after confirmed playback finish |
| `ATTENDANCE_V2_TAIL_SECONDS` | Default `0.5` of real recorded sound after observed finish |

Use the separately supplied owner upgrade guide for the verified model and rule
IDs. In the Pi ZIP's public `locked-v2/launch.json`, `model_manifest_sha256`
must equal `ATTENDANCE_V2_MODEL_ID`. The encrypted runtime manifest is inside
the payload; there is no outer `model_identity.json` file in the Pi ZIP.
The provided operating rule ID is
`f5eb652831322576b3af338ec4158fd888de0f4eddec0ea7ef420f8b3bffe528`.
Never use an invented hash or the old fixed-slot model identity. Changing a
cutoff affects subsequently prepared rounds, whose cutoff is immutable and
included in the student's signed seal payload. A cutoff of `0.5` does not mean
50 percent probability of correctness. Real classroom calibration is still
required.

Do not set a local model path on Heroku. Exactly one web process is required.
PostgreSQL connections remain bounded to 12 per process; bounded upload/sealing
slots can return a retry response under load. Changing app.json alone does not
update config vars on an existing GitHub-connected app.

At 48 kHz, 330 seconds of mono PCM16 occupies 31,680,000 bytes per student
before the 44-byte WAV header. A cohort of 100 can reserve about 3.17 GB of raw
bytes before PostgreSQL/WAL/backup overhead; at 32 kHz it is about 2.11 GB.
The default 4 GiB reservation budget is **not proof** the current add-on has
that much free capacity. The server refuses a reservation if the configured
budget or 100-active-recording limit is reached. A cancelled recording keeps
its audit/result identity but releases its raw byte reservation; use a fresh
round to record again after cancellation.

For an initial supervised one-student trial, an owner can choose a logical
budget of `33554432` bytes (32 MiB), which admits one full 330-second recording
at any supported rate. First confirm that actual free database capacity covers
that raw allocation **plus** database/WAL overhead and existing data. Increase
the cohort/budget only after measuring actual usage and confirming capacity;
do not turn on the storage-ready flag solely because a config value was saved.

## Email sign-in and password recovery

Under **Your account**, every signed-in role can change its email by entering
the new address and current password. A changed address ends that account's
sessions; sign in again with the new email using the same registered browser.
Submitting the current address leaves the session unchanged. This does not send
an email or prove mailbox ownership. Sender setup for password recovery remains
separate below.

Administrator-issued access invitations have no time limit. Each code is bound
to its account and can be used once. Issuing a replacement or resetting browser
access invalidates the earlier code. Previously used, revoked or already-expired
codes remain invalid after this update. An invitation still requires the
account password and the normal browser-enrollment proof.

Administrators can select entries in **Activity** and choose **Delete selected**,
or use an entry's **Delete** button. **Delete all** includes older entries beyond
the visible page and leaves entries added after the view loaded. Confirmation moves those entries to
**Deleted**. Select that view to restore individual or selected entries. Original
event contents and timestamps are retained; deletion and restoration are
recorded as new activities. Select all applies to the displayed entries only.

This update adds Activity visibility and attendance history tables and upgrades the managed
database from schema 4 to schema 5 without recreating accounts, classes,
attendance or enrolled browser keys. Keep a completed managed backup before
upgrading. After upgrade, retain the schema-5-compatible backend when reverting
website styling. Earlier complete schema-4 server packages will reject the newer
database; they are not a full-runtime rollback. Do not restore an older database
merely to change the website's appearance.

### Session attendance history

Reuse the same class for each meeting and open a new session for each date.
Closing a session records an absence for each rostered student who sent no
recording. Submitted recordings keep their verification outcome, and an
existing lecturer decision takes precedence. Students can filter their
closed-session history by Singapore dates and request one lecturer review of an
absence per session. The assigned lecturer sees pending requests in **Class
sessions** and can resolve them using **Review attendance**.

Attendance CSVs include the class, session name, and Singapore date and time.
Older sessions retain recorded attendance and manual decisions. Automatic
absences are applied to sessions closed with this update, using the roster at
the time of closure.

New accounts use their email address to sign in. Existing account identifiers
continue to work until the account's email is updated. That update
retains the account ID, registered browser, classes and attendance, but ends its
sessions so the person signs in with the new address. Only an administrator can
replace a registered browser. Changing or recovering a password retains it.

People can change their password in Your account by confirming their current
password. A successful change ends every session for that account. Forgotten
password recovery uses a six-digit emailed code valid for ten minutes and five
attempts; requesting another code invalidates the earlier one. Recovery does not
automatically sign the person in or register another browser.

Email delivery is **off by default**. Until a working SMTP service is configured,
the page reports that email recovery is unavailable. No service has been
provisioned and no sender credentials are included in this source. Configure
these private environment variables only when ready to enable real delivery:

| Name | Required value |
| --- | --- |
| `ATTENDANCE_RESET_EMAIL_ENABLED` | `1` to enable; otherwise leave off |
| `ATTENDANCE_SMTP_HOST` | Your SMTP provider's hostname |
| `ATTENDANCE_SMTP_PORT` | Provider's TLS port, normally `587` or `465` |
| `ATTENDANCE_SMTP_MODE` | `starttls` for explicit TLS or `ssl` for implicit TLS |
| `ATTENDANCE_SMTP_FROM` | Sender email approved by the provider |
| `ATTENDANCE_SMTP_USERNAME`, `ATTENDANCE_SMTP_PASSWORD` | Provider credentials, both supplied or both absent |
| `ATTENDANCE_PASSWORD_RESET_SECRET` | A separate random 32-byte secret encoded as 64 hexadecimal characters |

Keep the reset secret stable across restarts and the same on every instance;
changing it invalidates pending recovery codes. Do not reuse a database password,
bridge token or Cloudflare encryption key. Delivery requires a provider that
permits the chosen sender and a working network connection. TLS certificate
verification is enforced. Actual delivery and provider configuration still need
an owner-controlled test before enabling email recovery for students.

Password recovery adds two recovery tables and an index to the existing
SQLite/PostgreSQL schema; they do not recreate users or replace the database.

## Candidate deployment and data preservation

Use the existing private repository. The repository root must contain
`.python-version`, `Procfile`, `requirements.txt`, `signal_contract.json`,
`attendance/` and `web/` directly. Upload only allowlisted runtime source;
never upload the owner work directory or old Pi ZIP.

When approved for deployment, finish/drain any current V1 round first. Keep V2
disabled while updating the server and Pi. Normal startup checks the existing
schema and adds separate versioned V2 tables transactionally; it does not reset
old rows or browser keys. Unsupported schema markers fail closed. An explicit
nonsecret schema/configuration check is:

```sh
heroku run --app sutd-attendance "python -B -m attendance.cli initialize"
```

There is no `check-config` subcommand. Do not run `bootstrap-admin` or
`reset-device` for a routine update. A normal server restart revokes active
sessions as in the existing prototype; users sign in again using their enrolled
browser. Passwords, registrations, five-minute account-switch records, classes
and attendance history are preserved. Sessions remain 30 minutes and the
separate account-switch block remains five minutes.

Only after final identity/storage validation should an owner deliberately set
the V2 gates and start the matching Pi worker. Inspect `/health/ready` and the
authenticated V2 information view. Readiness confirms current software/device
state; it does not confirm a sound was audible in the classroom.

## Whole-record operation

1. The lecturer creates/opens the existing class lesson and prepares a V2 round.
2. Each student chooses Start listening. The browser reserves bounded storage,
   captures the **whole** recording locally and reports real progressing frames.
   Supported capture is mono PCM16 at 32/44.1/48 kHz. There is no file picker.
3. The lecturer starts the ready cohort, then requests once-only Pi playback.
   Only admitted reserved recordings can upload. Playback is refused if any
   admitted recording cannot still cover the bounded playback job plus tail.
4. The Pi acknowledges software playback completion durably. Completion is
   separate from cancelling/closing the round. Phones observe the authenticated
   completion and record the configured real tail; they need not stop at an
   identical wall-clock instant. A missed event remains bounded by 330 seconds.
5. The browser uploads immutable 262144-byte PCM chunks with identical retry
   support, then signs the complete ordered manifest using its enrolled key.
   The server binds it to account, browser, credential generation, original
   session, round, model, rule and cutoff before queueing inference.
6. The Pi downloads bounded binary WAV ranges, verifies the complete audio
   digest, and runs one resident temporal model. It receives no expected code.
   Python compares the decoded four digits with the private lesson code and
   applies the round's raw cutoff. Unknown/incomplete/ambiguous/error results
   require rejection or lecturer review; they do not become guessed matches.

The post-finish upload deadline is normally 180 seconds and never extends the
original sign-in. A provisional deadline shown before completion is not a stop
signal. The same admitted account/browser/session is required for new upload
actions. An identical already accepted seal can recover its original receipt;
the restricted signed receipt flow supports result recovery after sign-in
expiry. Changing accounts, resetting a key or deactivating an account does not
create another authorized recording.

The worker renews a 90-second inference lease within a 900-second processing
deadline. Lost inference workers can be fenced/released; physical playback is
never automatically replayed. If completion is uncertain or playback fails,
close the round and prepare a fresh one. Do not reuse an old recording or pad
missing audio. Completed raw bytes are eligible for removal after one hour;
expired/cancelled unsealed audio is released earlier, while bounded result and
audit records remain. Cleanup runs on subsequent activity rather than promising
an exact wall-clock deletion timer. Use PostgreSQL backups for durable records.

## Rollback and limitations

Keep the original cloud source and encrypted V1 Pi package. To roll back, stop
admitting new recordings, finish or explicitly cancel open rounds, drain or
resolve accepted V2 jobs, and stop the V2 Pi worker. Set `ATTENDANCE_V2_ENABLED=0`
and restart with the matching original V1 worker. Do not run competing workers
or reuse an unclosed V2 round. The additive V2 tables may remain in PostgreSQL;
do not drop them or restore an older database over current attendance records.

Directly reverting to an older source revision while V2 jobs are active is
unsupported. The candidate's V1 worker excludes V2 chunk-only jobs. Database
durability does not make unuploaded phone-local recordings survive closing or
clearing that browser. Backgrounding a phone can interrupt recording. Live
relay and a compromised Pi/browser remain outside a claim of proven physical
presence. Never log the private four-digit code or a deterministic playback
audio hash; the small code space makes such hashes enumerable.

