# SUTD attendance — Heroku portal

This is the cloud website/API variant for the owner-created app **sutd-attendance**, at **https://sutd-attendance-bddd96522da2.herokuapp.com/**. Accounts, browser enrollment, the submission queue and attendance records use Heroku PostgreSQL. AI decoding and the classroom speaker stay on **Lucas Pi 5**. The Pi connects outward over HTTPS; this arrangement does not require a Pi public IP, inbound port or Cloudflare Tunnel.

This source package contains no model-training datasets, evaluation reports, test cases, preloaded accounts, attendance records, installation keys or trained model weights. The separate Pi installation already contains the model in its encrypted bundle. Keep this source in an owner-controlled **private** repository. The deployment process does not make a claim about classroom accuracy or Raspberry Pi speed.

## 1. Keep the existing database

The owner reports the app's **Heroku Postgres Essential 0** add-on is provisioned. Check that exactly one such add-on appears in Resources. Heroku attaches its private connection string as `DATABASE_URL`; leave that value managed by Heroku. Do not paste it into source code, this document or a chat.

The proposed Basic web server is US$7/month and Essential0 is US$5/month at the preparation date, before other usage/taxes. The US$312 student allocation applies at at most US$13/month for24months, not312 spendable in one month. Other services/one-off commands also consume account usage. Confirm the actual invoice/offer; no zero-card-charge guarantee is made.

## 2. Prepare Lucas Pi 5 and its separate transport credential

Use the companion **attendance_pi_bridge_20261030** package and its README. It requires the existing Bookworm/Python3.11 installation to have completed. It reuses that exact encrypted model and Cloudflare startup authorization; no re-encryption or Worker registry change is needed.

The companion instructions create a separate random private `/etc/sutd-attendance/bridge.token`. Copy its value privately to the Heroku config var `ATTENDANCE_BRIDGE_TOKEN`. This token is for the cloud-Pi connection. The existing `device.pem` and Cloudflare AES/signing secrets stay out of Heroku and out of the source repository.

## 3. Set configuration in the existing Heroku app

Open Settings → Reveal Config Vars. Set the following names and values. This configuration must be supplied manually for an existing app: uploading `app.json` does not apply its values to an existing GitHub-connected app.

| Name | Value |
| --- | --- |
| `ATTENDANCE_ORIGIN` | `https://sutd-attendance-bddd96522da2.herokuapp.com` |
| `ATTENDANCE_BRIDGE_TOKEN` | Value from the Pi's private bridge.token file |
| `ATTENDANCE_PI_DEVICE_ID` | `pi-classroom-01` |
| `ATTENDANCE_CAPTURE_ENABLED` | `1` |
| `ATTENDANCE_PLAYBACK_MODE` | `pi_alsa` |
| `ATTENDANCE_MIN_SCORE_RAW` | `0.5` |
| `WEB_CONCURRENCY` | `1` |
| `OPENBLAS_NUM_THREADS` | `1` |
| `OMP_NUM_THREADS` | `1` |
| `MKL_NUM_THREADS` | `1` |

Keep the automatically supplied `DATABASE_URL`. Do not set local model/interpreter paths on Heroku. The model and raw cutoff remain the accepted baseline;0.5 is a raw decision score, not50percent calibrated correctness. One web process is required for this prototype's queue, rates and start-up policies. PostgreSQL connections are bounded to12 per process to leave room within the20connection test plan.

## 4. Upload only this cloud folder to a private repository

Create an owner-controlled private GitHub repository, for example `sutd-attendance-server`. Upload **the contents of this folder at the repository root**, including `.python-version`, `Procfile`, `requirements.txt`, `signal_contract.json`, `attendance/` and `web/`. Do not nest them one extra folder level. Do not upload the older Pi ZIP, credential, database, owner work folder or training assets.

In Heroku → Deploy, connect GitHub, authorize access to that private repository and select its branch. Review the source/configuration before **Deploy Branch**. This starts a billed runtime if a web dyno is enabled. Select **Basic** for the initial proposed test arrangement; no Redis, worker dyno, third-party add-on or cloud AI service is required. Do not enable automatic deploys initially.

Python is selected by `.python-version` as3.12; Heroku supplies the current supported patch. The Procfile binds to Heroku's `PORT` through the cloud server entry point. Access logging is disabled. Cloud-side numerical libraries render the existing challenge; they do not execute neural inference.

## 5. Start the Pi worker

After the cloud build is deployed and its config vars are set, follow the companion package's start command. With the Pi disconnected, the public login page can run, but `/health/ready` returns503 and automatic acoustic verification is unavailable. A current authenticated Pi heartbeat, exact model/rule identity and configured speaker are required before a lesson can broadcast and verify recordings. Speaker API availability is not an audibility guarantee.

## 6. Create the first administrator

Install/sign into the official [Heroku CLI](https://devcenter.heroku.com/articles/heroku-cli). Use a trusted operator terminal and run:

```sh
heroku login
heroku run --app sutd-attendance "python -B -m attendance.cli check-config"
heroku run --app sutd-attendance "python -B -m attendance.cli bootstrap-admin --login-name lucas-admin"
```

The second command initializes/checks the fresh PostgreSQL schema. Its `model_loaded:false` is expected because inference belongs to the Pi. Bootstrap prompts for a12–128character password and prints a private single-use invitation token valid for10minutes. Open the HTTPS website, choose **Register browser**, enter `lucas-admin`, that password and token, register, then sign in. No default password is shipped. One-off CLI commands are also billable Heroku compute usage.

Create lecturer/student accounts and browser invitations in the administrator portal. Existing30minute sessions, separate5minute account-switch block, one enrolled browser credential per account, and account/lesson locks remain enforced. This is browser credential binding, not physical-phone attestation.

If the invitation expires, deliberately issue a new one with:

```sh
heroku run --app sutd-attendance "python -B -m attendance.cli reset-device --login-name lucas-admin --reason supervised-recovery"
```

That clears this administrator's existing browser registration/sessions and preserves the password. Use a specific supervised reason during operation. Do not create another administrator merely to bypass recovery.

## Operation

The lecturer creates a class/lesson, enrols its students, prepares a round, asks students to start listening, then starts once-only Pi playback. Browser recordings are queued durably. The Pi receives only recording bytes for inference; the Python backend compares decoded digits against its private lesson code and enforces the signed raw cutoff. Lost/late playback is not automatically repeated; prepare a fresh round and provide lecturer help when needed. Automatic matches do not prove physical presence or prevent real-time relay.

View Heroku logs through More → View logs or `heroku logs --tail --app sutd-attendance`. Do not paste secret config values or private invitation/account data into shared logs. A normal dyno restart revokes active sessions and restarts pending inference processing as in the local prototype; captured state stays in PostgreSQL. Pi loss leaves jobs unavailable rather than marking attendance. Use Heroku Postgres backup facilities; the old local SQLite backup command is intentionally refused for cloud state.

Native Pi/ALSA, actual managed-Heroku startup, real phones, network delays, durability and50/100student capacity must be checked on their actual targets. Local software checks are not a classroom measurement. The original Pi-only server is preserved for rollback; keep its old database and encrypted bundle. For the cloud arrangement, use the cloud account/attendance database as the authoritative state and avoid running both classroom roles together.
