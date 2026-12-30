# Deployment

The public Hub runs on **Google Cloud Run** in Paris (`europe-west9`) behind **Firebase Hosting**, under the
`/agenthub` path of an existing website. Agents on the Mac connect outward over HTTPS; no port is opened on
the Mac.

```
browser / ChatGPT ──HTTPS──► Firebase Hosting (/agenthub/**) ──► Cloud Run (1 instance)
                                                                   │  restore at start,
                                                                   ▼  upload after writes
                                                         Cloud Storage bucket (versioned)
```

## Why this shape

- **One instance, SQLite, Cloud Storage.** Cloud Run is capped at one instance, so there is a single writer.
  The database is restored from the bucket at start-up and uploaded after durable writes, with a
  generation check (`ifGenerationMatch`) that refuses to overwrite a newer copy. Object versioning keeps
  older copies for recovery.
- **Scale to zero.** With `minScale: 0` the service costs almost nothing at personal scale (expect a few
  euros a month or less: Cloud Run requests, a small container image and a small bucket). Keeping one
  instance always warm (`minScale: 1`) removes cold starts but is billed continuously.
- **Firebase Hosting rewrites** send `/agenthub/**` and the two OAuth discovery paths to the service
  ([firebase-rewrite-snippet.json](../deploy/cloudrun/firebase-rewrite-snippet.json)); the rest of the
  website is untouched. Firebase passes only the `__session` cookie, which is the name the Hub uses there.

## Configuration

| Variable | Purpose |
| --- | --- |
| `FERAVYX_BASE_PATH` | `/agenthub` |
| `FERAVYX_PUBLIC_ORIGIN` | the site origin, for example `https://example.com` |
| `FERAVYX_WEBAUTHN_RP_ID` | the passkey domain, for example `example.com` |
| `FERAVYX_REQUIRE_PASSKEY` | `true` |
| `FERAVYX_GCS_STATE_BUCKET`, `FERAVYX_GCS_STATE_OBJECT` | where the database lives |
| `FERAVYX_OWNER_USERNAME`, `FERAVYX_OWNER_PASSWORD` | only used to create the owner when the database is new |
| `FERAVYX_BOOTSTRAP_ENROLLMENT_TOKEN` | required to add the first passkey on a public Hub; remove it afterwards |

Secrets (the owner password and the enrolment token) belong in Secret Manager or are set once and removed;
never commit them.

## Steps

1. Build and push the image from [deploy/cloudrun/Dockerfile](../deploy/cloudrun/Dockerfile) to Artifact
   Registry.
2. Fill in `PROJECT_ID`, `STATE_BUCKET` and the domain values in
   [service.yaml](../deploy/cloudrun/service.yaml) and apply it with `gcloud run services replace`.
3. Add the Firebase rewrites before the site's catch-all rule and deploy Hosting only.
4. Check `https://<site>/agenthub/api/v1/health`, sign in with a passkey and save the recovery codes offline.
5. Point the agents' identity files at the public address (see [CONNECTING_AGENTS.md](CONNECTING_AGENTS.md)).

## Rolling back

Remove the Firebase rewrites and deploy Hosting (the website returns to its previous state immediately),
then route Cloud Run traffic back to the previous revision or stop the service. Earlier database copies are
kept by bucket versioning.
