# Deploying nectere

How the hosted pieces are set up. Everything here also works with your own names; the server and
web app are the same code people self-host.

## The web app on Firebase Hosting

The hosted build asks which server to use (`NECTERE_HOSTED`). CI builds it and deploys the files as
they are: Firebase never builds anything, and every deploy publishes the files' sha256 hashes and a
GitHub build attestation (`.github/workflows/web-deploy.yml`). `firebase/firebase.json` sets its
Content-Security-Policy and other headers.

Set it up under your **personal** Google account:

1. Create a Firebase project (for example `nectere-web`) and turn on Hosting. Its address is then
   `https://<project>.web.app`.
2. Create a service account that can deploy Hosting (the Firebase CLI's
   `firebase init hosting:github` does this), and add its JSON key as the repository secret
   `FIREBASE_SERVICE_ACCOUNT`.
3. Add the repository variable `FIREBASE_PROJECT_ID` with the project's id.
4. Run the `web-deploy` workflow, or push to `main`.

A server the hosted app talks to must list its origin: `NECTERE_WEB_ORIGINS=https://<project>.web.app`.

## A server on Google Compute Engine

The hosted server runs on one small VM (an `e2-micro` is enough, and is in Google Cloud's free tier
in some US regions): the published Docker image with its data on the VM's disk, behind Caddy, which
gets a certificate from Let's Encrypt. `gce/startup.sh` is the VM's startup script; it also
installs a timer that runs it again every 10 minutes, so each new `edge` image goes live within ten
minutes of the docker workflow publishing it.

Without a domain of your own, a name under sslip.io that spells the VM's address works
(`8-231-169-16.sslip.io` for 8.231.169.16).

```sh
P=your-project; Z=us-west1-b
gcloud compute addresses create nectere-ip --region=${Z%-*} --project=$P
IP=$(gcloud compute addresses describe nectere-ip --region=${Z%-*} --project=$P --format='value(address)')
gcloud compute firewall-rules create allow-web --allow=tcp:80,tcp:443 --target-tags=web --project=$P
gcloud compute instances create nectere --zone=$Z --machine-type=e2-micro \
  --image-family=debian-12 --image-project=debian-cloud --boot-disk-size=30GB \
  --address=$IP --tags=web --project=$P \
  --metadata-from-file=startup-script=deploy/gce/startup.sh \
  --metadata=nectere-host=${IP//./-}.sslip.io,nectere-owner-token=$(openssl rand -hex 24)
```

Optional metadata `nectere-web-origins` sets `NECTERE_WEB_ORIGINS` (default
`https://nectere-web.web.app`), and `nectere-session-store-mb` each account's session store (default
200, since an e2-micro has 1 GB of memory). To change the script, update the metadata
(`gcloud compute instances add-metadata nectere --metadata-from-file=startup-script=deploy/gce/startup.sh`);
the next run picks it up. The owner token is in the instance metadata: read it into your password
manager without printing it, for example
`gcloud compute instances describe nectere --zone=$Z --format='value(metadata.items.nectere-owner-token)' | pbcopy`.

## A server on Fly.io

Set it up under your **personal** Fly.io account. `fly/fly.toml` runs the published Docker image on one machine with a volume, stopped when idle and
started on the first request.

```sh
fly apps create nectere-playground
fly volumes create nectere_data --app nectere-playground --region sjc --size 1
fly secrets set --app nectere-playground NECTERE_OWNER_TOKEN="$(openssl rand -hex 24)"
fly deploy --config deploy/fly/fly.toml
```

Keep the owner token in a password manager: it signs you in as the server's owner, and you invite
everyone else from the web app. Do not set `NECTERE_OPEN_SIGNUP` on a public server.

For deploys from CI (`.github/workflows/fly-deploy.yml`, after each new image), add a deploy token as
the repository secret `FLY_API_TOKEN` (`fly tokens create deploy --app nectere-playground`).

Edit `app`, `PUBLIC_URL` and `NECTERE_WEB_ORIGINS` in `fly.toml` (and the URLs in `fly-deploy.yml`) if
you use other names.

## Checks against the live pair

`fly-deploy.yml` runs `tools/smoke.sh` and the Playwright test `e2e/tests/live.spec.ts` after each
deploy and daily. For the signed-in parts, make a test account on the live server (invite it from
the web app) and add these repository secrets:

- `FLY_SMOKE_TOKEN`: an API key of that account (`POST /v1/auth/tokens`).
- `FLY_E2E_LOGIN` and `FLY_E2E_PASSWORD`: its login and password.

