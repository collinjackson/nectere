# Deploying nectere

How the hosted pieces are set up. Everything here also works with your own names; the server and
web app are the same code people self-host.

## The web app on Vercel

The hosted build asks which server to use (`NECTERE_HOSTED`). CI builds it and deploys the files as
they are: Vercel never builds anything, and every deploy publishes the files' sha256 hashes and a
GitHub build attestation (`.github/workflows/web-deploy.yml`). `vercel/vercel.json` sets its
Content-Security-Policy.

1. In Vercel, create a project (any framework setting; it only serves files), and an access token.
2. Add the repository secrets `VERCEL_TOKEN`, `VERCEL_ORG_ID` and `VERCEL_PROJECT_ID` (the two ids are
   in the project's settings, or in `.vercel/project.json` after `vercel link`).
3. Run the `web-deploy` workflow, or push to `main`.

A server the hosted app talks to must list its origin: `NECTERE_WEB_ORIGINS=https://<project>.vercel.app`.

## A server on Fly.io

`fly/fly.toml` runs the published Docker image on one machine with a volume, stopped when idle and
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

Edit `app`, `PUBLIC_URL` and `NECTERE_WEB_ORIGINS` in `fly.toml` if you use other names.
