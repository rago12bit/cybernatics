# Sekurova 3.2.0 — release notes

Released 2026-12-31. Every change is in
[CHANGELOG.md](https://github.com/rago12bit/cybernatics/blob/main/CHANGELOG.md), under 3.2.0.

> **Upgrade if more than one person uses your Sekurova.** 3.1.0 let someone with a role on one project
> triage another project's Issues, and let a Member or a CI token change retention and integration
> settings.
>
> **Still not measured:** no usability study with real users has run, no fix or triage answer has been
> checked against a real model, and whether every merge is right waits for hand labels.

## Bulwark is now Sekurova

Same product, same code, same licence, new name. The command is `sekurova`, settings start with
`SEKUROVA_`, new API tokens start with `sekurova_`, and the images, Helm chart, VS Code extension and
metrics are renamed too. Tokens, settings, plugins, `.bulwarkignore` files, domain checks and the
`bulwark` command from before keep working. The database and its volumes keep their old internal names, so
no data moves. [Why, and the full list](adr/0060-renamed-to-sekurova.md)

## Highlights

**Permissions hold where they should.** A role on one project stays in that project. Only an administrator
can change retention, integration settings or which scanner plugins may run.

**The API limits what a caller can do to it.** 600 requests a minute per token or session, a brake on
guessing credentials, and a size limit on every request body, applied before sign-in is checked.
[Rate limits](identity.md#rate-limits)

**Integration secrets are encrypted in the database** once `SEKUROVA_SECRETS_KEY` is set.
[Data protection](data-protection.md#integration-secrets-in-the-database)

**The supply chain is pinned.** Every image is pinned by digest, Sekurova's own images are built on your
machine and never pulled, the app image installs a hash-pinned set of packages, and a plugin runs the
exact image its signature covers.

**Clearer screens.** Every page of a project carries its name and tabs, the projects list shows each
project's state, and a finished scan puts its findings first. You can also start a scan of a GitHub
repository from the home page.

**Sign in with any Google account,** for people an administrator has added.
[Sign-in and roles](identity.md)

## Fixes worth knowing about

- **Issues are no longer closed by a scan that saw nothing.** A failed Nuclei run, a web target that was
  down, and a targeted retest in the Compose stack each marked Issues fixed when nothing had changed. If
  you used DAST campaigns or retests on 3.1.0, scan again to reopen any that were closed wrongly.
- **Advisories with a GIT range** are matched by their version ranges too, so versions missing from an
  advisory's list are no longer reported as not affected.
- **Typosquat detection** no longer flags ordinary short package names (63 false findings on NodeGoat, now
  none).
- **SARIF imports** keep each dependency advisory its own Issue and match a scan's.
- **Live scan pages** update on Postgres and for people signed in with SSO.
- **Slack digests** are no longer sent again on every run.
- **Server-side scans** keep the code along a taint path.

## Upgrading

1. Back up the database.
2. In an existing Compose install, run `./scripts/init-env.sh`: it renames the `BULWARK_` settings in `.env` to
   `SEKUROVA_` and changes no value. With Helm, set `nameOverride: bulwark`, or the upgrade starts with empty
   volumes.
3. Rebuild every image: `docker compose --profile scanners build`. Gitleaks is now built here like the
   other scanners, and an image that is missing is an error, not a download.
4. Start it: `docker compose up -d`. Migration 0052 runs with it, and merges duplicate "ci" and "import"
   engagements into the oldest one of each project. Elsewhere, run `alembic upgrade head`.
5. To encrypt integration secrets, add `SEKUROVA_SECRETS_KEY` (`openssl rand -hex 32`) to `.env`, restart the
   API and the worker, then run `docker compose exec api sekurova secrets encrypt-stored` once. Keep a copy
   of the key: without it those secrets have to be entered again.

What may behave differently:

- Everyone who signs in with SSO signs in once more: the session cookie has a new name.
- Prometheus metrics are `sekurova_*`. Import the dashboard again, and change any alert that names a
  `bulwark_*` metric.
- GitHub code scanning shows results under a new tool, "Sekurova". Alerts filed under "Bulwark" are not
  updated any more: delete that tool's analyses, or close them.
- The VS Code extension has a new id and its settings start with `sekurova.`: uninstall the old one and set
  them again.
- Tokens that changed retention or integration settings, or allowed plugins, now need `org:admin`.
- More than 600 requests a minute from one token is answered 429. `SEKUROVA_RATE_LIMIT_PER_MINUTE` changes the
  limit. Behind a reverse proxy, set `FORWARDED_ALLOW_IPS` to its address.
- A new web target must be a domain name, and its ownership file must be served over https from a public
  address.
- A SARIF file exported by 3.1.0 or earlier imports as new Issues: export it again.
