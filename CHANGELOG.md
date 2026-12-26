# Changelog

Changes to the sbomix CLI, the GitHub Action and the self-hosted API.

## Unreleased

### Fixed

- Self-hosted API: the sign-in cookies have new names that start with `__Host-`, which browsers only take from the API's own host. Everyone has to sign in again once after the update. With `NODE_ENV=development` the names stay as they were.

## 2.6.1 (2026-12-26)

### Fixed

- GitHub Action: the upload to the API works with `format: cyclonedx`. It needed the SPDX file as well and failed without it. With `format: spdx` the error now says what to change. An SBOM left over from before the scan is no longer uploaded.
- GitHub Action: the scan result is kept in the runner's own temp folder. It was a fixed file in `/tmp`, so two jobs at once on the same self-hosted machine could read each other's result.
- Dashboard and `/api/v1/report`: `critical` and `high` count a finding once, even if several apps have the package. They counted it once per app. A finding with a VEX statement `not_affected` is no longer counted. The numbers per app in the app list are stored with each upload and still include it.
- `/api/v1/apps/:name/components`: `max_severity` is the most severe open finding. It was the last one in alphabetical order, so a package with a critical and a low finding was `LOW`.
- `/api/v1/apps/:name/diff`: `from` and `to` have to be SBOMs of that app.
- AI explain: when an app has more than 1,000 findings, the least severe ones are left out. Critical ones were left out first.
- Self-hosted API: the dashboard's session only works for changes made from the dashboard itself. A dashboard on another address needs `CORS_ORIGIN`, as before. If your proxy changes the `Host` header, set `APP_URL` to the address people open.
- Self-hosted API: login, sign-up and key recovery answer before the mail is sent, so a problem with it is only in the server's log. Calls to the mail provider and to GitHub sign-in stop after 10 seconds.

## 2.6.0 (2026-12-25)

### Fixed

- A lock file entry that isn't a package name or version, such as part of a link, is listed as `unknown` in more cases. A homepage is only listed when it is a web address.
- Packages that were missing or couldn't be matched:
  - Pipfile.lock: packages in the project's own categories, such as `docs`, are listed, with scope `optional`.
  - pom.xml: a character written as a number, such as `log4j&#45;core`, is read. A version range is `unknown`, so the package counts as not checked. It was listed with the range as its version, and nothing was found for it.
  - go.mod: a module from codeberg.org, gitea.com, git.sr.ht or golang.org/x that is replaced by a folder is no longer taken for one of your own because the host is the same.
  - package-lock.json: your own packages without a version are listed, and linked to their `devDependencies`. Your own packages no longer lower the quality score.
  - An image that is used by tag and by digest is listed as two. An image with a digest now has it in its PURL, so in a diff with an older SBOM it shows up as removed and added once.
- SPDX: a license that isn't on the SPDX list, such as `UNLICENSED`, gets a `LicenseRef-` id with its text in the document. It was written as if it were an expression, which strict tools reject.
- CycloneDX: a file signed through `signingKeys` follows the schema, and the signature covers the whole file. The post-quantum signature is only in `aibom.json`. A key that isn't Ed25519 is an error.
- The agent trust report checks a package that is listed both as your own and as installed.
- Self-hosted API: your own package can have the name and version of a public one, such as `utils@1.0.0`. The two shared one row per org, so an app with your own package could show the vulnerabilities of the public one from another app. They have separate rows now, starting with the next SBOM of each app. Run `deploy/migrate_012_own_components.sql` right before you start the new version: the API can't store SBOMs without it, and the old version can't store them after it. A VEX statement made for your own package stays with the public one: the file has a query that lists them.
- Self-hosted API: when several SBOMs of an org came in at once, storing the OSV results of one could fail, and its counts stayed at 0. An upload could fail with a 500 as well.

## 2.5.0 (2026-12-25)

### Fixed

- The CycloneDX and SPDX files follow the official schemas, and the tests check that now. A strict tool could reject the old ones:
  - Checksums are in hex. For npm, Go and NuGet packages they were in base64, as in the lock file. One with the wrong length for its algorithm is left out, and gets no points in the quality score.
  - CycloneDX: when one advisory affects several packages, each entry has its own `bom-ref`. They all had the same one.
  - SPDX: packages with similar names, such as `string_decoder` and `string-decoder`, no longer get the same id.
  - CycloneDX: a license like `MIT OR Apache-2.0` is an `expression`, and one that isn't an SPDX id is a `name`. Both were written as an `id`.
  - CycloneDX: an AI model names its datasets with `ref`, and a benchmark score of 1 or less has no extra field.
- Rust: packages are linked to their dependencies. `Cargo.lock` gives a version only when there are several, and without one the link led nowhere in CycloneDX and was missing in SPDX.
- Poetry: a dependency is found when its name is written another way (`typing_extensions` and `typing-extensions`). An optional one that isn't in `poetry.lock` gets no link.
- API: a license expression in an uploaded SBOM is saved. It was ignored.
- One odd value no longer stops the whole scan. A package without a usable name or version in a lock file is listed as `unknown` and counts as not checked. Before, there was no SBOM at all for a `composer.lock`, `Package.resolved`, `packages.lock.json`, `Pipfile.lock`, `poetry.lock`, `Cargo.lock`, `pubspec.lock`, `go.mod` or older `package-lock.json` like that. Values of the wrong type in a model's `config.json`, an MCP config, or an answer from Hugging Face or OSV are left out, and so is a `FROM` line without an image name.
- An answer from OSV without a result for every package counts as incomplete, and so does an advisory that comes back without its content. It looked like a scan without vulnerabilities.
- npm: a package that isn't an object in `package-lock.json` is listed as `unknown`. It was missing.
- AI models: `datasets` in `config.json` or on Hugging Face can be a single name, and a model with several licenses on Hugging Face gets all of them. A restricted one among them is reported.
- AI: an empty MCP config or a Python package named `constructor` no longer removes all AI components from the SBOM.
- AI-BOM: an MCP server is listed by its program, host and package version. In `aibom.json`, `command` is the program without its path, `url` ends after the host, `version` is new and `args` is gone. A server named by a URL is listed by its host and a short hash. The API trims the server list of an older CLI the same way. It refuses AI reports from 2.4.0 and older when a name or version in them is in the old form: update sbomix and scan again.
- AI models: a model or dataset given as a link is listed by its address, and any other name ends before a `?key=value`. Only a Hub id is looked up on Hugging Face. A model name in an env file ends with its line, or before a second setting on it.
- AI reports: file paths start at the project folder. They were full paths, with the name of whoever ran the scan in them.
- AI: the warning about an MCP server without a fixed version (AI-010) is no longer missing when another argument contains an `@` and a number.
- Docker: when OSV can't check the packages of a base image, or a project has more base images than are looked up, the scan counts as incomplete. That also goes for `skip-vulns`, because base images are still looked up.
- A model card with very long lines or thousands of sections no longer holds up the scan.

## 2.4.0 (2026-12-25)

### Fixed

- An npm project's own packages (workspaces and linked folders) are listed with their real names instead of their folders, and linked to each other. In the CycloneDX file, the property `sbomix:localPath` gives the folder. Compared with an older SBOM, each one shows up once as removed and once as added. Own packages without a version are still left out.
- A package that `package-lock.json` lists with a backslash in its folder counts as not checked. npm on Windows installs it, but it was looked up under a wrong name.
- The quality score is lower for projects with a `requirements.txt` or a `pom.xml`. They aren't lock files and name only direct dependencies, but got the 25 points for lock files. In a project with several files, each one costs its share of the 25. A `pom.xml` keeps its points when `--resolve-maven` gets the whole dependency tree.

## 2.3.1 (2026-12-25)

### Fixed

- pnpm 9 and later: packages are read from `snapshots` too, which is the part pnpm installs from. If an entry has a `version` or a source that doesn't fit its key, both are listed, as for npm and Yarn. The version is `unknown` if a registry entry has a git or folder source.
- pnpm: in a file with several YAML documents, each one is read by its own format. A file with YAML that pnpm never writes, such as anchors or merge keys (`<<`), counts as incomplete.
- npm: dependency links in the SBOM point to the version that gets installed. With several versions in one `package-lock.json`, some pointed to the wrong one, and with lock files from npm 6 and older most pointed to nothing.

## 2.3.0 (2026-12-25)

### Fixed

- Vulnerabilities now have a severity. OSV's batch lookup returns advisory ids only, so the CLI, the Action and the hosted scanner rated every finding "unknown" and counted 0 critical, whatever was found. They now read each advisory for its score, CVE number, title and fix version. A finding is critical when its CVSS score is 9.0 or more (v3, or v4 when there is no v3 score), when the advisory itself says so, or when the package is known malware. **Builds can start failing on this version:** the Action's `fail-on-critical` (on by default) and the CLI's exit code 1 now work when a package has a critical vulnerability. Set `fail-on-critical: false` to report without blocking.
- Maven, NuGet, RubyGems, Packagist, pub.dev and Swift packages are checked for vulnerabilities. They were listed in the SBOM but never looked up, so a project with Log4j 2.14.1 showed none.
- Go: a project with a `go.sum`, which is nearly every one, listed no packages at all. The modules now come from `go.mod`, with the hashes from `go.sum`, and `replace` is followed. A module replaced by a folder has version `unknown`, unless it is one of your own. Before Go 1.17, `go.mod` leaves out most indirect modules, so those come from `go.sum`.
- pnpm 7 and older: `pnpm-lock.yaml` files with lockfileVersion 5 are read. Most of their packages were left out.
- `requirements.txt`: only `==` gives a package its version. `pyyaml<5.4` was checked as 5.4, and `>=` as the lowest version it allows. Those now have version `unknown`. Names with several extras (`celery[redis,sqs]`) are read too.
- Maven: dependencies declared in a build profile are listed. They were left out, so a critical Log4j there went unreported. A profile can also change the version of another dependency, and then both versions are listed. What a build without `-P` and with no profile switched on by the JDK or the system wouldn't have gets scope `optional`.
- Maven: a version set in `dependencyManagement` goes only to the dependency with the same type and classifier. A test-jar's version could replace the one of the jar itself, and hide its vulnerabilities. If a file sets two versions for the same package, both are listed.
- `--resolve-maven` (Action: `resolve-maven`) works. It never read what Maven found, so the SBOM had only the declared dependencies, with a message that mvn was missing. It now has everything in Maven's dependency tree, test dependencies included, and runs on Windows. Maven gets up to 10 minutes for each `pom.xml`, because the first run downloads a lot. When Maven fails, the message says so and the result has `vulnDataIncomplete: true`. It has that too if the project's own settings shorten the tree.
- Maven: a property that is set twice has its last value, as in Maven. Both were joined into a version that doesn't exist.
- SPDX: packages with scope `optional` are described by the document, like the others.
- The CycloneDX file no longer calls its package list `complete` (in `compositions`) when a package has version `unknown`, when a lock file was skipped, or for `requirements.txt` and `pom.xml`, which name only direct dependencies.
- Maven: version 2.10 is no longer read as 2.1. `${project.version}` and `${project.groupId}` can come from the parent.
- Packages without a version in the lock file are listed with version `unknown`. They used to be left out, and the scan looked complete. This covers unpinned lines and links in `requirements.txt` and `Pipfile.lock`, Maven versions set by a parent POM or a BOM, Swift packages pinned to a branch, and npm packages from git without a version. pub.dev packages from git are listed as well.
- When part of a `go.mod`, `requirements.txt`, `pom.xml`, `gradle.lockfile` or `Gemfile.lock` can't be read, such as a merge conflict or a `-r other.txt` line, the SBOM has one package named `unknown` for it and the result has `vulnDataIncomplete: true`.
- npm: a package installed under another name (`"colors": "npm:chalk@5.6.1"`) is listed and looked up by its real name, from `package-lock.json` and `yarn.lock`. pnpm lockfiles already were. For all three, the name and version come from the tarball the entry installs, when it names one. If the entry says something else, both are listed.
- npm, Yarn and pnpm: a dependency installed from a git or tarball link is listed with version `unknown` where the link itself was used as the version. Links can contain credentials, so they no longer go into the SBOM.
- `yarn.lock` files with Windows line endings, and entries with a comment above them, are read. They were left out of the SBOM. An entry that isn't laid out the way Yarn writes it is listed with version `unknown`.
- pnpm 7 and 8: git, tarball and local dependencies are listed by their name and version. Most were left out. The version is `unknown` if the link has an `@` in it.
- When the scan skips a lock file (it prints a warning), the result has `vulnDataIncomplete: true`, because the packages in that file were not checked. It used to look complete. The warning no longer quotes the file. A `pnpm-lock.yaml` with broken YAML, such as merge conflict markers, is read as far as possible and sets it too.
- Ruby: a gem locked for several platforms (`nokogiri (1.16.5-x86_64-linux)`) is listed once, as version 1.16.5. The first scan after the update shows these as changed.
- One package name OSV refuses no longer hides the vulnerabilities of every other package in the scan. Packages without an exact version (a range, a branch, a git URL) are no longer looked up, because OSV answers with advisories that may not apply. When a package could not be checked, for either reason or because a lookup failed, the summary has `vulnDataIncomplete: true`, and the Action shows a warning and says so in its pull request comment. Set `fail-on-incomplete: true` to fail the build instead.
- Hosted API: a very large SBOM no longer blocks other requests while its vulnerabilities are stored. At most 50,000 are kept for one SBOM, critical ones first.
- The CycloneDX file carries the severity and score of each vulnerability, so an SBOM pushed to the API has them too. The hosted service fills them in for vulnerabilities it already stored the next time the app is scanned.
- A GitHub folder URL such as `https://github.com/o/r/tree/main/src` scans the repository at `main` again. 2.2.0 took `main/src` for the branch name and failed. Branch names with slashes still work, with or without a folder after them.
- Dockerfiles: `FROM base`, where `base` is an earlier build stage, is no longer reported as an unpinned image or listed in the SBOM.
- GitHub scans (CLI and hosted): a branch or tag that doesn't exist is reported as "Ref 'x' not found in owner/repo". It used to say the repository was missing.
- A package that several modules use, or that a `package-lock.json` has in several places, counts once in the summary, the vulnerability and critical counts, the license check and the CRA report. It was counted every time, so these numbers can go down. The SBOM files already listed it once.
- A package that one module ships and another only tests with is no longer marked `excluded` or `optional` in the CycloneDX file. The first module read decided. In a pnpm workspace, a direct development dependency was marked even if another part ships it. The dependencies of a package now come from every module that has it.
- pnpm: a dependency on a package with peers (`4.18.2(react@18.2.0)`) is in the SBOM's dependency list, and so are optional dependencies. With peers inside peers, pnpm 8 packages had a version like `1.0.0)` and weren't checked.
- npm: a `%` in a package name is encoded in its purl.
- AI-BOM: Python packages written with an underscore, such as `google_generativeai`, are recognized.
- Base-image CVEs are counted once per image. An image used by several build stages or Dockerfiles was counted each time, and two tags of the same image each showed the CVEs of both. The component total no longer repeats those images either. The SBOM files already listed each image once.

## 2.2.0 (2026-12-25)

### Changed

- Hosted API: SBOM history now follows the plan's History period (7 days on Free, 30 on Hosted, 180 on Team, 365 on Business; Enterprise keeps everything). The scan worker deletes older SBOMs once a day. It always keeps each app's newest SBOM and every SBOM from the current calendar month, which the monthly scan limit counts. An expired trial or an ended subscription gets the Free period; a `past_due` subscription keeps its paid one while Stripe retries the card. The pricing FAQ and the privacy policy say so.
- Self-hosted API: nothing changes unless you set `SBOM_RETENTION_ENABLED=true`. The deletion is off by default, because orgs created through the admin API are on the expired-trial plan and would keep only 7 days.
- Pricing page: the PR gate is described as it works. The GitHub Action's `fail-on-critical: true` fails the check on any known critical vulnerability in the scan (not only ones a pull request adds), on every plan and without an account. Team no longer lists it as a Team feature. The plan-limit answer now says what happens: uploads and hosted scans stop with an upgrade message at the app or monthly SBOM limit, and nothing is deleted. The free-tools answer no longer mentions team features.
- Hosted API: customers switch plans themselves under Manage billing instead of emailing support. The checkout conflict message, the dashboard billing note and the pricing FAQ say so, and the FAQ gives the timing: upgrades start at once with a prorated charge, downgrades and annual-to-monthly moves start at the end of the billing period, and a switch during the trial keeps the trial. Self-hosters who want the same need plan switching turned on in their own Stripe customer portal settings.
- Self-hosted API: the Docker image runs on Node 26, the current LTS (`node:26-alpine`, pinned by digest). Rebuild the image to pick it up. The `engines` floor stays at Node 22.12, so the CLI still runs on Node 22.
- GitHub Action: it sets up Node 26 instead of Node 22. setup-node leaves that Node on the PATH for the rest of the job, so a later step in your workflow with no `setup-node` of its own now runs on Node 26.
- Self-hosted API: every page the API serves loads its scripts from files under `/js/`, and the content security policy no longer allows inline scripts (`script-src 'self'`, plus unpkg.com on the docs page). The sign-up page's GitHub button gets its hover color from CSS; its old inline handlers were already blocked.
- Self-hosted API: `docker compose` now stops with a message if `POSTGRES_PASSWORD` isn't set in `.env`. It used to fall back to `changeme`. If you never set one, your database was created with that password: put `POSTGRES_PASSWORD=changeme` in `.env` to start as before, or change the password in Postgres first and set the new one.
- Self-hosted API: sign-up no longer emails the API key. The key is shown once, on the page that confirms your email. An account created with GitHub starts with no key; create one under API Keys in the dashboard.
- AI-BOM signatures (Node API): `verifyDocument` and `verifyAIBomDocument` return `valid: true` only when you pass the signer's public key as `publicKey`. They used to trust the key inside the signature, which anyone who re-signs a changed document can replace. `pqcPublicKey` does the same for the post-quantum signature, and `requirePqc: true` refuses a document without a valid one. The signature covers the subject, components and lineage, not the threat, compliance or summary sections or the dates.

### Fixed

- GitHub scans (CLI and hosted): a branch URL such as `https://github.com/o/r/tree/feature/login` keeps the whole branch name, a hosted scan given a repo URL plus a separate `ref` clones the right repo, and owner or repo names GitHub would refuse (`..`, an owner starting with `-`) are rejected in both the URL and `owner/repo` forms.
- Hosted API: a malformed ID in a key, VEX statement, scan or diff request gets a 404 or 400 instead of a 500.
- Hosted API: AI explain allows 10 calls an hour per org.
- Dashboard: printing a report with pop-ups blocked says so instead of doing nothing.
- Self-hosted API: the API docs page loads Swagger UI 5.36.0 by exact version with Subresource Integrity hashes. It used to load whatever `swagger-ui-dist@5` resolved to, unchecked, on the same origin as the dashboard.
- Hosted API: deleting an account cancels every subscription Stripe holds for it first. Before, the account was deleted and the card went on being charged. If Stripe can't cancel it, nothing is deleted and the dashboard says so. A checkout that completes after its account was deleted has its new subscription cancelled too.
- Hosted API: an account keeps one subscription. A second checkout opened before the first one finished used to start a second subscription that went on billing, which Manage billing didn't show; it is now cancelled when it completes. Opening a checkout as a returning customer closes any other checkout still open, and is refused while a paid one is still being set up.
- Hosted API: when a returning customer opens a checkout, a leftover subscription whose first payment was declined or abandoned has its invoice voided and is cancelled, so it can't be paid later outside Checkout and start billing unseen.
- Dashboard: deleting an account no longer reports a failure after it worked, and Sign out returns to the login page.
- Dashboard: coming back from Stripe after a payment or from Manage billing opens the dashboard. It used to show the login page, even though the payment had worked and the session was still valid. The same goes for a dashboard link opened from webmail.
- GitHub sign-in: an email address with capital letters now finds the account registered with it, instead of opening a second one. An account already linked to one GitHub account no longer switches to another; sign in by email instead.
- Self-hosted API: sign-up links and the GitHub callback are limited to 30 requests an hour per address, and a sign-up link opened twice at once creates one account without an error page.
- AI-BOM signing: `SBOMIX_PQC_SIGN_CMD` also takes a JSON array, for a path or argument with a space in it.

## 2.1.0 (2026-12-23)

### Changed

- CLI and GitHub Action: sbomix no longer runs `mvn dependency:list` on its own when it finds a `pom.xml`. Maven runs code from the project it builds, and the scanned project may not be yours. Maven projects now report their declared dependencies. For the full transitive graph, pass `--resolve-maven` (also on `cra-check` and `ai-bom`; Action: `resolve-maven: true`), only on code you trust. The hosted scanner never runs Maven.
- GitHub Action: the actions it calls (setup-node, upload-artifact, github-script) are pinned to commit SHAs instead of tags, and it installs its own dependencies with `npm ci`, exactly as locked.
- Pricing page, dashboard and billing API: Team and Business no longer list user seats or Slack and webhook alerts, and `limits.seats` is 1 on every plan. An organization is a single sign-in today, and alerts go by email.

### Added

- Self-hosted API: API keys can expire. New keys expire after 365 days unless you pick 30, 90 or 365 days or "never" (dashboard picker, or `expires_in_days` on `POST /api/v1/keys`, 1 to 730 or `null`). This includes the first key made at sign-up. Existing keys do not expire and show as "No expiry". The key list returns `expires_at`, and the dashboard shows an Expires column with keys due within 14 days in yellow. An expired key gets 401 with the date. Run `deploy/migrate_010_key_expiry.sql` with the upgrade.
- API: responses to a key-authenticated request carry `SBOMix-Key-Expires` (the date, or `never`).
- GitHub Action: warns in the workflow log when the API key has 14 or fewer days left, and a failed upload now prints the API's error message (for example, that the key expired).

### Fixed

- Self-hosted API: an SBOM that lists the same purl more than once, or the same advisory twice for one component, now ingests instead of failing with a 500. Monorepo SBOMs from other tools often repeat a purl once per path. Each component and each (component, advisory) pair is stored once. A vulnerability without an `id` is skipped instead of failing the upload, and a CycloneDX with no `components` no longer errors. Post-upload OSV enrichment for such an SBOM no longer fails in the background, and the SBOM's vulnerability counts no longer count a repeated entry twice (one count per affected component and advisory, as the CLI counts).
- Self-hosted API: an SBOM's AI summary (AI models, threats, critical threats, Least Agency Score) is now computed from the uploaded AI-BOM rather than taken from the client's `stats`, the way component and vulnerability counts already come from the CycloneDX. Uploads from the CLI and the Action now also record the Least Agency Score, which their stats never carried. The upload response reports these stored values.
- Self-hosted API: each Stripe webhook event is applied once. Stripe delivers events at least once, and a redelivered event used to repeat its effects, such as a second trial-ending email. Invoice and subscription-update events now write the subscription's current status from Stripe, so an event that arrives late cannot undo a newer change. Stripe is read before the database transaction opens and the trial email goes out after the change is saved, so a slow Stripe or email provider cannot tie up database connections. Resending an event from the Stripe dashboard now does nothing; delete its row from `stripe_events` first to apply it again. Invoice events are read in both the older shape and the one Stripe uses from API version 2025-03-31 (subscription under `parent`), so payment status keeps updating whichever version the webhook endpoint is set to. Run `deploy/migrate_011_stripe_events.sql` before the upgraded API starts taking webhooks: without the table every webhook fails (Stripe retries, so nothing is lost, only delayed).
- CLI and hosted scanner: a cloned repository checks symlinks out as plain files and refuses the file transport. A ref that git could read as an option, or that is not a valid branch or tag name, is rejected, including one written into `repo` (`owner/repo@ref` or a `/tree/` URL); the hosted scan API answers 400.
- Self-hosted API: a subscription that Stripe has stopped billing (unpaid, canceled, paused or incomplete) now counts as the free plan. Before, it kept the paid plan's limits. A past-due subscription keeps its plan while Stripe retries the payment.
- Self-hosted API: only an org's first checkout gets the 14-day Stripe trial. Cancelling and subscribing again no longer starts a new trial.
- Self-hosted API: plan limits now hold under parallel requests. The app and monthly scan checks run inside the ingest transaction with the org row locked, so parallel uploads can no longer pass the same check (10 parallel uploads of new apps all got in on a 1-app plan). Hosted scans check and queue the same way, so parallel requests can no longer start more than 2 scans at once or go past the monthly cap.
- Self-hosted API: a hosted scan now counts toward the app limit and the monthly SBOM limit when it is saved. A scan of a new repository on a plan that is out of apps ends as failed with the upgrade message.
- Self-hosted API: starts again without `STRIPE_SECRET_KEY`. Since stripe 22 it crashed at startup when the key was unset. Without a key the billing routes answer 503 and the Stripe webhook answers 500 "Billing not configured".
- Self-hosted API: a magic sign-in link now opens a page that names the account and signs in only when you press **Sign in**. Before, opening the link signed you in at once, so someone could send you their own link and sign you in to their account, where CI keys you then created would report to them.
- Self-hosted API: the app vulnerability and component lists, CVE search and the VEX list now return at most 1,000 rows. Pass `?limit=` (1 to 1,000) and `?offset=` to page; `next_offset` in the response says where the next page starts, or is `null` on the last one. AI explain reads at most the 1,000 most severe vulnerabilities.
- Self-hosted API: length caps on hosted-scan `repo` (300) and `ref` (250), VEX `osv_id` (200) and `impact_statement` (2,000), and the CVE search id (200). A malformed VEX `component_id` is now a 400 instead of a 500.
- Self-hosted API: email verification tokens are stored as an HMAC, like API keys and login tokens, so a copy of the database no longer holds working sign-up links. Run `deploy/migrate_009_hash_verification_tokens.sql` with the upgrade. It removes pending sign-ups (link sent, not yet clicked); those people get "Link expired" and register again.
- Self-hosted API: `POST /api/v1/resend-key` (the "Recover API key" page) now emails a one-time sign-in link instead of a new `org:admin` key. Sign in and create a key under API keys in the dashboard. Anyone who knew an owner's email could previously add keys to that org's list.
- Self-hosted API: the link in the sign-up email now opens a page with a **Create account** button, and only the button creates the account. Before, opening the link did, so a mail scanner could use it up before you clicked.
- Self-hosted API: the Monthly/Annual switch on the pricing page works again. The page's content security policy blocked its inline click handlers, so annual prices never showed.
- Self-hosted API: the **Print / Save as PDF** button in the dashboard's report window works. The content security policy blocked it, so you could print only from the dialog that opens with the window.
- Self-hosted API: the plan picker states the price, the trial and the automatic renewal next to each button, and checkout needs you to agree to them.
- Self-hosted API: orgs on the Hosted plan now see **Manage billing**, where they can cancel. The dashboard hid it from them.
- Self-hosted API: the trial-ending email states the price, the automatic renewal and how to cancel.
- Self-hosted API: orgs still on the sign-up trial now see **Upgrade plan**.
- Self-hosted API: an org that already has a subscription can no longer check out again (409). A second checkout added a second subscription and left the first one charging.
- Self-hosted API: checkout keeps proof of that agreement. The exact terms and the time go in the Stripe subscription's metadata (`renewal_terms`, `renewal_agreed_at`). `POST /api/v1/billing/checkout` now needs the terms as `agreed_terms` and answers 400 without them.

## 2.0.0 (2026-12-14)

### Breaking changes

- **Node.js 22.12 or later.** The floor was Node 18. commander 15 ships only as an ES module and declares Node 22.12, and openai 7 declares Node 22; on Node 18 the CLI failed at startup. Node 18 and Node 20 have both reached end of life (Node 20 in April 2026). The Docker image and the GitHub Action now run on Node 22. CI tests Node 22.12, 22 and 24, and starts the CLI on each.
- **Prompt snippets are opt-in.** The AI-BOM no longer copies the opening text of prompt files. Pass `--prompt-snippets` to include it. (#49)
- **20 MB lock file cap.** A lock file over 20 MB is skipped with a warning instead of parsed. (#49)
- **Self-hosted API: VEX writes need `org:admin`.** Creating or deleting a VEX statement needs an `org:admin` key or a dashboard session. `sbom:ingest` keys now get 403; reading VEX still needs only `sbom:read`. (#52)
- **Self-hosted API: two database migrations.** Apply `deploy/migrate_007_legacy_keys.sql` and `deploy/migrate_008_github_id_cleanup.sql` (see Upgrading below). (#52)

### Security

From the outside security review (#49):

- Scans never follow symlinks. A repo could link a lock file, Dockerfile, MCP config, prompt file, model file or `go.sum` to a file outside itself and have it read, which on the hosted worker meant the worker's own files.
- Lock file parsing runs in a worker thread under the scan job deadline and is killed when time runs out.
- `git clone` fails at once on a private or missing repo instead of waiting on a credential prompt.
- Stripe checkout upgrades the plan only once payment has settled, including delayed payments that succeed later.
- Email verification and recovery links use `APP_URL`, so self-hosted instances link to themselves.
- Dependency fixes in the API: proxy-addr (critical), body-parser and ip-address (high), qs (moderate). In the CLI: fast-xml-parser and smol-toml (moderate).

From the 2026-12-14 audit (#52):

- Revoking an org's first API key now stops it working. Before, a fallback to the legacy key column ignored revocation, and keys from email sign-up could not be revoked at all.
- GitHub sign-in refuses a failed profile lookup, which could sign a user into another org, and links accounts only on a verified email.
- GitHub sign-in binds the OAuth state to a cookie, which closes a login CSRF.
- Error responses no longer carry stack traces or parser messages.
- CI ingest keys can no longer create VEX statements that hide findings.
- Docker base-image CVE lookups are capped at 20 per scan.
- The scan thread has a 1 GB heap cap, so one huge file fails its own job instead of crashing the worker.
- Download filenames are quoted safely, and the org name is escaped in the trial email.
- The GitHub Action passes inputs and branch names to its scripts through environment variables only.
- Alert, scan and billing emails use `APP_URL`.

### Changed

- Dependencies: commander 15, openai 7, dotenv 18. The API moves to Express 5 and Stripe 22.
- The OpenAI SDK loads only when `--explain` runs, which speeds up every other command.
- The Docker image sets `NODE_ENV=production`. Session cookies stay `Secure`.
- Lint moves to ESLint 10 with a flat config (development only).

### Upgrading a self-hosted API

1. Apply `deploy/migrate_007_legacy_keys.sql`. It lists every org's first key in `api_keys`, so it shows in the dashboard and can be revoked. The new code is safe before or after it runs.
2. Apply `deploy/migrate_008_github_id_cleanup.sql`. It unlinks any org saved with the GitHub id `'undefined'`; those owners sign in again.
3. Rebuild the image. It now uses `node:22-alpine`.
4. Give any integration that writes VEX an `org:admin` key.

## 1.0.4 (2026-07-06)

Last release on the Node 18 floor.
