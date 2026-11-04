# Real-world checks

Everything in this application is tested against stand-ins: a local mail server, a fake identity provider, a real Keycloak container, and Chromium's virtual passkey. Four things have never been tried against the real thing, because they need something only you have. Each takes 10 to 30 minutes. Record the result in the table at the bottom.

## 1. A real mailbox (scheduled reports and alert e-mail)

You need: an SMTP account you can send from (your college or company mail, a transactional service, or Gmail with an app password) and a mailbox you can read.

1. From the project folder:
   ```
   set AEGIS_SMTP_PASSWORD=your-smtp-password        (PowerShell: $env:AEGIS_SMTP_PASSWORD="...")
   python tests/real_world/realcheck.py smtp --host smtp.example.com --port 587 --user you@example.com --sender you@example.com --to you@example.com
   ```
2. It checks the host name, the TLS certificate (it **must** be valid for the host name; this application refuses unverifiable certificates), the login, and that the server accepts the message, then asks whether it arrived in the inbox rather than spam.
3. In Aegis, Settings, Notifications: enter the same server, press **Send test**, then create a schedule under Scheduled reports and press **Send now**. Open the e-mail and check the PDF attachment opens and the summary figures match the Overview.
4. Check your spam folder. Messages sent as a domain with no SPF/DKIM/DMARC often land there; the E-mail checker page tells you what to publish.

A lab server with a self-signed certificate will fail step 2 on purpose. Set `SECUREAPP_SMTP_TLS_VERIFY=0` for that server only, and never in production.

**Pass means:** the test message and a "Send now" report both arrive in the inbox, with a working PDF.

## 2. A real identity provider (single sign-on)

You need: an OpenID Connect provider you administer (Microsoft Entra ID, Google Workspace, Okta, Keycloak) and permission to register an application.

1. In the provider, register a **web** application with the redirect URI `https://YOUR-HOST/api/auth/sso/callback` (for a local trial `http://localhost:8000/api/auth/sso/callback`). Note the client id and secret.
2. Check the provider: `python tests/real_world/realcheck.py oidc --issuer https://login.microsoftonline.com/TENANT/v2.0` (use your provider's issuer URL). Fix any FAIL lines first; WARN lines are things to look at, not necessarily problems.
3. In Aegis, Settings, Single sign-on: enter the issuer, client id and secret, the allowed e-mail domain(s), and the group-to-role mapping. Make sure the provider actually sends a groups claim (in Entra ID this is "Groups claim" under Token configuration; in Google Workspace there is none, so use the domain rule and the default role).
4. Sign out, press **Continue with** your provider's name (the label you set in Single sign-on). Check: you land on the Overview with the role you expected; a user in a group you did **not** map gets the default role (never administrator); a user from a domain you did not allow is refused; and changing someone's group in the provider changes their role at their next sign-in.
5. Look in Settings, Users: the SSO account appears, and its username was not merged into an existing local account with the same e-mail address (that is deliberate).

**Pass means:** all four sign-in outcomes in step 4 behave as described.

## 3. A hardware passkey (security key or phone)

You need: a FIDO2 security key (YubiKey and similar) or a phone/laptop with a platform authenticator, and a browser on `http://localhost:8000` or your HTTPS host name (passkeys do not work on a bare IP address).

1. Sign in, Settings, Account, give the passkey a name, press **Add a passkey**, and touch the key or use the fingerprint/PIN when asked.
2. Sign out. On the sign-in page press **Sign in with a passkey** (no username, no password). Check you are signed in.
3. Try a second browser or a private window with the same key to confirm the credential is not tied to one browser profile.
4. Remove the passkey in Settings and confirm the sign-in button then fails.
5. Optional: a synced passkey (iCloud Keychain, Google Password Manager) works on another of your devices; a hardware-bound key does not sync. The passkey list shows which kind you have.

**Pass means:** register, passwordless sign-in, and removal all work with the physical device.

## 4. GitHub-hosted CI

You need: the project in a GitHub repository.

1. Push the project. The workflow `.github/workflows/ci.yml` runs on every push and pull request.
2. Open the **Actions** tab. Five jobs should run: backend on SQLite, backend on PostgreSQL and Redis, frontend, browser tests on Chromium/Firefox/WebKit, and the Docker job (builds the image, starts the two-worker stack, runs the browser tests against it, and scans the image with Trivy).
3. If a job fails, open its log. Likely first-run causes: a pinned version that no longer exists, Playwright browser download blocked, or the Trivy step reporting a fixable HIGH or CRITICAL finding in the base image (rebuild the image after `docker pull python:3.12-slim`, or pin the newer base).
4. The Trivy step has **never run anywhere**; expect to adjust it.
5. Visual-regression baselines (`tests/visual/baseline`) were made on Windows; on Linux the fonts differ, so run `python tests/visual/visual.py --update` once on a trusted commit in CI and commit the Linux baselines.

**Pass means:** all five jobs are green on a clean push.

## Results

| Check | Date | By | Result | Notes |
|---|---|---|---|---|
| Real mailbox | not yet done | | | |
| Real identity provider | not yet done | | | |
| Hardware passkey | not yet done | | | |
| GitHub CI | not yet done | | | |
