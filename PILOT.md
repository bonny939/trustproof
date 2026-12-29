# TrustProof private pilot

Use one isolated instance and one new data directory per pilot group. For now, use synthetic data and keep billing disabled for invited customers. Test payments grant real application permissions inside their own test store. Never reuse that store for customers.

## Before inviting anyone

1. Name a coordinator and a technical owner. Agree on the application, permitted environment, dates, escalation contact and removal date. Record whether report files may be uploaded. Keep personal information, credentials and production data out of the pilot.
2. Run a single instance behind HTTPS with secure cookies and a private data directory outside the web root. Keep the storage volume and backups access restricted. Existing users can still sign in if removed from the invitation list. Use a fresh instance for a new cohort.
3. Set TRUSTPROOF_PILOT_EMAILS to the comma-separated list of participant emails. An empty value closes signup. Omitting the variable opens registration. Restart after configuration changes. Set SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASS and MAIL_FROM in the private environment. With the invitation list enabled, missing email delivery configuration blocks new registrations.
4. Leave PAYSTACK_SECRET_KEY empty and POLAR_SANDBOX at 0. Check startup shows billing disabled. Check that an unlisted signup is refused and an invited mailbox receives a confirmation link. Verify the public hostname in that link.
5. Confirm your support channel, backup location and removal process. Stop the instance before copying the data directory. Restore the entire copy into a private disposable environment and check that account and report records agree with stored files. The automatic snapshots cover metadata only. They retain up to 14 dated copies and are created on writes, so they are not a 14-day deletion guarantee.

## Invitation template

Subject — Your TrustProof pilot

Welcome to the TrustProof pilot. Use your invited email at [private signup link] and confirm it from your inbox. You can start without a payment card. Please use only the staging environment and synthetic records we agreed on.

Your dashboard will guide you through setup. Contact [coordinator] at [support address] if you get stuck. Please send the step and time of the problem without attaching credentials or report contents. Our review is on [date] and we will remove pilot data on [date].

## Local simulation checks

Run the following in a clean Go development environment with no provider keys. Test fixtures create temporary stores, intercept checkout and account management requests on loopback, and simulate the email inbox. They do not exercise provider checkout pages, settlement, real mail, webhook routing or vendor retries.

    go test ./internal/web -run '^TestPilot' -count=3 -shuffle=on

Paystack Team covers confirmation, checkout initialization, callback verification, duplicate charge delivery, subscription creation, management, renewal, cancellation and expiry after grace. Polar Pro covers confirmation, checkout, pending status, signed customer state, management, renewal, end-of-period cancellation, expiry and delayed delivery after restart. These are representative paths. The other tier combinations and actual provider contracts still need separate validation.

For a future provider sandbox review use a separate empty store per provider. Paystack uses /billing/webhook, USD and monthly plan codes. Polar uses /billing/polar/events and customer.state_changed with a Standard Webhooks whsec_ secret. Match the two product IDs to the displayed monthly USD prices. Configure only one provider per store. Polar is sandbox-only. Do not accept real payment details or promise automatic renewal based on these simulations.

## Completion and removal

Record signup and setup times, unanswered questions, support requests and willingness to continue. Review inconclusive results separately. No independent detection-accuracy claim has been established.

Use Reports → Remove and confirm each completed report. This deletes active files and their report entry. It does not erase accounts, audit records, copied files or prior backup metadata. At closeout stop access to the isolated instance, reconcile any stored copies with the agreed retention policy and document removal or scheduled expiry. Avoid restoring deleted data through backups. Do not start paid service until independent technical review, real provider sandbox checks, deployed email and recovery tests, customer terms and privacy review are complete.
