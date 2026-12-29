# Editions and services

**You can run TrustProof yourself without a subscription.** The repository includes both the CLI and the web application under [AGPL-3.0-or-later](LICENSE). You supply your own infrastructure, storage and operational support.

| Option | Availability | What you get |
| --- | --- | --- |
| Community | Free to self-host | CLI, web app, accounts, report history, signed evidence and CI exports. The included web app applies the account limits below. |
| Managed Cloud | Private pilot enquiries | Discuss a limited evaluation with managed hosting and report storage. Public checkout is closed. |
| Pro and Team | Proposed monthly plans | The software displays USD 49 for Pro and USD 199 for Team in test billing. These are preview prices. Team currently represents higher limits only. |
| Enterprise | By enquiry | Discuss a separate commercial license, deployment assistance or priority support. Scope and fees require a written agreement. |
| Assessment services | From USD 2,500 | Agree on authorized scope, timing, deliverables and fees before work begins. |

The service fees cover hosting or professional work. A paid contract is optional for people using the repository under its open-source license. Pricing for a managed service does not restrict the rights granted by that license.

## Web application limits

These defaults apply to accounts in the included web application. Local CLI runs do not consume the monthly allowance.

| Account | Targets | Server runs per month | Billing status |
| --- | ---: | ---: | --- |
| Free | 1 | 5 | Default account |
| Pro | 10 | 500 | Test configuration |
| Team | 100 | 5,000 | Test configuration |

The [account limits in code](internal/web/store.go) define these values. The prices shown in test checkout are monthly USD amounts.

## Pilot boundaries

Use an isolated instance and synthetic data. The [pilot guide](PILOT.md) describes registration, retention and closeout. Billing has been tested using local simulations only. Scheduled runs, shared seats, tracker integrations and SSO remain [roadmap proposals](ROADMAP.md).

For enquiries, email [Bonface Musila Maingi](mailto:bonfacemusila56@gmail.com?subject=TrustProof%20commercial%20enquiry) with your preferred option and approximate team size. Leave out credentials, customer records and private infrastructure details. For vulnerabilities, follow the [security policy](SECURITY.md).
