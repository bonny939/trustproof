# Contributing to TrustProof

Documentation fixes, accessibility feedback, report formatting and small reliability improvements are welcome. Check the [roadmap](ROADMAP.md) before starting a large change. Use the [private reporting channel](SECURITY.md) for security concerns.

## Open an issue

Include the commit or release, operating system, expected result and actual result. For a confusing screen, describe the task and the point where you got stuck. Use invented data and redact identifying details. Public issues and build logs are searchable.

## Prepare a pull request

1. Fork the project, branch from main and keep the change focused on one problem.
2. Use the Go version specified in [go.mod](go.mod) or a compatible newer release. No payment credentials are needed for the local pilot tests.
3. Add a regression test for a behavior change. Use temporary storage, loopback services and dummy accounts. Keep tests independent of external services and local environment settings.
4. Format edited Go files with `gofmt`. Run the relevant tests, check the diff and document any checks you could not run.
5. Describe the user impact, any configuration changes, testing performed and migration or rollback steps. Update the README and commercial comparison when availability changes.

For a change to account onboarding, billing or report storage, run these local checks from the repository root.

```sh
go test ./internal/web -run '^TestPilot' -shuffle=on -count=3
go test ./internal/report -run '^TestJUnitRunStatus$'
go vet ./internal/web ./internal/report
git diff --check
```

## Protect private data

Review the staged file list with `git diff --cached --name-only`. Keep .env files, customer evidence, traffic captures, billing payloads, private keys and data directories out of Git. Use placeholders in [.env.example](.env.example). If available, run `gitleaks dir --redact=100 .` and review each match privately. Avoid broad exclusions for test files.

## License

Submit only work you have the right to contribute under the [project license](LICENSE). Identify third-party material and its license in the pull request. Discuss any separate licensing requirements with the maintainers before submitting.
