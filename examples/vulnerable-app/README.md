# Intentionally vulnerable demo app

**Do not deploy this.** Every file here is deliberately insecure so you can see
what Khopesh reports on a first run. Nothing in this folder is used by the
scanner itself.

```bash
khopesh scan examples/vulnerable-app
```

You should get a low score with findings from four different engines: SAST
(SQL injection, command injection, `eval`), secrets (hard-coded API secret),
SCA (pinned vulnerable dependencies) and container config (root user, `:latest`
base image).

Fix one thing, run the scan again, and watch the score move.
