# Local host startup and preflight

`start-platform.bat` and `start-platform.ps1` run the platform components directly on the Windows host. Both launchers run `scripts/verify-stack.ps1` before starting any component and exit nonzero if a required check fails.

## MongoDB requirement

Start MongoDB separately and make it reachable from the host at `127.0.0.1:27017` before launching the platform. The default host connection is:

```text
mongodb://127.0.0.1:27017/ai-audit-llm
```

The launchers do not install or start MongoDB. Configure `MONGODB_URI` in `backend/.env` as needed for the host database, or set it explicitly in the environment used for host startup.

Do **not** use `deploy/docker-compose.yml` by itself to provide MongoDB to host-launched components. Its MongoDB service uses Compose's internal network and does not publish port 27017 on the host. Use an already running host MongoDB, or separately configure a development database with a loopback host-port mapping and appropriate persistent storage. The local launchers do not create or manage that database.

## Required local service secrets

Configure independent, high-entropy values of at least 32 characters in `backend/.env` for:

- `ENCRYPTION_KEY` — encrypts stored provider credentials. If encrypted providers already exist, restore the original key or deliberately rotate their ciphertext; never simply generate a replacement.
- `AUTH_TOKEN_SECRET` — signs browser sessions. Changing it invalidates existing sessions but does not change user passwords.
- `AUDIT_API_KEY` — authenticates the backend-to-engine gateway. Browsers never receive this key.
- `ENGINE_SERVICE_TOKEN` — remains fixed across restarts for trusted engine-to-backend registered-provider calls.

Both Windows launchers read `AUDIT_API_KEY` and `ENGINE_SERVICE_TOKEN` from `backend/.env` and pass them to the engine without printing them. Explicit process-environment values take precedence. Direct engine startup must set these shared values explicitly.

Validate the effective configuration without printing secrets:

```powershell
node backend/config/validate-host-config.js
```

Preflight runs the same check and aborts before component startup when a required value is missing, weak, or still a placeholder. `AUDIT_ADMIN_PASSWORD` is used only to create an initial administrator when none exists; changing it never resets an existing account.

## Preflight and occupied ports

Run preflight without launching components:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/verify-stack.ps1
```

Preflight checks runtimes, dependencies, required files, host MongoDB reachability, and whether ports 8000, 5000, and 3000 are free. An unavailable MongoDB or an occupied platform port is a failed check, so preflight exits with code 1 and cannot print the ready message.

Neither launcher kills a process just because it owns one of those ports. If preflight reports a conflict, identify the listener and stop or reconfigure it only after confirming what it is. On Windows, this command shows the owning process ID without stopping it:

```powershell
Get-NetTCPConnection -LocalPort 8000 -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
```

The PowerShell launcher's shutdown handling applies only to child processes that it started during that invocation.

## Isolated script checks

The script-focused tests parse the PowerShell files, statically check launcher safeguards, and test Python-import exit-code handling with a mocked `python` command. They do not run the launchers, open service ports, or start or stop services:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File scripts/tests/startup-scripts.Tests.ps1
```
