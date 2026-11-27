# TechTeam System Health & Log Monitoring

A lightweight Flask web application for monitoring resource usage in its container and collecting service-health reports from users. It runs in a custom Docker image and stores accounts and reports in SQLite.

## Features

- Displays CPU, memory, disk usage, and container uptime; administrators also see the five highest-memory processes.
- Lets registered users submit up to five service reports, each with a service name, status, and description.
- Provides an administrator console to review, flag, and delete reports, lock or unlock user accounts, view a recent audit trail, and export reports as CSV.
- Includes a `/health` endpoint for Docker health checks and external availability checks.

This application displays container resource metrics; it does not collect or stream Docker engine logs.

## Security and deployment

- The image runs the application as a non-root `app` user. SQLite data is stored under `/data`.
- Passwords are stored as hashes. Administrator access is role-restricted, login attempts are rate-limited, and state-changing form submissions require CSRF tokens.
- Responses include a Content Security Policy and other browser security headers. CSV export escapes spreadsheet formula prefixes.
- `SECRET_KEY` and the initial `ADMIN_PASSWORD` must be supplied at runtime; the entrypoint does not generate or print credentials. Never commit real secrets or bake them into the image.
- For a production deployment, supply secrets through the platform's secret manager, use HTTPS, and back up the persistent database volume.

## Requirements

- Docker Desktop (or another Docker Engine) running.
- Windows PowerShell for the commands below. The application itself runs inside Linux-based Docker.

## Execution: Build, run, and check (Windows PowerShell)

Run these commands from the project folder in PowerShell. The `.` at the end of the build command means “use this folder as the build context.”

```powershell
docker build -t techteam-health .
```

Set the required secrets, then start the container. Choose and save the administrator password securely. The generated `SECRET_KEY` lasts only for this PowerShell session; to preserve login sessions across restarts, reuse the same value.

```powershell
if (-not $env:SECRET_KEY) {
  $bytes = New-Object byte[] 32
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $rng.GetBytes($bytes)
  $rng.Dispose()
  $env:SECRET_KEY = [Convert]::ToBase64String($bytes)
}
$env:ADMIN_USERNAME = "admin"
$env:ADMIN_PASSWORD = Read-Host "Choose the initial admin password"

docker run --rm --init --name techteam-health `
  -p 8000:8000 `
  -e "SECRET_KEY=$env:SECRET_KEY" `
  -e "ADMIN_USERNAME=$env:ADMIN_USERNAME" `
  -e "ADMIN_PASSWORD=$env:ADMIN_PASSWORD" `
  -v techteam-data:/data `
  techteam-health
```

Leave the first PowerShell window open while the app runs. In your browser, visit **http://localhost:8000**. Log in using the admin username and password you set above, or register a regular user account. To check that the service is responding, open a second PowerShell window and run:

```powershell
Invoke-RestMethod http://localhost:8000/health
```

The expected response is `status: ok`. Press `Ctrl+C` in the first PowerShell window to stop the app; its database remains in the `techteam-data` volume.

If PowerShell says the container name is already in use, choose another value for `--name` (for example, `techteam-health-2`). Do not remove an existing container unless you are sure you no longer need it. If port `8000` is already in use, change the left side of the mapping, for example `-p 8001:8000`, and open `http://localhost:8001`.

In production, use a Docker/Kubernetes secret mechanism rather than environment variables entered directly in a shell. `SECRET_KEY` should remain stable across restarts to preserve sessions. `ADMIN_PASSWORD` is used only when the initial administrator account is created.
