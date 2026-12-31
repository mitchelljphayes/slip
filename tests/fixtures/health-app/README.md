# Test Health App

A minimal nginx container for testing blue-green deployments on port 3000.

Serves:
- `GET /health` → 200 "ok"
- `GET /unhealthy` → 503 "unavailable"
- `GET /disconnect` closes the connection without an HTTP response.
- `GET /` → 200 "hello from slip test app"

## Build

```bash
docker build -t slip-test-app:latest tests/fixtures/health-app/
```

## Use in tests

Configure your test app with:
- `image = "slip-test-app"`
- `port = 3000`
- `health.path = "/health"`

## Live runtime checks

CI runs `bash scripts/health-contract.sh docker` and
`bash scripts/health-contract.sh podman` from the repository root.
The Podman test needs the rootful socket. Each run builds a local image,
checks that failed candidates leave the original container serving, then
replaces it by image ID without publishing a tag. The test records proxy
updates in memory and probes the actual container ports.
