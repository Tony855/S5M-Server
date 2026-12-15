# S5M-Server Container Releases

Official Server images are built and published by the unified S5M release workflow, using the same version entered for the Agent release. The Server image keeps its own immutable `server-v<version>` source tag.

- Registry: `ghcr.io/tony855/s5m-server`
- Tags are immutable stable versions, for example `1.2.0`; the release workflow creates the matching `server-v1.2.0` Git tag only after the image manifest is verified.
- Reusable build workflow: `.github/workflows/server-release.yml`, invoked by `.github/workflows/release.yml`. Start official releases only from the `S5M Agent SmartDNS Release` workflow.
- Releases are manually dispatched from `main`; the workflow rejects non-main sources and duplicate versions.
- Images target `linux/amd64` and `linux/arm64`, and include OCI source/revision labels, BuildKit provenance, and an SBOM.
- The workflow verifies that the published manifest advertises both architectures.

## Install using the official image

Set `S5M_SERVER_IMAGE=ghcr.io/tony855/s5m-server:1.2.0` in `server/.env`, then run:

```bash
sudo bash scripts/install-server.sh
```

The installer pulls that exact image and starts Compose with `--no-build`. Leave `S5M_SERVER_IMAGE` empty to retain the source-build installation path. Do not use floating `latest` tags for production deployments.

PostgreSQL and application data volumes are unchanged by image selection or normal upgrades. Never use `docker compose down -v` on a production deployment.

## Registry access and rollback

The installer runs Docker Compose as root. For unauthenticated production installs, set the `ghcr.io/tony855/s5m-server` package visibility to **Public** in GitHub Packages after the first successful publish. If the package is private, authenticate the root Docker client before running the installer, using a token with `read:packages`:

```bash
sudo docker login ghcr.io -u YOUR_GITHUB_USERNAME
sudo bash scripts/install-server.sh
```

For a rollback, change `S5M_SERVER_IMAGE` in `server/.env` to the exact previously deployed version and rerun the installer. The installer does not delete volumes or perform automatic database rollback; confirm application/database schema compatibility before reverting an image across a migration boundary.
