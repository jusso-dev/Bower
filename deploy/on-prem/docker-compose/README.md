# Bower On-Premises Full-Stack Docker Compose

Single-host or two-host hardened Docker Compose topology for running Bower Collector/Relay, Management API, and Management Web Console on Ubuntu LTS, Debian, Rocky Linux, or RHEL hosts running Docker Engine.

See [`docs/on-prem/index.md`](../../../docs/on-prem/index.md) and [`docs/on-prem/reference-architecture.md`](../../../docs/on-prem/reference-architecture.md) for TLS reverse proxy configuration, backup drills, and sizing guidance.

```bash
cp deploy/on-prem/docker-compose/.env.example deploy/on-prem/docker-compose/.env
chmod 600 deploy/on-prem/docker-compose/.env
docker compose -f deploy/on-prem/docker-compose/compose.full-stack.yaml config
```
