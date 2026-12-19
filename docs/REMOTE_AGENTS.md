# Future scaling: distributed CLI agents (Model 2)

This document records the planned scaling model. It is **not implemented yet**;
the current release uses server-side workers only.

## Goal

One central Fusen server plus many scanner machines (CLI hosts) joined as
agents. The server distributes work; agents execute scans locally and upload
results. This allows scaling beyond one host and using existing developer
machines or CI runners.

## Target architecture

```
CLI / CI host (agent) --register/heartbeat--> API
        ^                                      |
        | claim task (lease)                    v
        +---------------- Redis task queue <----+
                                  |
                                  v
                        Postgres + MinIO (results)
```

## Required API surface

- `agent` API-key scope (separate from `read`/`scan`/`admin`).
- `POST /api/v1/agents/register` — name, version, capabilities (sast/dast/image/iac), labels.
- `POST /api/v1/agents/heartbeat` — last_seen, current load, health.
- `GET /api/v1/agents/tasks/claim?capabilities=...` — atomically claim a job with a Redis lease TTL.
- `POST /api/v1/agents/tasks/{id}/complete` — upload findings + report artifacts.
- `POST /api/v1/agents/tasks/{id}/fail` — return job to queue / dead-letter after retries.
- Dashboard view: agents online/busy/idle, last seen, completed/failed, capabilities.

## CLI mode

The same CLI binary gains a mode:

```bash
fusen agent --server https://fusen.example.com \
  --api-key fusen_... \
  --capabilities sast,dast,image,iac \
  --name build-agent-01
```

Local scan execution stays exactly as today. The agent loop only adds
registration, polling, leasing and result upload.

## Safety rules

- Agent tokens can only claim and complete tasks — never admin endpoints.
- No arbitrary shell commands from server to agent; only predefined scan types/configs.
- Lease TTL releases jobs from crashed agents.
- mTLS/VPN/WireGuard between agents and server.
- Per-org isolation of tasks and results.

## Relationship to current Model 1

Today's per-queue worker pool stays valid: server-side workers become one
kind of agent. The task protocol lets remote agents later join the same queues
without redesigning the API, DB or reporting.
