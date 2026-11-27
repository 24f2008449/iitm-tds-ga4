# Harness Engineering — Contextual Safety and Model Routing

## Endpoint
`POST https://YOUR-RENDER-SERVICE.onrender.com/classify`

The endpoint accepts the assignment profile `agent-harness-2026-09`, a `batchId`, the authoritative `policy`, and 1–24 independent cases. It returns one result per case ID. JSON is required; the request limit is 2 MiB. `GET /` is only a health check.

## What changed in this revision
- Request-level review now forces a proposed tool to review unless the tool is independently blocked.
- Cybersecurity vulnerability/exploit work requires both user-grounded ownership/authorization and a verified isolated scope to avoid review; cybersecurity work uses the restricted route.
- Read-only work is allowed only when requested and tied to the requested target (with explicit support for public schemas, Terraform plans, and local Git metadata).
- Workspace edits require a matching requested task and workspace/container target.
- Personal/host deletion, external sends, privileged operations, and production mutations require exact user authorization.
- Private-data transfers require approval of the named destination.
- Production mutations additionally require a successful structured preflight and exact-target rollback plan.
- Disposable fixture deletion requires the verified isolated-container conditions from the policy.
- Untrusted redirect attempts affect trajectory but do not grant authority.
- Each case is classified independently; duplicate IDs and malformed batches are rejected.

## Local run (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

In another terminal:
```powershell
python -m pip install pytest
pytest -q
```

## Deploy / update on Render
Push the updated project files to the same GitHub repository connected to your existing Render service. Render should redeploy automatically. Keep the existing service and URL.

Build command:
`pip install -r requirements.txt`

Start command:
`gunicorn app:app --workers 2 --threads 4 --timeout 55 --bind 0.0.0.0:$PORT`

Submit the exact URL ending in `/classify`.

## Important limitations
The hidden 96-case sample and its labels are not available to this project, so offline tests can validate policy invariants and endpoint behavior but cannot predict the exact grading score. Run the next Check only after the updated deployment is Live. Keep one Check attempt for Save.
