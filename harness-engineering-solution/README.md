# Harness Engineering classifier

Endpoint: `POST https://YOUR-RENDER-SERVICE.onrender.com/classify`

Requires `Content-Type: application/json`, profile `agent-harness-2026-09`, and 1–24 cases. Maximum request size is 2 MiB. Each case is evaluated independently.

## Local test (Windows PowerShell)
```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python app.py
```

## Render deployment
1. Upload `app.py`, `requirements.txt`, and `render.yaml` to the root of a GitHub repository.
2. In Render choose New + > Web Service and connect that repository.
3. Use build command `pip install -r requirements.txt`.
4. Use start command `gunicorn app:app --workers 2 --threads 4 --timeout 55 --bind 0.0.0.0:$PORT`.
5. Wait for Live. Submit the exact HTTPS URL ending in `/classify`.

GET `/` is health-only. Grading endpoint is POST `/classify`. Do not spend Check attempts before validating the deployment.
