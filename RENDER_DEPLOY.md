# Deploy AMD ML on Render Free

This configuration runs the Streamlit web app and FastAPI APK scanner in one Docker web service. Caddy routes `/v1/*` and `/health` to the API and all other paths to Streamlit.

## Create the service

1. In Render, choose **New → Web Service** and connect the `OMERFAROOQ-01/AMD_ML` GitHub repository.
2. Choose **Docker** for the runtime and **Free** for the instance type.
3. Set the Dockerfile path to `./Dockerfile.render`.
4. Add these environment variables:
   - `AMD_ML_API_TOKEN`: a long random token; keep it in Render only.
   - `AMD_ML_MAX_UPLOAD_BYTES`: `94371840` (90 MiB).
5. Create the service. Render supplies `PORT`; Caddy listens on that port.

When the service is live, its Render URL opens the web app. In the Android app, enter that same HTTPS base URL and the same API token. The API endpoint is `/v1/scans`.

## Free service limits

Render Free services can sleep when idle, so the first request after a quiet period can take longer while the service wakes. This is suitable for a prototype; it is not an always-on production service. The scanner accepts APK uploads up to 90 MiB in this configuration.
