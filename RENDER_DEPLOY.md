# Deploy AMD ML on Render Free

Render Free instances have 512 MB of RAM. The browser UI and Android API run as separate services so they do not compete for the same memory.

## Browser web app

The `AMD_ML` web service uses `Dockerfile.render`. It runs the Streamlit app at `https://amd-ml.onrender.com` and accepts APKs up to 90 MiB.

## Android scan API

Create a second Render Web Service from the same `OMERFAROOQ-01/AMD_ML` repository:

1. Choose **New → Web Service**, select the repository and `main` branch.
2. Select **Docker** and the **Free** instance plan.
3. In **Advanced**, set Dockerfile Path to `./Dockerfile.api` and Health Check Path to `/health`.
4. Add `AMD_ML_API_TOKEN` as a secret environment variable. Use the same private token configured in the Android app. Add `AMD_ML_MAX_UPLOAD_BYTES=94371840`.
5. Deploy. Set the Android app API URL to the new API service's HTTPS URL.

Do not put the API token in the repository or share it in chat. Free services sleep after inactivity, so their first request after waking can take longer.
