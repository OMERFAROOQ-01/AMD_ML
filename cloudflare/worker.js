import { DurableObject } from "cloudflare:workers";

const MAX_UPLOAD_BYTES = 90 * 1024 * 1024;

export class AppContainer extends DurableObject {
  starting;

  async fetch(request) {
    this.starting ??= this.startAndWaitForPort().finally(() => { this.starting = undefined; });
    await this.starting;
    const url = new URL(request.url);
    url.protocol = "http:";
    url.host = "container";
    const forwarded = new Request(url, request);
    forwarded.headers.delete("host");
    return this.ctx.container.getTcpPort(8080).fetch(forwarded);
  }

  async startAndWaitForPort() {
    const container = this.ctx.container;
    if (!container.running) {
      container.start({ image: container.images.base, instance: "standard-1", enableInternet: false });
    }
    await container.setInactivityTimeout(30 * 60 * 1000);
    const port = container.getTcpPort(8080);
    let lastError;
    for (let attempt = 0; attempt < 100; attempt++) {
      try {
        const api = await port.fetch("http://container/health", { signal: AbortSignal.timeout(1000) });
        const web = await port.fetch("http://container/_stcore/health", { signal: AbortSignal.timeout(1000) });
        await api.body?.cancel();
        await web.body?.cancel();
        if (api.ok && web.ok) return;
        throw new Error(`Readiness check returned API ${api.status}, web ${web.status}`);
      } catch (error) {
        lastError = error;
        await scheduler.wait(200);
      }
    }
    throw new Error("Scanner container did not become ready on port 8080", { cause: lastError });
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/v1/scans" && request.method === "POST") {
      const length = Number(request.headers.get("content-length") || 0);
      if (length > MAX_UPLOAD_BYTES) {
        return Response.json({ detail: "Cloudflare deployment upload limit is 90 MiB." }, { status: 413 });
      }
      if (env.AMD_ML_API_TOKEN && request.headers.get("authorization") !== `Bearer ${env.AMD_ML_API_TOKEN}`) {
        return Response.json({ detail: "Authentication required." }, { status: 401 });
      }
    }
    return ctx.exports.AppContainer.getByName("amd-ml-singleton").fetch(request);
  },
};
