// Free Cloudflare Worker Cron Trigger (99.99% on-time hourly GitHub Actions trigger)
// Deploy once: cd cloudflare-worker && npx wrangler deploy && npx wrangler secret put GH_TOKEN
export default {
  async scheduled(event, env, ctx) {
    const resp = await fetch(
      "https://api.github.com/repos/godnight10061/diep-proxy-pool/actions/workflows/check-proxies.yml/dispatches",
      {
        method: "POST",
        headers: {
          "Authorization": "Bearer " + env.GH_TOKEN,
          "Accept": "application/vnd.github+json",
          "User-Agent": "diep-proxy-pool-cron-worker",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ ref: "main" }),
      }
    );
    if (!resp.ok) {
      console.error("Dispatch failed:", resp.status, await resp.text());
    } else {
      console.log("Dispatched check-proxies.yml at", new Date().toISOString());
    }
  },
};
