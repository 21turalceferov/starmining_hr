const GAS_URL = "https://script.google.com/macros/s/AKfycbw3oGtkmQisv9SMi8YJkziq8lE3Xh0GioT54fWHmxsChX9rjwvis7UfQmQjh7r-PIuf/exec";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...cors,
      "Content-Type": "application/json"
    }
  });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    if (url.pathname === "/" && request.method === "GET") {
      return json({
        status: "ok",
        system: "Star Mining HR",
        database: env.DB ? "connected" : "not connected",
        passkey: "not configured"
      });
    }

    if (url.pathname === "/api/lookup" && request.method === "POST") {
      try {
        const data = await request.json();

        const response = await fetch(GAS_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...data,
            action: "lookup",
            secret: env.HR_API_SECRET
          })
        });

        return json(await response.json());
      } catch (error) {
        return json({ ok: false, error: "FIN yoxlanılmadı." }, 500);
      }
    }

    if (url.pathname === "/api/attendance" && request.method === "POST") {
      try {
        const data = await request.json();

        const response = await fetch(GAS_URL, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...data,
            action: "attendance",
            secret: env.HR_API_SECRET
          })
        });

        return json(await response.json());
      } catch (error) {
        return json({ ok: false, error: "Davamiyyət qeydə alınmadı." }, 500);
      }
    }

    return json({ ok: false, error: "Not found" }, 404);
  }
};
