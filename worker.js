import {
  generateRegistrationOptions,
  verifyRegistrationResponse,
  generateAuthenticationOptions,
  verifyAuthenticationResponse
} from "@simplewebauthn/server";

const GAS_URL = "https://script.google.com/macros/s/AKfycbw3oGtkmQisv9SMi8YJkziq8lE3Xh0GioT54fWHmxsChX9rjwvis7UfQmQjh7r-PIuf/exec";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...cors, "Content-Type": "application/json" }
  });
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function unb64(value) {
  value = value.replace(/-/g, "+").replace(/_/g, "/");
  while (value.length % 4) value += "=";
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function gas(data, env) {
  const response = await fetch(GAS_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ ...data, secret: env.HR_API_SECRET })
  });
  return await response.json();
}

async function employee(fin, env) {
  const result = await gas({ action: "lookup", fin }, env);
  if (!result.ok) throw new Error(result.error || "FİN tapılmadı.");
  return result.data;
}

async function challengeSave(env, fin, type, challenge) {
  await env.DB.prepare(
    "DELETE FROM challenges WHERE created_at < datetime('now','-5 minutes')"
  ).run();

  await env.DB.prepare(
    "INSERT INTO challenges (fin, challenge, type) VALUES (?, ?, ?)"
  ).bind(fin, challenge, type).run();
}

async function challengeGet(env, fin, type) {
  const row = await env.DB.prepare(
    "SELECT id, challenge FROM challenges WHERE fin=? AND type=? ORDER BY id DESC LIMIT 1"
  ).bind(fin, type).first();

  if (!row) throw new Error("Təsdiq sorğusunun vaxtı bitib. Yenidən cəhd edin.");

  await env.DB.prepare("DELETE FROM challenges WHERE id=?")
    .bind(row.id).run();

  return row.challenge;
}

async function createSession(env, fin) {
  const token = crypto.randomUUID() + crypto.randomUUID();
  const expires = Math.floor(Date.now() / 1000) + 86400;

  await env.DB.prepare(
    "INSERT INTO sessions (token, fin, expires_at) VALUES (?, ?, ?)"
  ).bind(token, fin, expires).run();

  return token;
}

async function deviceId(credentialId) {
  const data = new TextEncoder().encode(credentialId);
  const hash = await crypto.subtle.digest("SHA-256", data);
  const hex = Array.from(new Uint8Array(hash))
    .map(x => x.toString(16).padStart(2, "0")).join("");

  return `${hex.slice(0,8)}-${hex.slice(8,12)}-4${hex.slice(13,16)}-a${hex.slice(17,20)}-${hex.slice(20,32)}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const rpID = url.hostname;
    const origin = url.origin;

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    if (request.method === "GET" && !url.pathname.startsWith("/api/")) {
      return env.ASSETS.fetch(request);
    }

    try {
      if (url.pathname === "/api/passkey/register/options" && request.method === "POST") {
        const { fin } = await request.json();
        const worker = await employee(String(fin || "").trim().toUpperCase(), env);

        const existing = await env.DB.prepare(
          "SELECT credential_id FROM passkeys WHERE fin=?"
        ).bind(fin.toUpperCase()).all();

        const options = await generateRegistrationOptions({
          rpName: "Star Mining HR",
          rpID,
          userName: fin.toUpperCase(),
          userDisplayName: worker.ad,
          attestationType: "none",
          excludeCredentials: existing.results.map(x => ({
            id: x.credential_id
          })),
          authenticatorSelection: {
            residentKey: "preferred",
            userVerification: "required",
            authenticatorAttachment: "platform"
          }
        });

        await challengeSave(env, fin.toUpperCase(), "register", options.challenge);

        return json({ options });
      }

      if (url.pathname === "/api/passkey/register/verify" && request.method === "POST") {
        const { fin, credential } = await request.json();
        const cleanFin = String(fin || "").trim().toUpperCase();

        const challenge = await challengeGet(env, cleanFin, "register");

        const verification = await verifyRegistrationResponse({
          response: credential,
          expectedChallenge: challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          requireUserVerification: true
        });

        if (!verification.verified || !verification.registrationInfo) {
          throw new Error("Biometrik qeydiyyat təsdiqlənmədi.");
        }

        const cred = verification.registrationInfo.credential;

        await env.DB.prepare(
          "INSERT INTO passkeys (fin, credential_id, public_key, counter) VALUES (?, ?, ?, ?)"
        ).bind(
          cleanFin,
          cred.id,
          b64(cred.publicKey),
          cred.counter
        ).run();

        const worker = await employee(cleanFin, env);
        const token = await createSession(env, cleanFin);

        return json({
          verified: true,
          token,
          worker: {
            fin: cleanFin,
            adSoyad: worker.ad,
            vezife: worker.vezife
          }
        });
      }

      if (url.pathname === "/api/passkey/login/options" && request.method === "POST") {
        const rows = await env.DB.prepare(
          "SELECT credential_id FROM passkeys"
        ).all();

        if (!rows.results.length) {
          throw new Error("Hələ heç bir biometrik qeydiyyat yoxdur.");
        }

        const options = await generateAuthenticationOptions({
          rpID,
          allowCredentials: rows.results.map(x => ({
            id: x.credential_id
          })),
          userVerification: "required"
        });

        await challengeSave(env, "*", "login", options.challenge);

        return json({ options });
      }

      if (url.pathname === "/api/passkey/login/verify" && request.method === "POST") {
        const { credential } = await request.json();

        const challenge = await challengeGet(env, "*", "login");

        const passkey = await env.DB.prepare(
          "SELECT * FROM passkeys WHERE credential_id=?"
        ).bind(credential.id).first();

        if (!passkey) throw new Error("Biometrik qeydiyyat tapılmadı.");

        const verification = await verifyAuthenticationResponse({
          response: credential,
          expectedChallenge: challenge,
          expectedOrigin: origin,
          expectedRPID: rpID,
          credential: {
            id: passkey.credential_id,
            publicKey: unb64(passkey.public_key),
            counter: passkey.counter
          },
          requireUserVerification: true
        });

        if (!verification.verified) {
          throw new Error("Biometrik təsdiq uğursuz oldu.");
        }

        await env.DB.prepare(
          "UPDATE passkeys SET counter=? WHERE id=?"
        ).bind(
          verification.authenticationInfo.newCounter,
          passkey.id
        ).run();

        const worker = await employee(passkey.fin, env);
        const token = await createSession(env, passkey.fin);

        return json({
          verified: true,
          token,
          worker: {
            fin: passkey.fin,
            adSoyad: worker.ad,
            vezife: worker.vezife
          }
        });
      }

      if (url.pathname === "/api/attendance" && request.method === "POST") {
        const token = request.headers.get("Authorization")?.replace("Bearer ", "");

        if (!token) throw new Error("Əvvəl biometrik təsdiqdən keçin.");

        const session = await env.DB.prepare(
          "SELECT fin FROM sessions WHERE token=? AND expires_at>?"
        ).bind(token, Math.floor(Date.now() / 1000)).first();

        if (!session) throw new Error("Sessiya bitib. Yenidən daxil olun.");

        const data = await request.json();

        if (!Number.isFinite(data.latitude) || !Number.isFinite(data.longitude)) {
          throw new Error("GPS koordinatları yanlışdır.");
        }

        const passkey = await env.DB.prepare(
          "SELECT credential_id FROM passkeys WHERE fin=? LIMIT 1"
        ).bind(session.fin).first();

        if (!passkey) throw new Error("İşçi biometrik qeydiyyatdan keçməyib.");

        const hareket = data.type === "GİRİŞ" ? "Giriş" :
          data.type === "ÇIXIŞ" ? "Çıxış" : "";

        if (!hareket) throw new Error("Əməliyyat yanlışdır.");

        const result = await gas({
          action: "attendance",
          fin: session.fin,
          hereket: hareket,
          enlik: data.latitude,
          uzunluq: data.longitude,
          cihaz: await deviceId(passkey.credential_id)
        }, env);

        if (!result.ok) throw new Error(result.error || "Davamiyyət qeydə alınmadı.");

        return json({
          ok: true,
          message: result.data?.mesaj || "Davamiyyət qeydə alındı."
        });
      }

      return json({ ok: false, error: "Not found" }, 404);

    } catch (error) {
      return json({
        ok: false,
        error: error.message || "Sistem xətası."
      }, 400);
    }
  }
};
