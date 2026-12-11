async function verifySignature(request, body, appSecret) {
  const signature = request.headers.get("X-Hub-Signature-256");

  if (!signature || !signature.startsWith("sha256=")) {
    return false;
  }

  const encoder = new TextEncoder();

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(appSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const digest = await crypto.subtle.sign("HMAC", key, encoder.encode(body));

  const expected = Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");

  const received = signature.slice(7);

  if (expected.length !== received.length) {
    return false;
  }

  let difference = 0;

  for (let i = 0; i < expected.length; i++) {
    difference |= expected.charCodeAt(i) ^ received.charCodeAt(i);
  }

  return difference === 0;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === "/" && request.method === "GET") {
      return Response.json({
        status: "online",
        service: "WhatsApp Webhook",
      });
    }

    if (url.pathname !== "/webhook") {
      return new Response("Not Found", { status: 404 });
    }

    if (request.method === "GET") {
      const mode = url.searchParams.get("hub.mode");
      const token = url.searchParams.get("hub.verify_token");
      const challenge = url.searchParams.get("hub.challenge");

      if (mode === "subscribe" && token === env.VERIFY_TOKEN && challenge) {
        return new Response(challenge, { status: 200 });
      }

      return new Response("Forbidden", { status: 403 });
    }

    if (request.method === "POST") {
      const body = await request.text();

      if (!env.APP_SECRET) {
        return new Response("Server configuration error", {
          status: 500,
        });
      }

      const valid = await verifySignature(request, body, env.APP_SECRET);

      if (!valid) {
        return new Response("Invalid signature", {
          status: 401,
        });
      }

      let payload;

      try {
        payload = JSON.parse(body);
      } catch {
        return new Response("Invalid JSON", { status: 400 });
      }

      if (payload.object === "whatsapp_business_account") {
        for (const entry of payload.entry || []) {
          for (const change of entry.changes || []) {
            const value = change.value || {};

            for (const message of value.messages || []) {
              console.log(
                "WHATSAPP MESSAGE:",
                JSON.stringify({
                  from: message.from,
                  id: message.id,
                  timestamp: message.timestamp,
                  type: message.type,
                  text: message.text?.body,
                }),
              );
            }

            for (const status of value.statuses || []) {
              console.log(
                "MESSAGE STATUS:",
                JSON.stringify({
                  id: status.id,
                  status: status.status,
                  timestamp: status.timestamp,
                  recipient_id: status.recipient_id,
                }),
              );
            }
          }
        }
      }

      return new Response("EVENT_RECEIVED", {
        status: 200,
      });
    }

    return new Response("Method Not Allowed", {
      status: 405,
    });
  },
};
