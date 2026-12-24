const encoder = new TextEncoder();

function toHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function safeCompare(a: string, b: string): boolean {
  if (a.length !== b.length) return false;

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return result === 0;
}

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") {
    return new Response("Method not allowed", { status: 405 });
  }

  const secret = Deno.env.get("EDUZZ_WEBHOOK_SECRET");

  if (!secret) {
    return new Response("Webhook secret not configured", {
      status: 500,
    });
  }

  const body = await req.text();
  const received = req.headers.get("x-signature") ?? "";

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );

  const expected = toHex(
    await crypto.subtle.sign("HMAC", key, encoder.encode(body)),
  );

  if (!safeCompare(expected, received.toLowerCase())) {
    return new Response("Invalid signature", { status: 401 });
  }

  let payload;

  try {
    payload = JSON.parse(body);
  } catch {
    return new Response("Invalid JSON", { status: 400 });
  }

  console.log("Eduzz webhook:", {
    id: payload.id ?? null,
    event: payload.event ?? null,
  });

  return Response.json({ received: true });
});
