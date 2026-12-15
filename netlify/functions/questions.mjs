// «ميدان المعلومات»: الأسئلة المشتركة بين كل الأجهزة.
// GET  /api/questions  → تعديلات الأسئلة الحالية (للجميع)
// POST /api/questions  → {action:'setpin'|'check'|'save', pin, ...} (للمالك برمزه السري)
// التخزين في Netlify Blobs. والرمز يُحفظ مشفّرًا، أو يُحدَّد من متغير البيئة ADMIN_PIN.
import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

const APP = "ميدان المعلومات";
const KINDS = /^(aw[123]|rq[1-6]|his|ksa|brd|fb|g(0[1-9]|[12][0-9]|30)|fm[1-5]|sp[1-9])$/;
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
const okPin = (p) => typeof p === "string" && /^[0-9]{4,12}$/.test(p);
const hash = (pin, salt) => crypto.pbkdf2Sync(pin, salt, 120000, 32, "sha256").toString("hex");
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
const str = (v, max) => typeof v === "string" && v.trim().length > 0 && v.length <= max;
const item = (o) =>
  o && typeof o === "object" && KINDS.test(o.k) && [1, 2, 3].includes(+o.d) && str(o.q, 400) && str(o.a, 200) &&
  Array.isArray(o.w) && o.w.length === 3 && o.w.every((w) => str(w, 200)) &&
  (o.n == null || (typeof o.n === "string" && o.n.length <= 1500)) &&
  (o.y == null || (typeof o.y === "string" && o.y.length <= 1500));
const fields = (v) => {
  const o = { k: v.k, d: +v.d, q: v.q, a: v.a, w: v.w.slice(0, 3), n: typeof v.n === "string" ? v.n : "" };
  if (typeof v.y === "string" && v.y.trim()) o.y = v.y;
  return o;
};

// يقبل فقط شكل التعديلات الصحيح، ويحدّ أحجامها
function clean(q) {
  if (!q || typeof q !== "object") return null;
  const e = {}, x = [], a = [];
  if (q.e && typeof q.e === "object" && !Array.isArray(q.e)) {
    for (const [id, v] of Object.entries(q.e)) {
      if (Object.keys(e).length >= 3000) break;
      if (/^q:[0-9a-z]{1,10}$/.test(id) && item(v)) e[id] = fields(v);
    }
  }
  if (Array.isArray(q.x)) {
    for (const id of q.x) {
      if (x.length >= 3000) break;
      if (typeof id === "string" && /^[qu]:[0-9a-z]{1,16}$/.test(id) && !x.includes(id)) x.push(id);
    }
  }
  if (Array.isArray(q.a)) {
    for (const v of q.a) {
      if (a.length >= 2000) break;
      if (v && typeof v.id === "string" && /^u:[0-9a-z]{1,16}$/.test(v.id) && item(v) && !a.some((z) => z.id === v.id)) {
        a.push({ id: v.id, ...fields(v) });
      }
    }
  }
  return { e, x, a };
}

export default async (req) => {
  const store = getStore({ name: "midan", consistency: "strong" });
  const envPin = String(process.env.ADMIN_PIN || "").trim();

  if (req.method === "GET") {
    const qx = (await store.get("questions", { type: "json" })) || { e: {}, x: [], a: [], t: 0 };
    const auth = await store.get("auth", { type: "json" });
    return json({ app: APP, kind: "questions", v: 1, hasPin: !!(auth || envPin), qx });
  }
  if (req.method !== "POST") return json({ error: "method" }, 405);

  let body;
  try {
    body = await req.json();
  } catch {
    return json({ error: "json" }, 400);
  }
  if (!body || typeof body !== "object") return json({ error: "json" }, 400);

  const now = Date.now();
  const lock = (await store.get("fails", { type: "json" })) || { n: 0, until: 0 };
  if (lock.until > now) return json({ error: "locked", until: lock.until }, 429);

  const auth = await store.get("auth", { type: "json" });
  const verify = (pin) => okPin(pin) && (envPin ? same(pin, envPin) : !!auth && same(hash(pin, auth.salt), auth.hash));
  const fail = async () => {
    lock.n = (lock.n || 0) + 1;
    if (lock.n >= 8) {
      lock.n = 0;
      lock.until = now + 15 * 60 * 1000; // ثماني محاولات خاطئة: إيقاف ربع ساعة
    }
    await store.setJSON("fails", lock);
    return json({ error: "pin" }, 401);
  };
  const pass = async () => {
    if (lock.n || lock.until) await store.setJSON("fails", { n: 0, until: 0 });
  };

  if (body.action === "setpin") {
    if (!okPin(body.pin)) return json({ error: "format" }, 400);
    if (envPin) return json({ error: "env" }, 409); // الرمز محدد من إعدادات Netlify
    if (auth && !verify(body.old)) return fail(); // تغيير الرمز يحتاج الرمز الحالي
    const salt = crypto.randomBytes(16).toString("hex");
    await store.setJSON("auth", { salt, hash: hash(body.pin, salt), at: now });
    await pass();
    return json({ ok: true });
  }

  if (!verify(body.pin)) return fail();
  await pass();

  if (body.action === "check") return json({ ok: true });

  if (body.action === "save") {
    const cur = (await store.get("questions", { type: "json" })) || { t: 0 };
    if ((+body.base || 0) !== (+cur.t || 0)) return json({ error: "conflict", qx: cur }, 409);
    const qx = clean(body.qx);
    if (!qx) return json({ error: "bad" }, 400);
    qx.t = Math.max(now, (+cur.t || 0) + 1);
    await store.setJSON("questions", qx);
    return json({ ok: true, qx });
  }

  return json({ error: "action" }, 400);
};

export const config = { path: "/api/questions" };
