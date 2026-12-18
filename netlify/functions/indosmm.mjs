import { createVerify } from "node:crypto";

const FIREBASE_PROJECT_ID = "ahli-sosmed-store";
const INDOSMM_API_URL = "https://indosmm.id/api/v2";
const CERTS_URL = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";
let cachedCerts = null;
let certsExpiresAt = 0;
let cachedServices = null;
let servicesExpiresAt = 0;

function json(statusCode, body) {
  return new Response(JSON.stringify(body), {
    status: statusCode,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
  });
}

function decodePart(part) {
  return JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
}

async function getFirebaseCerts() {
  if (cachedCerts && Date.now() < certsExpiresAt) return cachedCerts;
  const response = await fetch(CERTS_URL, { headers: { "cache-control": "no-cache" } });
  if (!response.ok) throw new Error("Tidak dapat memverifikasi token Firebase saat ini.");
  const certs = await response.json();
  const cacheControl = response.headers.get("cache-control") || "";
  const maxAge = Number((cacheControl.match(/max-age=(\d+)/) || [])[1] || 1800);
  cachedCerts = certs;
  certsExpiresAt = Date.now() + Math.max(60, maxAge - 60) * 1000;
  return certs;
}

async function verifyFirebaseUser(request) {
  const authHeader = request.headers.get("authorization") || "";
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  if (!match) throw Object.assign(new Error("Token login admin tidak ditemukan."), { statusCode: 401 });
  const token = match[1];
  const parts = token.split(".");
  if (parts.length !== 3) throw Object.assign(new Error("Token Firebase tidak valid."), { statusCode: 401 });

  let header, claims;
  try {
    header = decodePart(parts[0]);
    claims = decodePart(parts[1]);
  } catch {
    throw Object.assign(new Error("Token Firebase tidak valid."), { statusCode: 401 });
  }
  if (header.alg !== "RS256" || !header.kid) throw Object.assign(new Error("Jenis token tidak didukung."), { statusCode: 401 });
  if (claims.aud !== FIREBASE_PROJECT_ID || claims.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}` || !claims.sub || !claims.exp || claims.exp <= Math.floor(Date.now() / 1000)) {
    throw Object.assign(new Error("Token login kedaluwarsa atau bukan milik proyek ini."), { statusCode: 401 });
  }
  const certs = await getFirebaseCerts();
  const cert = certs[header.kid];
  if (!cert) throw Object.assign(new Error("Kunci verifikasi Firebase tidak ditemukan."), { statusCode: 401 });
  const verifier = createVerify("RSA-SHA256");
  verifier.update(`${parts[0]}.${parts[1]}`);
  verifier.end();
  const signature = Buffer.from(parts[2], "base64url");
  if (!verifier.verify(cert, signature)) throw Object.assign(new Error("Tanda tangan token Firebase tidak valid."), { statusCode: 401 });
  Object.defineProperty(claims, "__firebaseToken", { value: token, enumerable: false });
  return claims;
}

async function requireAdmin(request) {
  const claims = await verifyFirebaseUser(request);
  if (claims.admin !== true) throw Object.assign(new Error("Hanya akun admin AHLI SOSMED STORE yang dapat mengakses API supplier."), { statusCode: 403 });
  return claims;
}

async function getOwnedSupplierOrder(claims, storeOrderId) {
  if (!/^[A-Za-z0-9_-]{8,128}$/.test(storeOrderId)) {
    throw Object.assign(new Error("ID pesanan toko tidak valid."), { statusCode: 400 });
  }
  const url = `https://firestore.googleapis.com/v1/projects/${FIREBASE_PROJECT_ID}/databases/(default)/documents/artifacts/${FIREBASE_PROJECT_ID}/public/data/orders/${encodeURIComponent(storeOrderId)}`;
  const response = await fetch(url, { headers: { authorization: `Bearer ${claims.__firebaseToken}` } });
  if (response.status === 404) throw Object.assign(new Error("Pesanan tidak ditemukan."), { statusCode: 404 });
  if (!response.ok) throw Object.assign(new Error("Tidak dapat memverifikasi kepemilikan pesanan."), { statusCode: 403 });
  const doc = await response.json();
  const fields = doc.fields || {};
  if ((fields.customerUid?.stringValue || "") !== claims.sub) {
    throw Object.assign(new Error("Pesanan ini bukan milik akun Anda."), { statusCode: 403 });
  }
  const supplierOrderId = String(fields.supplierOrderId?.stringValue || fields.supplierOrderId?.integerValue || "");
  if (!/^\\d+$/.test(supplierOrderId)) {
    throw Object.assign(new Error("Pesanan ini belum memiliki nomor antrean supplier."), { statusCode: 409 });
  }
  return {
    storeOrderId,
    supplierOrderId,
    supplierServiceId: String(fields.supplierServiceId?.stringValue || fields.supplierServiceId?.integerValue || ""),
    productName: fields.productName?.stringValue || "Layanan",
    quantity: Number(fields.quantity?.integerValue || fields.quantity?.doubleValue || 0)
  };
}

function normalizeServiceList(data) {
  const list = Array.isArray(data) ? data : (Array.isArray(data?.services) ? data.services : null);
  if (!list) throw new Error(data?.error || "Format daftar layanan IndoSMM tidak dikenali.");
  return list.map(item => ({
    service: String(item.service ?? item.id ?? ""),
    name: String(item.name ?? ""),
    type: String(item.type ?? "Default"),
    category: String(item.category ?? ""),
    rate: item.rate,
    min: item.min,
    max: item.max,
    refill: item.refill === true || item.refill === 1 || item.refill === "true",
    cancel: item.cancel === true || item.cancel === 1 || item.cancel === "true"
  })).filter(item => item.service && item.name);
}

async function indosmmRequest(fields) {
  const apiKey = process.env.INDOSMM_API_KEY;
  if (!apiKey) throw new Error("Secret INDOSMM_API_KEY belum tersedia pada scope Functions Netlify.");
  const form = new URLSearchParams({ key: apiKey, ...Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, String(v)])) });
  const response = await fetch(INDOSMM_API_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form.toString()
  });
  const text = await response.text();
  let data;
  try { data = JSON.parse(text); } catch { throw new Error(`Respons IndoSMM bukan JSON (HTTP ${response.status}).`); }
  if (!response.ok) throw new Error(data?.error || `IndoSMM merespons HTTP ${response.status}.`);
  if (data?.error) throw new Error(String(data.error));
  return data;
}

async function getServices(force = false) {
  if (!force && cachedServices && Date.now() < servicesExpiresAt) return cachedServices;
  const data = await indosmmRequest({ action: "services" });
  cachedServices = normalizeServiceList(data);
  servicesExpiresAt = Date.now() + 5 * 60 * 1000;
  return cachedServices;
}

export default async (request) => {
  if (request.method !== "POST") return json(405, { error: "Gunakan metode POST." });
  try {
    const body = await request.json().catch(() => ({}));
    const action = String(body.action || "");

    if (action === "customer-monitor") {
      const claims = await verifyFirebaseUser(request);
      const ids = Array.isArray(body.storeOrderIds) ? [...new Set(body.storeOrderIds.map(v => String(v || "")))].slice(0, 20) : [];
      const items = [];
      for (const storeOrderId of ids) {
        try {
          const owned = await getOwnedSupplierOrder(claims, storeOrderId);
          const data = await indosmmRequest({ action: "status", order: owned.supplierOrderId });
          const remains = data.remains == null ? null : Number(data.remains);
          const progress = Number.isFinite(remains) && owned.quantity > 0
            ? Math.max(0, Math.min(100, Math.round(((owned.quantity - remains) / owned.quantity) * 100)))
            : null;
          items.push({
            storeOrderId: owned.storeOrderId, supplierOrderId: owned.supplierOrderId,
            supplierServiceId: owned.supplierServiceId, productName: owned.productName,
            quantity: owned.quantity, status: String(data.status || "Tidak diketahui"),
            remains, startCount: data.start_count ?? null, progress
          });
        } catch (e) {
          items.push({ storeOrderId, error: String(e.message || "Gagal memeriksa pesanan.").slice(0, 180) });
        }
      }
      return json(200, { items, checkedAt: new Date().toISOString() });
    }

    await requireAdmin(request);

    if (action === "services") {
      const services = await getServices(true);
      return json(200, { services, count: services.length });
    }

    if (action === "balance") {
      const data = await indosmmRequest({ action: "balance" });
      return json(200, { balance: data.balance ?? null, currency: data.currency ?? null });
    }

    if (action === "add") {
      const serviceId = String(body.service || "");
      const link = String(body.link || "").trim();
      const quantity = Number(body.quantity);
      if (!/^\d+$/.test(serviceId)) return json(400, { error: "ID layanan supplier tidak valid." });
      if (!link || link.length > 2000) return json(400, { error: "Link atau username target tidak valid." });
      if (!Number.isSafeInteger(quantity) || quantity < 1) return json(400, { error: "Jumlah pesanan tidak valid." });

      // Recheck supplier constraints and ensure the selected service uses the documented Default order format.
      const services = await getServices();
      const service = services.find(item => item.service === serviceId);
      if (!service) return json(400, { error: "ID layanan tidak ditemukan pada katalog IndoSMM. Sinkronkan ulang katalog." });
      if (String(service.type).trim().toLowerCase() !== "default") return json(400, { error: "Jenis layanan ini bukan Default dan membutuhkan format API khusus." });
      const min = Number(service.min || 1);
      const max = Number(service.max || 0);
      if (quantity < min || (max > 0 && quantity > max)) return json(400, { error: `Jumlah harus antara ${min} dan ${max || "batas supplier"}.` });

      const data = await indosmmRequest({ action: "add", service: serviceId, link, quantity });
      if (!data?.order && !data?.order_id) throw new Error("IndoSMM tidak mengembalikan ID pesanan.");
      return json(200, { order: data.order ?? data.order_id });
    }

    if (action === "status") {
      const order = String(body.order || "");
      if (!/^\d+$/.test(order)) return json(400, { error: "ID pesanan IndoSMM tidak valid." });
      const data = await indosmmRequest({ action: "status", order });
      return json(200, {
        charge: data.charge ?? null,
        start_count: data.start_count ?? null,
        status: data.status ?? "Tidak diketahui",
        remains: data.remains ?? null,
        currency: data.currency ?? null
      });
    }

    return json(400, { error: "Aksi tidak dikenal." });
  } catch (error) {
    const status = Number(error.statusCode) || 400;
    return json(status, { error: String(error.message || "Terjadi kesalahan pada integrasi IndoSMM.").slice(0, 350) });
  }
};
