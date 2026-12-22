import { createVerify } from "node:crypto";
import { cert, getApps, initializeApp } from "firebase-admin/app";
import { getFirestore } from "firebase-admin/firestore";

const FIREBASE_PROJECT_ID = "ahli-sosmed-store";
const INDOSMM_API_URL = "https://indosmm.id/api/v2";
const CERTS_URL = "https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com";
let cachedCerts = null;
let certsExpiresAt = 0;
let cachedServices = null;
let servicesExpiresAt = 0;

const STORE_DATA_ROOT = `artifacts/${FIREBASE_PROJECT_ID}/public/data`;
// Jangan masukkan order lama ke statistik karena waktu selesainya sebelum fitur ini aktif tidak diketahui.
const AVERAGE_TRACKING_START_MS = Date.parse("2026-12-22T00:00:00+07:00");
let adminDbCache = null;

function getAdminDb() {
  if (adminDbCache) return adminDbCache;
  const raw = process.env.FIREBASE_SERVICE_ACCOUNT;
  if (!raw) throw new Error("FIREBASE_SERVICE_ACCOUNT belum disetel; statistik waktu proses belum dapat diperbarui.");
  const serviceAccount = JSON.parse(raw);
  const appName = "indosmm-admin";
  const app = getApps().find(item => item.name === appName)
    || initializeApp({ credential: cert(serviceAccount), projectId: FIREBASE_PROJECT_ID }, appName);
  adminDbCache = getFirestore(app);
  return adminDbCache;
}

function toMillis(value) {
  if (value && typeof value.toMillis === "function") return value.toMillis();
  if (typeof value === "number" && Number.isFinite(value)) return value;
  const parsed = new Date(value || 0).getTime();
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

async function recordSupplierCompletion(storeOrderId, expectedSupplierOrderId, supplierData = {}) {
  const db = getAdminDb();
  const orderRef = db.doc(`${STORE_DATA_ROOT}/orders/${storeOrderId}`);
  const orderSnap = await orderRef.get();
  if (!orderSnap.exists) throw new Error("Pesanan toko untuk pencatatan estimasi tidak ditemukan.");

  const order = orderSnap.data();
  const savedSupplierOrderId = String(order.supplierOrderId || "");
  if (!savedSupplierOrderId || savedSupplierOrderId !== String(expectedSupplierOrderId)) {
    throw new Error("ID pesanan supplier tidak cocok dengan pesanan toko.");
  }

  const now = new Date().toISOString();
  const completedAt = order.completedAt || now;
  await orderRef.set({
    status: "Selesai",
    completedAt,
    supplierStatus: String(supplierData.status || "Completed"),
    supplierRemains: supplierData.remains ?? null,
    supplierStartCount: supplierData.start_count ?? null,
    supplierCharge: supplierData.charge ?? null,
    supplierCurrency: supplierData.currency ?? null,
    supplierLastCheckedAt: now
  }, { merge: true });

  const serviceId = String(order.supplierServiceId || "");
  const createdAtMs = toMillis(order.supplierDispatchedAt || order.supplierDispatchStartedAt || order.createdAt);
  const completedAtMs = toMillis(completedAt);
  const durationSeconds = Math.round((completedAtMs - createdAtMs) / 1000);
  if (!serviceId || !createdAtMs || durationSeconds <= 0) {
    return { recorded: false, reason: "Data waktu mulai atau ID layanan belum tersedia.", completedAt };
  }
  if (createdAtMs < AVERAGE_TRACKING_START_MS) {
    await orderRef.set({ averageProcessingRecorded: true, averageProcessingIgnored: "order_sebelum_pelacakan" }, { merge: true });
    return { recorded: false, reason: "Pesanan dibuat sebelum pelacakan rata-rata diaktifkan.", completedAt };
  }

  const productsRef = db.collection(`${STORE_DATA_ROOT}/products`);
  const productQuery = await productsRef.where("supplierServiceId", "==", serviceId).limit(1).get();
  if (productQuery.empty) {
    return { recorded: false, reason: "Produk terkait layanan supplier tidak ditemukan.", completedAt };
  }

  const productRef = productQuery.docs[0].ref;
  const sampleRef = productRef.collection("processingSamples").doc(storeOrderId);
  await db.runTransaction(async (tx) => {
    const sampleSnap = await tx.get(sampleRef);
    if (!sampleSnap.exists) {
      tx.create(sampleRef, {
        storeOrderId,
        supplierServiceId: serviceId,
        startedAtMs: createdAtMs,
        completedAtMs,
        durationSeconds,
        recordedAt: now
      });
    }
  });

  const sampleSnapshot = await productRef.collection("processingSamples")
    .orderBy("completedAtMs", "desc")
    .limit(30)
    .get();
  const durations = sampleSnapshot.docs
    .map(item => Number(item.data().durationSeconds))
    .filter(value => Number.isFinite(value) && value > 0);
  const averageSeconds = durations.length
    ? Math.round(durations.reduce((sum, value) => sum + value, 0) / durations.length)
    : null;

  await productRef.set({
    averageProcessingSeconds: averageSeconds,
    averageProcessingSampleCount: durations.length,
    averageProcessingUpdatedAt: now,
    averageProcessingWindow: 30
  }, { merge: true });
  await orderRef.set({ averageProcessingRecorded: true }, { merge: true });

  return { recorded: true, completedAt, averageProcessingSeconds: averageSeconds, sampleCount: durations.length };
}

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
  if (!/^\d+$/.test(supplierOrderId)) {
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

function normalizeSupplierType(value) {
  return String(value || "Default").trim().toLowerCase().replace(/[_-]+/g, " ").replace(/\s+/g, " ");
}

function splitCustomComments(value) {
  if (!Array.isArray(value)) return [];
  return value.map(item => String(item ?? "").trim());
}

function taggedError(message, code, flags = {}, statusCode = 400) {
  return Object.assign(new Error(String(message || "Terjadi kesalahan IndoSMM.")), {
    code,
    statusCode,
    ...flags
  });
}

function classifyExplicitSupplierRejection(message) {
  const value = String(message || "").toLowerCase();

  // Refund only when the supplier explicitly says its own balance is insufficient.
  if (/insufficient.{0,24}balance|balance.{0,24}(insufficient|too low|not enough|low)|not enough.{0,24}balance|low.{0,12}balance|insufficient funds|not enough funds|no funds|saldo\s+(?:supplier\s+)?(?:tidak\s+)?cukup|saldo\s+tidak\s+mencukupi/.test(value)) {
    return { code: "SUPPLIER_INSUFFICIENT_BALANCE", refundEligible: true };
  }

  if (/invalid\s+api\s+key|api\s+key.{0,12}(invalid|unauthorized)|unauthorized|authentication failed|invalid credentials/.test(value)) {
    return { code: "SYSTEM_CONFIGURATION_ERROR", refundEligible: true };
  }

  // These errors are attributable to the customer's target/data and are not refundable.
  if (/private|privat|target.{0,24}(invalid|not found|tidak valid|tidak ditemukan)|(?:invalid|incorrect|wrong).{0,16}(link|url|username|target)|(?:link|url|username|target).{0,16}(invalid|not found|not accessible|tidak valid|tidak ditemukan)|user.{0,12}not found|account.{0,12}not found/.test(value)) {
    return { code: "CUSTOMER_TARGET_INVALID", refundEligible: false };
  }

  // These are clear supplier-side rejections received before an order ID is returned.
  if (/service (?:is )?(?:unavailable|inactive|disabled|not available|not found)|layanan.{0,24}(tidak tersedia|dinonaktifkan|tidak ditemukan)|provider.{0,16}(maintenance|unavailable)|maintenance/.test(value)) {
    return { code: "SUPPLIER_SERVICE_UNAVAILABLE", refundEligible: true };
  }

  // A generic provider error does not prove the order was not accepted.
  return { code: "SUPPLIER_RESULT_UNCERTAIN", reviewRequired: true };
}

async function indosmmRequest(fields) {
  const apiKey = process.env.INDOSMM_API_KEY;
  if (!apiKey) {
    throw taggedError(
      "Secret INDOSMM_API_KEY belum tersedia pada scope Functions Netlify.",
      "SYSTEM_CONFIGURATION_ERROR",
      { refundEligible: true }
    );
  }

  const form = new URLSearchParams({ key: apiKey, ...Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, String(v)])) });
  let response;
  try {
    response = await fetch(INDOSMM_API_URL, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: form.toString()
    });
  } catch (error) {
    // A network failure during an add call can happen after the supplier accepted it.
    // Never refund in this case until the admin checks the supplier order history.
    if (fields.action === "add") {
      throw taggedError(
        "Koneksi ke IndoSMM terputus saat mengirim pesanan; penerimaan supplier belum dapat dipastikan.",
        "SUPPLIER_REQUEST_UNCERTAIN",
        { reviewRequired: true },
        502
      );
    }
    throw error;
  }

  const text = await response.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    if (fields.action === "add") {
      throw taggedError(
        `Respons IndoSMM bukan JSON (HTTP ${response.status}); penerimaan pesanan belum dapat dipastikan.`,
        "SUPPLIER_RESPONSE_UNCERTAIN",
        { reviewRequired: true },
        502
      );
    }
    throw new Error(`Respons IndoSMM bukan JSON (HTTP ${response.status}).`);
  }

  if (!response.ok || data?.error) {
    const message = String(data?.error || `IndoSMM merespons HTTP ${response.status}.`);
    if (fields.action === "add") {
      const classification = classifyExplicitSupplierRejection(message);
      throw taggedError(message, classification.code, {
        refundEligible: classification.refundEligible === true,
        reviewRequired: classification.reviewRequired === true
      }, response.status >= 500 ? 502 : 400);
    }
    throw new Error(message);
  }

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
          const supplierStatus = String(data.status || "Tidak diketahui");
          const remains = data.remains == null ? null : Number(data.remains);
          const progress = Number.isFinite(remains) && owned.quantity > 0
            ? Math.max(0, Math.min(100, Math.round(((owned.quantity - remains) / owned.quantity) * 100)))
            : null;
          let completion = null;
          if (supplierStatus.toLowerCase() === "completed") {
            try {
              completion = await recordSupplierCompletion(owned.storeOrderId, owned.supplierOrderId, data);
            } catch (completionError) {
              console.error("Pencatatan estimasi waktu selesai gagal:", completionError);
            }
          }
          items.push({
            storeOrderId: owned.storeOrderId, supplierOrderId: owned.supplierOrderId,
            supplierServiceId: owned.supplierServiceId, productName: owned.productName,
            quantity: owned.quantity, status: supplierStatus,
            remains, startCount: data.start_count ?? null, progress,
            completionRecorded: completion?.recorded === true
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
      const serviceId = String(body.service || "").trim();
      const link = String(body.link || "").trim();
      const expectedType = normalizeSupplierType(body.supplierType || "Default");
      if (!/^\d+$/.test(serviceId)) {
        throw taggedError("ID layanan supplier tidak valid.", "SUPPLIER_CATALOG_ERROR", { refundEligible: true });
      }
      if (!link || link.length > 2000) {
        throw taggedError("Link atau username target tidak valid.", "CUSTOMER_TARGET_INVALID", { refundEligible: false });
      }

      // Fetch supplier catalogue before creating an order. Any validation failure
      // below is still pre-submit, so no supplier order has been created yet.
      let services;
      try {
        services = await getServices();
      } catch (error) {
        if (error.code === "SYSTEM_CONFIGURATION_ERROR") throw error;
        throw taggedError(
          `Katalog layanan IndoSMM tidak dapat diperiksa: ${error.message || error}`,
          "SUPPLIER_CATALOG_UNAVAILABLE",
          { refundEligible: true },
          502
        );
      }

      const service = services.find(item => item.service === serviceId);
      if (!service) {
        throw taggedError(
          "ID layanan tidak ditemukan pada katalog IndoSMM. Layanan mungkin sudah dihapus atau berubah.",
          "SUPPLIER_CATALOG_ERROR",
          { refundEligible: true }
        );
      }

      const actualType = normalizeSupplierType(service.type);
      if (actualType !== expectedType) {
        throw taggedError(
          "Jenis layanan IndoSMM berubah sejak layanan dimasukkan ke toko. Pesanan belum dikirim ke supplier; sinkronkan katalog lalu periksa pesanan.",
          "SUPPLIER_SERVICE_TYPE_CHANGED",
          { refundEligible: true }
        );
      }
      if (!["default", "custom comments"].includes(actualType)) {
        throw taggedError(
          `Tipe layanan ${service.type} belum didukung untuk pemesanan otomatis.`,
          "SUPPLIER_CATALOG_ERROR",
          { refundEligible: true }
        );
      }

      let addFields;
      let quantity;
      if (actualType === "custom comments") {
        const comments = splitCustomComments(body.comments);
        if (!comments.length || comments.some(comment => !comment || /[\r\n]/.test(comment))) {
          throw taggedError(
            "Daftar Custom Comments kosong atau memiliki baris komentar yang tidak valid.",
            "CUSTOMER_COMMENTS_INVALID",
            { refundEligible: true }
          );
        }
        quantity = comments.length;
        const requestedQuantity = Number(body.quantity);
        if (!Number.isSafeInteger(requestedQuantity) || requestedQuantity !== quantity) {
          throw taggedError(
            "Jumlah komentar tidak sama dengan jumlah yang dihitung dari daftar komentar.",
            "CUSTOMER_COMMENTS_INVALID",
            { refundEligible: true }
          );
        }
        addFields = { action: "add", service: serviceId, link, comments: comments.join("\n") };
      } else {
        quantity = Number(body.quantity);
        if (!Number.isSafeInteger(quantity) || quantity < 1) {
          throw taggedError("Jumlah pesanan tidak valid.", "CUSTOMER_QUANTITY_INVALID", { refundEligible: false });
        }
        addFields = { action: "add", service: serviceId, link, quantity };
      }

      const min = Number(service.min || 1);
      const max = Number(service.max || 0);
      if (!Number.isSafeInteger(min) || min < 1 || !Number.isFinite(max) || (max > 0 && (!Number.isSafeInteger(max) || max < min))) {
        throw taggedError("Batas jumlah layanan dari katalog IndoSMM tidak valid.", "SUPPLIER_CATALOG_ERROR", { refundEligible: true });
      }
      if (quantity < min || (max > 0 && quantity > max)) {
        throw taggedError(
          `Batas layanan supplier berubah. Jumlah harus antara ${min} dan ${max || "batas supplier"}.`,
          "SUPPLIER_SERVICE_CONSTRAINT_CHANGED",
          { refundEligible: true }
        );
      }

      const data = await indosmmRequest(addFields);
      if (!data?.order && !data?.order_id) {
        throw taggedError(
          "IndoSMM tidak mengembalikan ID pesanan; penerimaan pesanan belum dapat dipastikan.",
          "SUPPLIER_RESPONSE_UNCERTAIN",
          { reviewRequired: true },
          502
        );
      }
      return json(200, { order: data.order ?? data.order_id, quantity, type: service.type });
    }

    if (action === "status") {
      const order = String(body.order || "");
      if (!/^\d+$/.test(order)) return json(400, { error: "ID pesanan IndoSMM tidak valid." });
      const data = await indosmmRequest({ action: "status", order });
      const supplierStatus = String(data.status ?? "Tidak diketahui");
      let completion = null;
      const storeOrderId = String(body.storeOrderId || "").trim();
      if (supplierStatus.toLowerCase() === "completed" && storeOrderId) {
        if (!/^[A-Za-z0-9_-]{8,128}$/.test(storeOrderId)) {
          throw Object.assign(new Error("ID pesanan toko tidak valid untuk pencatatan estimasi."), { statusCode: 400 });
        }
        try {
          completion = await recordSupplierCompletion(storeOrderId, order, data);
        } catch (completionError) {
          console.error("Pencatatan estimasi waktu selesai gagal:", completionError);
        }
      }
      return json(200, {
        charge: data.charge ?? null,
        start_count: data.start_count ?? null,
        status: supplierStatus,
        remains: data.remains ?? null,
        currency: data.currency ?? null,
        completedAt: completion?.completedAt || null,
        completionRecorded: completion?.recorded === true,
        averageProcessingSeconds: completion?.averageProcessingSeconds ?? null,
        averageProcessingSampleCount: completion?.sampleCount ?? null
      });
    }

    return json(400, { error: "Aksi tidak dikenal." });
  } catch (error) {
    const status = Number(error.statusCode) || 400;
    const body = {
      error: String(error.message || "Terjadi kesalahan pada integrasi IndoSMM.").slice(0, 350)
    };
    if (error.code) body.code = String(error.code);
    if (error.refundEligible === true) body.refundEligible = true;
    if (error.reviewRequired === true) body.reviewRequired = true;
    return json(status, body);
  }
};
