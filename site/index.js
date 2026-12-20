'use strict';

const crypto = require('crypto');
const { onCall, onRequest, HttpsError } = require('firebase-functions/v2/https');
const { defineSecret } = require('firebase-functions/params');
const { initializeApp } = require('firebase-admin/app');
const { getFirestore, FieldValue } = require('firebase-admin/firestore');
const logger = require('firebase-functions/logger');

initializeApp();
const db = getFirestore();

// Must match the appId used by site/index.html.
const APP_ID = 'ahli-sosmed-store';
const MIN_DEPOSIT = 10000;
// Conservative cap for the first Sandbox integration. Fintar requires extra
// delivery fields for transactions above Rp1,000,000 as of its current docs.
const MAX_DEPOSIT = 1000000;
const FINTAR_API_URL = 'https://api.fintar.id/v1/transactions';

const FINTAR_API_KEY = defineSecret('FINTAR_API_KEY');
const FINTAR_WEBHOOK_SECRET = defineSecret('FINTAR_WEBHOOK_SECRET');

const dataCollection = (name) => db
  .collection('artifacts').doc(APP_ID)
  .collection('public').doc('data')
  .collection(name);

const customersCol = () => dataCollection('customers');
const depositRequestsCol = () => dataCollection('depositRequests');
const walletTransactionsCol = () => dataCollection('walletTransactions');

function normalizeIndonesianPhone(value) {
  if (!value) return null;
  let phone = String(value).trim().replace(/[\s().-]/g, '');
  if (phone.startsWith('0')) phone = `+62${phone.slice(1)}`;
  else if (phone.startsWith('62')) phone = `+${phone}`;
  if (!/^\+[1-9]\d{7,14}$/.test(phone)) return null;
  return phone;
}

function verifyFintarSignature(rawBody, signatureHeader, secret) {
  if (!Buffer.isBuffer(rawBody) || !signatureHeader || !secret) return false;
  const parts = String(signatureHeader).split(',').map((part) => part.trim());
  const timestampPart = parts.find((part) => part.startsWith('t='));
  if (!timestampPart) return false;
  const timestampText = timestampPart.slice(2);
  const timestamp = Number(timestampText);
  if (!Number.isSafeInteger(timestamp)) return false;
  if (Math.abs(Date.now() / 1000 - timestamp) > 300) return false;

  const expected = crypto.createHmac('sha256', secret)
    .update(`${timestampText}.`)
    .update(rawBody)
    .digest();

  return parts
    .filter((part) => part.startsWith('v1='))
    .some((part) => {
      const suppliedHex = part.slice(3);
      if (!/^[a-f0-9]{64}$/i.test(suppliedHex)) return false;
      const supplied = Buffer.from(suppliedHex, 'hex');
      return supplied.length === expected.length && crypto.timingSafeEqual(supplied, expected);
    });
}

exports.createDepositPayment = onCall(
  { secrets: [FINTAR_API_KEY], maxInstances: 5 },
  async (request) => {
    if (!request.auth) {
      throw new HttpsError('unauthenticated', 'Silakan login sebelum membuat deposit.');
    }

    const uid = request.auth.uid;
    const amount = Number(request.data?.amount);
    const requestId = String(request.data?.requestId || '').trim();

    if (!Number.isSafeInteger(amount) || amount < MIN_DEPOSIT || amount > MAX_DEPOSIT) {
      throw new HttpsError(
        'invalid-argument',
        `Nominal deposit harus Rp${MIN_DEPOSIT.toLocaleString('id-ID')} sampai Rp${MAX_DEPOSIT.toLocaleString('id-ID')}.`
      );
    }
    if (!/^[A-Za-z0-9_-]{12,80}$/.test(requestId)) {
      throw new HttpsError('invalid-argument', 'ID permintaan tidak valid. Silakan ulangi dari halaman deposit.');
    }

    const apiKey = FINTAR_API_KEY.value();
    if (!apiKey || (!apiKey.startsWith('ft_test_') && !apiKey.startsWith('ft_live_'))) {
      throw new HttpsError('failed-precondition', 'API Key Fintar belum disetel dengan benar.');
    }

    const customerRef = customersCol().doc(uid);
    const depositRef = depositRequestsCol().doc(requestId);
    const [customerSnap, existingDepositSnap] = await Promise.all([
      customerRef.get(),
      depositRef.get(),
    ]);

    if (!customerSnap.exists) {
      throw new HttpsError('failed-precondition', 'Profil pelanggan tidak ditemukan. Silakan login ulang.');
    }

    // Reuse a previously created checkout if the callable is retried with the same requestId.
    if (existingDepositSnap.exists) {
      const existing = existingDepositSnap.data();
      if (existing.customerUid !== uid || Number(existing.amount) !== amount) {
        throw new HttpsError('already-exists', 'ID deposit sudah digunakan untuk permintaan lain.');
      }
      if (existing.checkoutUrl && existing.paymentStatus === 'pending') {
        return {
          depositId: depositRef.id,
          checkoutUrl: existing.checkoutUrl,
          depositAmount: amount,
          paymentAmount: Number(existing.paymentAmount || amount),
          fee: Number(existing.gatewayFee || 0),
          expiresAt: existing.expiresAt || null,
        };
      }
      if (existing.creditedAt) {
        throw new HttpsError('already-exists', 'Deposit ini sudah dibayar dan masuk ke saldo.');
      }
    }

    const profile = customerSnap.data();
    const authEmail = request.auth.token.email || '';
    const email = String(profile.email || authEmail || '').trim();
    const phone = normalizeIndonesianPhone(profile.whatsapp || request.auth.token.phone_number || '');
    const name = String(profile.name || request.auth.token.name || email.split('@')[0] || 'Pelanggan')
      .trim().slice(0, 120);

    if (!email && !phone) {
      throw new HttpsError(
        'failed-precondition',
        'Profil perlu memiliki email atau nomor WhatsApp aktif sebelum membuat deposit.'
      );
    }

    const now = new Date().toISOString();
    const livemode = apiKey.startsWith('ft_live_');
    await depositRef.set({
      customerUid: uid,
      customerName: name,
      customerEmail: email || '',
      amount,
      proofPath: '',
      status: 'Menunggu Pembayaran',
      paymentProvider: 'fintar',
      paymentStatus: 'creating',
      livemode,
      createdAt: now,
    }, { merge: true });

    const customer = { name };
    if (email) customer.email = email;
    else customer.phone = phone;

    const payload = {
      description: `Deposit saldo AHLI SOSMED STORE Rp${amount.toLocaleString('id-ID')}`,
      external_id: depositRef.id,
      merchant_ref: `AHLI-${depositRef.id}`.slice(0, 64),
      customer,
      order_items: [
        { name: 'Deposit saldo AHLI SOSMED STORE', price: amount, quantity: 1 },
      ],
      fee_bearer: 'customer',
      expires_in_minutes: 30,
      // Hosted Checkout: customer data above is already supplied; buyer picks
      // an enabled payment method and completes payment on Fintar's page.
      checkout: {
        steps: ['payment_method', 'payment'],
        is_name_required: false,
        is_email_required: false,
        is_phone_required: false,
      },
    };

    let response;
    let result;
    try {
      response = await fetch(FINTAR_API_URL, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${apiKey}`,
          'Content-Type': 'application/json',
          'Idempotency-Key': `ahli-deposit-${depositRef.id}`,
        },
        body: JSON.stringify(payload),
      });
      result = await response.json();
    } catch (error) {
      logger.error('Fintar create request failed', error);
      await depositRef.set({ paymentStatus: 'create_error', lastError: 'Koneksi ke penyedia pembayaran gagal.' }, { merge: true });
      throw new HttpsError('unavailable', 'Tidak dapat menghubungi Fintar. Coba lagi beberapa saat.');
    }

    if (!response.ok || !result.checkout_url || !result.id) {
      logger.error('Fintar rejected create request', {
        status: response.status,
        error: result?.error || result?.message || 'unknown_error',
        requestId: result?.request_id,
      });
      await depositRef.set({
        paymentStatus: 'create_error',
        lastError: String(result?.message || result?.error || `HTTP ${response.status}`).slice(0, 250),
      }, { merge: true });
      throw new HttpsError('failed-precondition', 'Fintar belum dapat membuat pembayaran. Periksa kanal aktif dan data merchant di Sandbox.');
    }

    const paymentAmount = Number(result.amount || amount);
    const gatewayFee = Number(result.fee || 0);
    await depositRef.set({
      paymentStatus: 'pending',
      paymentRequestId: result.id,
      checkoutUrl: result.checkout_url,
      paymentAmount,
      gatewayFee,
      feeBearer: result.fee_bearer || 'customer',
      expiresAt: result.expires_at || null,
      fintarCreatedAt: result.created_at || now,
      livemode: Boolean(result.livemode),
    }, { merge: true });

    return {
      depositId: depositRef.id,
      checkoutUrl: result.checkout_url,
      depositAmount: amount,
      paymentAmount,
      fee: gatewayFee,
      expiresAt: result.expires_at || null,
    };
  }
);

exports.fintarWebhook = onRequest(
  { secrets: [FINTAR_WEBHOOK_SECRET], maxInstances: 10 },
  async (req, res) => {
    if (req.method !== 'POST') {
      res.set('Allow', 'POST').status(405).send('Method not allowed');
      return;
    }

    const rawBody = req.rawBody;
    const signature = req.get('Fintar-Signature-V1');
    if (!verifyFintarSignature(rawBody, signature, FINTAR_WEBHOOK_SECRET.value())) {
      logger.warn('Rejected Fintar webhook: invalid signature or timestamp');
      res.status(400).send('Invalid signature');
      return;
    }

    let event;
    try {
      event = JSON.parse(rawBody.toString('utf8'));
    } catch (_error) {
      res.status(400).send('Invalid JSON');
      return;
    }

    if (event.type !== 'payment.paid') {
      res.status(200).json({ received: true, ignored: true });
      return;
    }

    const eventId = String(event.id || req.get('Fintar-Event-Id') || '');
    const data = event.data || {};
    const depositId = String(data.external_id || '');
    const paymentRequestId = String(data.payment_request_id || '');

    if (!/^evt_[A-Za-z0-9_-]+$/.test(eventId) || !depositId || !paymentRequestId) {
      res.status(400).send('Missing event or payment reference');
      return;
    }
    if (data.status !== 'succeeded' || data.currency !== 'IDR') {
      res.status(400).send('Payment is not a successful IDR payment');
      return;
    }

    const eventRef = db.collection('fintarWebhookEvents').doc(eventId);
    const depositRef = depositRequestsCol().doc(depositId);

    try {
      await db.runTransaction(async (tx) => {
        const eventSnap = await tx.get(eventRef);
        if (eventSnap.exists) return;

        const depositSnap = await tx.get(depositRef);
        if (!depositSnap.exists) throw new Error('Deposit request not found');
        const deposit = depositSnap.data();

        if (deposit.paymentProvider !== 'fintar' || deposit.paymentRequestId !== paymentRequestId) {
          throw new Error('Payment request does not match the deposit');
        }
        if (Boolean(deposit.livemode) !== Boolean(event.livemode)) {
          throw new Error('Sandbox/live mode mismatch');
        }
        if (data.fee_bearer !== 'customer' || Number(data.net) !== Number(deposit.amount)) {
          throw new Error('Paid net amount does not match the requested deposit');
        }

        // A separate check on the deposit prevents a second event ID from
        // crediting the same payment a second time.
        if (deposit.creditedAt || deposit.status === 'Disetujui') {
          tx.create(eventRef, {
            type: event.type,
            paymentRequestId,
            depositId,
            processedAt: FieldValue.serverTimestamp(),
            duplicatePayment: true,
          });
          return;
        }

        const uid = String(deposit.customerUid || '');
        if (!uid) throw new Error('Deposit has no customer UID');
        const customerRef = customersCol().doc(uid);
        const ledgerRef = walletTransactionsCol().doc(`fintar_${depositId}`);
        const [customerSnap, ledgerSnap] = await Promise.all([
          tx.get(customerRef),
          tx.get(ledgerRef),
        ]);
        if (!customerSnap.exists) throw new Error('Customer profile not found');
        if (ledgerSnap.exists) throw new Error('Wallet ledger already exists without credited marker');

        const balanceBefore = Number(customerSnap.data().balance || 0);
        const creditAmount = Number(deposit.amount);
        const balanceAfter = balanceBefore + creditAmount;
        if (!Number.isSafeInteger(balanceAfter)) throw new Error('Invalid resulting wallet balance');
        const paidAt = data.paid_at || new Date().toISOString();

        tx.update(customerRef, {
          balance: balanceAfter,
          walletUpdatedAt: FieldValue.serverTimestamp(),
          lastWalletTransactionId: ledgerRef.id,
        });
        tx.create(ledgerRef, {
          customerUid: uid,
          type: 'deposit',
          amount: creditAmount,
          balanceBefore,
          balanceAfter,
          referenceId: depositId,
          description: 'Deposit otomatis melalui Fintar',
          createdAt: paidAt,
          approvedBy: 'Fintar Webhook',
          paymentProvider: 'fintar',
          paymentRequestId,
          fintarEventId: eventId,
        });
        tx.update(depositRef, {
          status: 'Disetujui',
          paymentStatus: 'succeeded',
          paidAmount: Number(data.amount || 0),
          gatewayFee: Number(data.fee || 0),
          paidNet: Number(data.net),
          feeBearer: data.fee_bearer,
          paidAt,
          creditedAt: FieldValue.serverTimestamp(),
          reviewedAt: FieldValue.serverTimestamp(),
          reviewedBy: 'Fintar Webhook',
        });
        tx.create(eventRef, {
          type: event.type,
          paymentRequestId,
          depositId,
          customerUid: uid,
          creditedAmount: creditAmount,
          processedAt: FieldValue.serverTimestamp(),
        });
      });

      res.status(200).json({ received: true });
    } catch (error) {
      logger.error('Fintar webhook processing failed', {
        eventId,
        depositId,
        message: error.message,
      });
      res.status(500).send('Webhook processing failed');
    }
  }
);
