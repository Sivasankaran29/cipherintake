import { timingSafeEqual } from 'node:crypto';

export function getBillingConfig() {
  const upiId = process.env.GPAY_UPI_ID?.trim() || null;
  return {
    upiId,
    gpayNumber: process.env.GPAY_NUMBER?.trim() || null,
    payeeName: process.env.BILLING_PAYEE_NAME?.trim() || 'CipherIntake',
    proPriceInr: Number(process.env.BILLING_PRO_PRICE_INR) || 1700,
  };
}

/** Builds a standard UPI deep link that opens GPay / PhonePe / Paytm with amount prefilled. */
export function buildUpiLink(upiId: string, payeeName: string, amountInr: number, note: string): string {
  const p = new URLSearchParams({ pa: upiId, pn: payeeName, am: String(amountInr), cu: 'INR', tn: note });
  return `upi://pay?${p.toString()}`;
}

export function isBillingAdmin(req: Request): boolean {
  const secret = process.env.BILLING_ADMIN_SECRET;
  if (!secret || secret.length < 16) return false;
  const header = req.headers.get('authorization') ?? '';
  const given = header.startsWith('Bearer ') ? header.slice(7) : '';
  const a = Buffer.from(given);
  const b = Buffer.from(secret);
  return a.length === b.length && timingSafeEqual(a, b);
}
