import { createHmac, timingSafeEqual } from 'node:crypto';
import { AuthError } from '../services/authService.ts';

export interface StripeWebhookEvent {
  id: string;
  type: string;
  data: {
    object: Record<string, unknown>;
  };
}

export interface CreateStripeCustomerInput {
  email: string;
  name: string;
  tenantId: string;
}

export interface CreateCheckoutSessionInput {
  customerId: string;
  priceId: string;
  tenantId: string;
  planId: string;
  successUrl: string;
  cancelUrl: string;
}

export interface CreatePortalSessionInput {
  customerId: string;
  returnUrl: string;
}

export interface StripeGateway {
  createCustomer(input: CreateStripeCustomerInput): Promise<{ id: string }>;
  createCheckoutSession(input: CreateCheckoutSessionInput): Promise<{ id: string; url: string }>;
  createPortalSession(input: CreatePortalSessionInput): Promise<{ id: string; url: string }>;
}

/**
 * Verifies Stripe's `Stripe-Signature: t=<ts>,v1=<hex>` header using HMAC-SHA256
 * and constant-time comparison, rejecting replayed or tampered payloads.
 */
export function verifyStripeWebhookSignature(
  rawBody: string,
  signatureHeader: string | undefined,
  webhookSecret: string,
  toleranceSeconds = 300,
  nowSeconds = Math.floor(Date.now() / 1000),
): StripeWebhookEvent {
  if (!signatureHeader) {
    throw new AuthError(400, 'Missing Stripe-Signature header.');
  }
  if (!webhookSecret) {
    throw new AuthError(500, 'STRIPE_WEBHOOK_SECRET is not configured.');
  }

  let timestamp: number | null = null;
  const v1Signatures: string[] = [];

  for (const part of signatureHeader.split(',')) {
    const [k, v] = part.split('=', 2);
    if (k === 't' && v) {
      timestamp = Number(v);
    } else if (k === 'v1' && v) {
      v1Signatures.push(v);
    }
  }

  if (!timestamp || !Number.isFinite(timestamp) || v1Signatures.length === 0) {
    throw new AuthError(400, 'Invalid Stripe-Signature header format.');
  }

  if (Math.abs(nowSeconds - timestamp) > toleranceSeconds) {
    throw new AuthError(400, 'Stripe webhook signature timestamp outside tolerance.');
  }

  const signedPayload = `${timestamp}.${rawBody}`;
  const expectedHex = createHmac('sha256', webhookSecret).update(signedPayload, 'utf8').digest('hex');
  const expectedBuf = Buffer.from(expectedHex, 'hex');

  const valid = v1Signatures.some((sigHex) => {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== expectedHex.length) {
      return false;
    }
    return timingSafeEqual(Buffer.from(sigHex, 'hex'), expectedBuf);
  });

  if (!valid) {
    throw new AuthError(400, 'Invalid Stripe webhook signature.');
  }

  try {
    return JSON.parse(rawBody) as StripeWebhookEvent;
  } catch {
    throw new AuthError(400, 'Malformed Stripe webhook JSON payload.');
  }
}

export class HttpStripeGateway implements StripeGateway {
  private readonly secretKey: string;
  private readonly apiBaseUrl: string;

  constructor(secretKey: string, apiBaseUrl = 'https://api.stripe.com/v1') {
    this.secretKey = secretKey;
    this.apiBaseUrl = apiBaseUrl.replace(/\/+$/, '');
  }

  private async postForm<T>(path: string, params: Record<string, string>): Promise<T> {
    if (!this.secretKey) {
      throw new AuthError(503, 'STRIPE_SECRET_KEY is not configured.');
    }
    const body = new URLSearchParams(params).toString();
    const res = await fetch(`${this.apiBaseUrl}${path}`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${this.secretKey}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body,
    });
    const data = (await res.json().catch(() => ({}))) as { error?: { message?: string } } & T;
    if (!res.ok) {
      throw new AuthError(502, data.error?.message ?? `Stripe API error (${res.status})`);
    }
    return data;
  }

  async createCustomer(input: CreateStripeCustomerInput): Promise<{ id: string }> {
    return this.postForm<{ id: string }>('/customers', {
      email: input.email,
      name: input.name,
      'metadata[tenant_id]': input.tenantId,
    });
  }

  async createCheckoutSession(
    input: CreateCheckoutSessionInput,
  ): Promise<{ id: string; url: string }> {
    return this.postForm<{ id: string; url: string }>('/checkout/sessions', {
      mode: 'subscription',
      customer: input.customerId,
      'line_items[0][price]': input.priceId,
      'line_items[0][quantity]': '1',
      success_url: input.successUrl,
      cancel_url: input.cancelUrl,
      'metadata[tenant_id]': input.tenantId,
      'metadata[plan_id]': input.planId,
      'subscription_data[metadata][tenant_id]': input.tenantId,
      'subscription_data[metadata][plan_id]': input.planId,
    });
  }

  async createPortalSession(
    input: CreatePortalSessionInput,
  ): Promise<{ id: string; url: string }> {
    return this.postForm<{ id: string; url: string }>('/billing_portal/sessions', {
      customer: input.customerId,
      return_url: input.returnUrl,
    });
  }
}
