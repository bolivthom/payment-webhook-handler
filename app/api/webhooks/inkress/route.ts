import { NextRequest, NextResponse } from 'next/server';
import { processPaymentWebhook } from '@/app/lib/inkress-payments';
import { syncInkressSubscription } from '@/app/lib/inkress-billing';
import prisma from '@/app/lib/db';
import crypto from 'crypto';

const amount = data.total || data.amount || DEFAULT_SUBSCRIPTION_AMOUNT_JMD;

/**
 * Inkress Webhook Handler
 *
 * Unified webhook endpoint for all Inkress events across merchants and subscriptions.
 *
 * Key Events:
 * - orders.paid - Transaction completion
 * - subscriptions.activated - Recurring billing activation
 * - subscriptions.cancelled - Subscription cancellation
 * - subscriptions.expired - Subscription expiration
 *
 * Configure webhook URL in Inkress dashboard:
 * https://your-domain.com/api/webhooks/inkress
 *
 * Reference: https://dev.inkress.com/marketplace-integration.html
 */

/**
 * Verify Inkress webhook signature
 * Inkress uses: crypto.mac(:hmac, :sha256, secret, body) |> Base.encode64()
 * The signature is Base64 encoded HMAC-SHA256
 */
function verifyWebhookSignature(payload: string, signature: string | null): boolean {
  const secret = process.env.INKRESS_WEBHOOK_SECRET;

  if (!secret) {
    // Fail closed in production — an unsigned webhook must never be trusted there.
    if (process.env.NODE_ENV === 'production') {
      console.error('[INKRESS_WEBHOOK] INKRESS_WEBHOOK_SECRET is not set in production — rejecting webhook');
      return false;
    }
    console.warn('[INKRESS_WEBHOOK] No webhook secret configured, skipping verification (non-production only)');
    return true;
  }

  if (!signature) {
    console.error('[INKRESS_WEBHOOK] No signature provided in request');
    return false;
  }

  try {
    // Inkress uses Base64-encoded HMAC-SHA256
    const expectedSignature = crypto
      .createHmac('sha256', secret)
      .update(payload)
      .digest('base64');

    // Use timing-safe comparison to prevent timing attacks
    return crypto.timingSafeEqual(
      Buffer.from(signature),
      Buffer.from(expectedSignature)
    );
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Signature verification error:', error);
    return false;
  }
}

export async function POST(request: NextRequest) {
  try {
    // Get raw body for signature verification
    const rawBody = await request.text();
    const signature = request.headers.get('X-Inkress-Webhook-Signature');

    // Verify webhook signature
    if (!verifyWebhookSignature(rawBody, signature)) {
      console.error('[INKRESS_WEBHOOK] Invalid webhook signature');
      return NextResponse.json({ error: 'Invalid signature' }, { status: 401 });
    }

    const body = JSON.parse(rawBody);
    const { event, data } = body;

    console.log('[INKRESS_WEBHOOK] Received event:', event);

    // Handle different event types
    switch (event) {
      // Payment/Order Events (official event names)
      case 'orders.paid':
        await processPaymentWebhook({ event: 'payment.succeeded', data });
        break;

      case 'orders.failed':
        await processPaymentWebhook({ event: 'payment.failed', data });
        break;

      case 'orders.refunded':
        await processPaymentWebhook({ event: 'payment.refunded', data });
        break;

      // Legacy payment event names (for backwards compatibility)
      case 'payment.succeeded':
      case 'payment.failed':
      case 'payment.refunded':
        await processPaymentWebhook({ event, data });
        break;

      // Subscription Events (official event names)
      case 'subscriptions.activated':
      case 'subscription.created':
        await handleSubscriptionCreated(data);
        break;

      case 'subscriptions.updated':
      case 'subscription.updated':
        await handleSubscriptionUpdated(data);
        break;

      case 'subscriptions.cancelled':
      case 'subscription.cancelled':
        await handleSubscriptionCancelled(data);
        break;

      case 'subscriptions.expired':
      case 'subscription.expired':
        await handleSubscriptionExpired(data);
        break;

      // Billing Period Events
      case 'billing_period.started':
        await handleBillingPeriodStarted(data);
        break;

      case 'billing_period.ended':
        await handleBillingPeriodEnded(data);
        break;

      default:
        console.log('[INKRESS_WEBHOOK] Unhandled event type:', event);
    }

    return NextResponse.json({ received: true });
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error processing webhook:', error);
    return NextResponse.json(
      { error: 'Webhook processing failed' },
      { status: 500 }
    );
  }
}

/**
 * Extract business ID from webhook data
 * Priority: meta_data.internal_merchant_id > metadata.businessId > reference_id (without timestamp)
 */
function extractBusinessId(data: any): string | null {
  // First check meta_data.internal_merchant_id (our new format)
  if (data.meta_data?.internal_merchant_id) {
    return data.meta_data.internal_merchant_id;
  }
  // Fallback to metadata.businessId
  if (data.metadata?.businessId) {
    return data.metadata.businessId;
  }
  // Fallback to reference_id, stripping timestamp if present
  if (data.reference_id) {
    const parts = data.reference_id.split('_');
    // If it looks like our format (businessId_timestamp), return just the businessId
    if (parts.length >= 2 && !isNaN(Number(parts[parts.length - 1]))) {
      return parts.slice(0, -1).join('_');
    }
    return data.reference_id;
  }
  return null;
}

/**
 * Handle subscription created event
 */
async function handleSubscriptionCreated(data: any) {
  try {
    const businessId = extractBusinessId(data);

    if (!businessId) {
      console.warn('[INKRESS_WEBHOOK] No business ID in subscription created event');
      return;
    }

    // Sync subscription to database
    const subscription = await syncInkressSubscription(businessId, data);

    // Create invoice for the initial payment
    if (subscription && data.total) {
      await createSubscriptionInvoice(subscription.id, data);
    }

    console.log('[INKRESS_WEBHOOK] Subscription created for business:', businessId);
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error handling subscription created:', error);
    throw error;
  }
}

/**
 * Handle subscription updated event
 * This may be triggered for renewals - check if period dates changed
 */
async function handleSubscriptionUpdated(data: any) {
  try {
    const businessId = extractBusinessId(data);

    if (!businessId) {
      console.warn('[INKRESS_WEBHOOK] No business ID in subscription updated event');
      return;
    }

    // Get current subscription to check if period changed (renewal)
    const existingSubscription = await prisma.subscription.findUnique({
      where: { businessId },
    });

    // Sync subscription to database
    const subscription = await syncInkressSubscription(businessId, data);

    // If period_start changed and status is active, this is likely a renewal payment
    if (
      subscription &&
      existingSubscription &&
      data.current_period_start &&
      existingSubscription.currentPeriodStart &&
      new Date(data.current_period_start).getTime() !== existingSubscription.currentPeriodStart.getTime() &&
      data.status === 'active'
    ) {
      await createSubscriptionInvoice(subscription.id, data);
      console.log('[INKRESS_WEBHOOK] Renewal invoice created for business:', businessId);
    }

    console.log('[INKRESS_WEBHOOK] Subscription updated for business:', businessId);
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error handling subscription updated:', error);
    throw error;
  }
}

/**
 * Handle subscription cancelled event
 */
async function handleSubscriptionCancelled(data: any) {
  try {
    const businessId = extractBusinessId(data);

    if (!businessId) {
      console.warn('[INKRESS_WEBHOOK] No business ID in subscription cancelled event');
      return;
    }

    // Get the subscription to check cancelAtPeriodEnd
    const subscription = await prisma.subscription.findFirst({
      where: { businessId },
    });

    if (!subscription) {
      console.warn('[INKRESS_WEBHOOK] Subscription not found for business:', businessId);
      return;
    }

    // If cancelAtPeriodEnd is set and period hasn't ended, keep ACTIVE status
    // User paid for this period - they should retain access until it ends
    // The Supabase pg_cron job will set status to EXPIRED when period ends
    if (subscription.cancelAtPeriodEnd && subscription.currentPeriodEnd) {
      const now = new Date();
      if (subscription.currentPeriodEnd > now) {
        console.log(`[INKRESS_WEBHOOK] Subscription cancelled for business ${businessId}, keeping ACTIVE until ${subscription.currentPeriodEnd.toISOString()}`);
        return;
      }
    }

    // Update subscription status to cancelled
    await prisma.subscription.update({
      where: { id: subscription.id },
      data: {
        status: 'CANCELED',
        canceledAt: new Date(),
      },
    });

    console.log('[INKRESS_WEBHOOK] Subscription cancelled for business:', businessId);
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error handling subscription cancelled:', error);
    throw error;
  }
}

/**
 * Handle subscription expired event
 */
async function handleSubscriptionExpired(data: any) {
  try {
    const businessId = extractBusinessId(data);

    if (!businessId) {
      console.warn('[INKRESS_WEBHOOK] No business ID in subscription expired event');
      return;
    }

    // Update subscription status to expired
    await prisma.subscription.updateMany({
      where: { businessId },
      data: {
        status: 'EXPIRED',
      },
    });

    console.log('[INKRESS_WEBHOOK] Subscription expired for business:', businessId);
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error handling subscription expired:', error);
    throw error;
  }
}

/**
 * Handle billing period started event
 */
async function handleBillingPeriodStarted(data: any) {
  try {
    console.log('[INKRESS_WEBHOOK] Billing period started:', data.id);
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error handling billing period started:', error);
    throw error;
  }
}

/**
 * Handle billing period ended event
 */
async function handleBillingPeriodEnded(data: any) {
  try {
    console.log('[INKRESS_WEBHOOK] Billing period ended:', data.id);
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error handling billing period ended:', error);
    throw error;
  }
}

/**
 * Create an invoice record for a subscription payment
 */
async function createSubscriptionInvoice(subscriptionId: string, data: any) {
  try {
    const amount = data.total || data.amount || DEFAULT_SUBSCRIPTION_AMOUNT_JMD;
    const currency = data.currency || 'JMD';

    // Generate invoice number
    const invoiceCount = await prisma.invoice.count({
      where: { subscriptionId },
    });
    const invoiceNumber = `INK-${Date.now()}-${invoiceCount + 1}`;

    // Create invoice record
    const invoice = await prisma.invoice.create({
      data: {
        subscriptionId,
        amount,
        amountPaid: amount,
        currency,
        status: 'paid',
        invoiceNumber,
        invoiceDate: new Date(),
        paidAt: new Date(),
        processorInvoiceId: data.id?.toString() || data.order_id?.toString(),
        paymentProcessor: 'inkress',
      },
    });

    console.log('[INKRESS_WEBHOOK] Created invoice:', invoice.id);
    return invoice;
  } catch (error) {
    console.error('[INKRESS_WEBHOOK] Error creating invoice:', error);
    // Don't throw - invoice creation failure shouldn't fail the webhook
  }
}
