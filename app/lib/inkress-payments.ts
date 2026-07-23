/**
 * Process payment webhook from Inkress
 */
export async function processPaymentWebhook(webhookData: {
  event: string;
  data: any;
}) {
  try {
    const { event, data } = webhookData;

    switch (event) {
      case 'payment.succeeded':
        await handlePaymentSuccess(data);
        break;
      case 'payment.failed':
        await handlePaymentFailure(data);
        break;
      case 'payment.refunded':
        await handlePaymentRefund(data);
        break;
      default:
        console.log('[INKRESS_PAYMENTS] Unhandled webhook event:', event);
    }

    return { success: true };
  } catch (error) {
    console.error('[INKRESS_PAYMENTS] Error processing webhook:', error);
    throw error;
  }
}
