# Payment Webhooks (Inkress Integration)

Inkress is a third-party payment provider. This repo is the receiving side: I
wrote the endpoint, the signature verification, and the booking state
transitions that turn a payment notification into a confirmed booking.

Juneplum is a live booking-and-payments platform for service businesses. When
someone pays for a booking by card, Inkress tells our server about it, and this
small piece of code takes that message and settles the booking, without ever
double-charging or double-emailing anyone along the way.

It's a small part of the system (one route, one handler, one database model),
but it's the part where the genuinely tricky questions live. How do you know a
webhook really came from your provider and not from someone poking at a public
URL? When the same event can reach you two different ways, which one do you
believe? And what do you do when the network hands you the same "payment
succeeded" message twice?

## What's here

Three files carry the weight.

The route, `app/api/webhooks/inkress/route.ts`, is the front door. It checks the
signature on the request, then hands each event off to the right handler.

The logic lives in `app/lib/inkress-payments.ts`. This is where a payment
actually changes a booking: it flips the status and takes care of the follow-on
work like emails and notifications.

And the `Booking` model in `prisma/schema.prisma` is where that state is stored.

End to end, it goes like this. A customer pays on Inkress. Inkress sends a signed
POST to our webhook. We check the signature and, in production, throw out
anything we can't verify. If it's an `orders.paid` event, we mark the booking
paid and confirmed (along with any other services booked in the same group),
save the transaction, and send exactly one confirmation email and one dashboard
notification. There's also a success page the customer lands on right after
paying, but that's really just for their peace of mind. The webhook is what
actually settles things.

## The decisions I made

### Making sure the webhook is really from Inkress

The webhook endpoint is a public URL. Anyone on the internet can send a request
to it, and that request can mark a booking as paid, so I can't just trust
whatever shows up. Inkress signs every request with a secret only the two of us
know. On my side I recompute that same signature from the request body and check
that it matches before I do anything with the data.

Two things I was careful about here:

I compare the signatures with `crypto.timingSafeEqual` instead of a plain `===`.
A normal comparison bails out at the first character that doesn't match, and the
tiny timing difference can actually leak the real signature to a patient
attacker one character at a time. The timing-safe version always takes the same
amount of time.

And if the secret isn't configured at all, I refuse the webhook in production
rather than wave it through. It's only skipped in local development. I didn't
want a missed environment variable to quietly turn this into an open door that
anyone could use to mark bookings paid.

```ts
function verifyWebhookSignature(payload: string, signature: string | null): boolean {
  const secret = process.env.INKRESS_WEBHOOK_SECRET;

  if (!secret) {
    // Reject in production: an unsigned webhook must never be trusted there.
    if (process.env.NODE_ENV === 'production') {
      console.error('[INKRESS_WEBHOOK] INKRESS_WEBHOOK_SECRET is not set in production, rejecting webhook');
      return false;
    }
    console.warn('[INKRESS_WEBHOOK] No webhook secret configured, skipping verification (non-production only)');
    return true;
  }

  if (!signature) return false;

  const expectedSignature = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('base64');

  // Timing-safe comparison to prevent timing attacks
  return crypto.timingSafeEqual(
    Buffer.from(signature),
    Buffer.from(expectedSignature),
  );
}
```

### Deciding which signal to believe

Right after paying, the customer gets redirected back to a success page that
calls `/api/bookings/verify-payment`, so they immediately see "You're all set!"
It would have been easy to let that page be the thing that confirms the booking.
It's synchronous and it's simpler.

I chose not to. That redirect can go missing in all the normal ways: the
customer closes the tab, their signal drops, the browser never makes it back.
The server-to-server webhook, on the other hand, gets retried by Inkress until we
actually acknowledge it. So I treat the webhook as the real answer and the
success page as nothing more than a friendly bit of feedback. The booking ends up
correct even if the customer never returns to the site at all.

### Handling the same payment showing up twice

Providers don't promise to send each notification exactly once. The same
`orders.paid` can land two or three times, whether it's a retry after our server
was slow to answer or just a hiccup on the network. Anything that writes to the
database and sends email has to be ready for that.

What helped me was noticing that the two kinds of work behave very differently
when they run again. Writing to the database is fine to repeat: marking a booking
"paid" a second time leaves it exactly where it already was, so nothing changes.
Sending an email is not fine to repeat: do it twice and the customer gets two
"payment received" emails for a single payment, and the notification fires twice
as well.

So I let the database writes run on every delivery, and I only send the email and
notification the first time through. The way I tell the difference is by checking
whether the booking was already paid *before* this particular webhook touched it.

```ts
// Was this booking already marked paid before this webhook arrived?
// If yes, this is a repeat delivery of an event we already handled.
const alreadyPaid = booking.paymentStatus === 'paid';

// ... update the booking to paid/confirmed: safe to run on every delivery ...

if (alreadyPaid) {
  // Repeat delivery: the booking's already settled, so re-doing the database
  // write above was harmless, but don't email or notify the customer again.
  return;
}
// ... first time through: send the confirmation email plus dashboard notification ...
```

A couple of related things fell out of this same design.

Group bookings. Someone can book several services in one go and pay for them all
with a single card payment. When that payment comes in, the handler finds the
shared `bookingGroupId` and updates every booking in the group at once, and sends
one combined email instead of a separate one per service.

A backup sweep. Sometimes a webhook doesn't just arrive twice, it doesn't arrive
at all. For that, a separate job checks Inkress every so often for any payment
that's still sitting as pending on our side past a short grace window, and
finishes it off by running the exact same handler. Because that handler already
does no harm when it lands on a booking that's since been paid, reusing it here
was safe and easy.

## What I'd still change

I'd rather be upfront about the rough edges than pretend they aren't there.

The booking status is a plain string while the payment status is a proper typed
enum. `paymentStatus` can only ever be `unpaid` or `paid`, and the database
enforces that. But the booking's lifecycle status (`confirmed`, `pending`,
`cancelled`, `completed`) is just a nullable string. Tightening that into a real
enum is on my list. It's low-risk since all the writes go through a few known
places, but it hasn't beaten out feature work yet. The split wasn't an accident:
I locked payment state down early because money was involved, and the lifecycle
states accumulated more gradually as I added new booking flows.

Refunds are recorded but not really modeled. When a refund comes through I keep
the transaction marked `SUCCEEDED` and note the refund in the `errorMessage`
field, rather than giving it its own `REFUNDED` state. That was a shortcut for a
path that almost never runs. A proper refund state is the cleaner version and I
know it.

Subscription billing is wired but not switched on yet. This same endpoint already
handles Juneplum's own subscription events, but the plan IDs on the Inkress side
haven't been set up, so renewal webhooks won't start firing until they are.

*Excerpted from a production codebase. There are no credentials in here. The one
secret it refers to, `INKRESS_WEBHOOK_SECRET`, is read from the environment.*
