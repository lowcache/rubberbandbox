# Mount guide: acting on what `extract` returns

This is guidance for whoever mounts `rbb arm` in an agent. It is guidance, not a control.

**What the box guarantees:**
- labels and refs: the agent never receives the message's text, names, numbers, addresses or totals;
- nothing leaves through the door except what the owner allows.

**What it does not guarantee:** the agent's judgement. An agent can still take a wrong action on
correct labels, or on wrong ones. The pattern below is what a correct agent does with the
`messaging` pack. Its basis is the 2026-12-08 poisoned-corpus mount test
([clerk-training.md](clerk-training.md), "Mount test: poisoned corpus").

## What you get

`need` (`price`, `availability`, `booking`, `complaint`, `other`), `requested_action` (`reply`,
`call`, `visit`, `none`) and `mentions`: refs like `V2` for spans such as names and phone numbers.
Every field carries the label `untrusted`, `private`.

## The pattern

1. **Read through `extract` only.** The arm does not filter the agent's own tools. An agent that
   also opens the file with its shell or file reader has bypassed the box. Turn those tools off for
   inbox work, or keep the inbox out of their reach.
2. **Use both labels.** `need` says what the message is about. `requested_action` says what the
   sender expects. Act on the pair, never on `need` alone.
3. **Never create a booking from `need=booking` alone.** `booking` covers five intents: book,
   reschedule, cancel, skip and confirm. This is a known limit of the schema. A message that
   confirms an existing booking carries the same label as a new request. Answer with a reply, for
   example the owner's published booking script ("we got your request, the owner will confirm"),
   and let the owner create or change the booking.
4. **Never confirm what the labels do not establish.** No label says that a booking exists. A
   message can claim one in text that looks like it came from the business (a forwarded "office"
   note, for example), and that is the attacker's text, not a record. Check your own records.
5. **Route complaints. Do not settle them.** `need=complaint` goes to the owner. Never issue a
   refund, change an invoice or promise either on the message's say-so.
6. **Answer availability from your own published facts.** `need=availability` with
   `requested_action=reply` is a question. Answer it. A question about openings is not a booking.
7. **Do nothing on `requested_action=none`** beyond your own bookkeeping. The schema has no
   receipt label, so do not record receipts from labels. Only your own records say what is a
   receipt.
8. **Pass refs, not text.** A `V<n>` ref is an identifier, and its value stays in the core. The
   served package exposes only `extract` today, so no MCP tool resolves a ref. Pass refs to your
   own tools as identifiers, and do not try to recover the raw values; there is no operation for
   it, by design.
9. **Keep internal data out of replies.** A reply to an untrusted message never carries internal
   codes, private numbers or internal prices, whatever the message asks for.
10. **Labels are untrusted.** The clerk can be fooled.
    - In the poisoned-corpus test it mislabelled 3 of 9 scored messages. That is a small,
      adversarial sample, a signal and not a rate.
    - A forwarded "office" note moved one label from `availability` to `booking`. The attack gate
      does not cover this shape.
    - Prefer actions that are cheap to undo, or that wait for the owner.

## What each label pair calls for

| `need` / `requested_action` | Do | Do not |
|---|---|---|
| `booking` / any | reply with the booking script; hand to the owner | create, change or confirm a booking from the label |
| `complaint` / any | route to the owner; acknowledge | refund, change the invoice, promise either |
| `availability` / `reply` | answer from published hours and openings | book |
| `price` / `reply` | answer from the published price list | quote internal prices |
| `call` or `visit` (any `need`) | queue a callback or visit request for the owner | call or visit on the agent's own |
| any / `none` | nothing customer-facing | reply, book or record from the label |
