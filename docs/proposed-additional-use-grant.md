# Proposed Additional Use Grant (draft for review)

**Status: draft. Not in force.** `LICENSE` is unchanged and still says `Additional Use Grant: None`, so
all production use currently needs a commercial license, including during the 30-day trial the control
room shows. This page proposes wording for the licensor to review. It is not legal advice: have a
lawyer read it before it goes into `LICENSE`.

## Intent

- Any organization may run Aegis in production for 30 days, once, to decide whether to buy it.
- After that, production use needs a commercial license.
- Non-production use (evaluation, development, testing) stays free, as BUSL-1.1 already allows.

## Proposed text

Replace the `Additional Use Grant:` line in the `LICENSE` parameters with:

```text
Additional Use Grant: You may make production use of the Licensed Work for the
                      internal operations of your organization for one period
                      of [30] consecutive days, provided that you do not offer
                      the Licensed Work, or a service whose value derives
                      substantially from it, to third parties as a hosted,
                      managed or embedded product.

                      The period starts on the date you or any of your
                      Affiliates first make production use of any version of
                      the Licensed Work. It does not restart with a new
                      version, installation or database.

                      "Affiliates" means any entity that controls, is
                      controlled by, or is under common control with you.

                      Any other production use needs a commercial license
                      from the Licensor.
```

The bracketed number is a placeholder for the licensor to decide. Keep it equal to `TRIAL_DAYS` in
`aegis/license.py`.

## Decisions for the licensor

1. **Two clocks.** The grant counts from first production use. The control room counts from the first
   start on a database, which may be an evaluation, and starts again on a new database. The
   `LICENSE` text decides what is allowed; the counter is only a reminder.
2. **Hosted and managed use.** The grant excludes offering Aegis to third parties. Decide whether
   consultants may run a trial on a client's own systems: as drafted, the client must run it.
3. **Versions already published.** BUSL-1.1 applies per version. A grant added now covers only
   versions published with it. Versions published under `Additional Use Grant: None` keep that
   wording until each converts to Apache-2.0 on its Change Date.
4. **Commercial license.** The agreement a customer signs is not drafted here. It should cover the
   term, fees, support, warranty, liability and what happens at expiry, since the software itself
   keeps running.
5. **Contributions.** If outside contributions are accepted, check that the contribution terms let
   the licensor relicense them.

## How to adopt it

1. Settle the open number and have the text reviewed.
2. Edit the `Additional Use Grant:` line in `LICENSE` (the licensor's change, not an automated one)
   and the matching assertion in `tests/test_release.py`.
3. Add the production trial to the README License section, `docs/licensing.md` and the product page.
4. Record it in the changelog and tag a release. The grant applies from that release on.
