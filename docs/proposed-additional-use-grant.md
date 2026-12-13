# Proposed Additional Use Grant (draft for review)

**Status: draft. Not in force.** `LICENSE` is unchanged and still says `Additional Use Grant: None`, so
production use currently needs a commercial license. This page proposes wording for the licensor to
review. It is not legal advice: have a lawyer read it before it goes into `LICENSE`.

## Intent

- Small teams run Aegis in production for free, for their own operations.
- Above that size, or when reselling Aegis, a commercial license is needed.
- Non-production use (evaluation, development, testing) stays free, as BUSL-1.1 already allows.

## Proposed text

Replace the `Additional Use Grant:` line in the `LICENSE` parameters with:

```text
Additional Use Grant: You may make production use of the Licensed Work for the
                      internal operations of your organization, provided that
                      (a) you and your Affiliates together have no more than
                      [25] employees and individual contractors, and
                      (b) you do not offer the Licensed Work, or a service whose
                      value derives substantially from it, to third parties as
                      a hosted, managed or embedded product.

                      "Affiliates" means any entity that controls, is
                      controlled by, or is under common control with you.
                      Headcount is measured on the date you first deploy a
                      version of the Licensed Work and again on each
                      anniversary of that date.

                      Use outside this grant needs a commercial license from
                      the Licensor. Exceeding the limit in (a) ends the grant
                      for your organization after a [90]-day cure period,
                      during which you may keep running the Licensed Work
                      while you obtain a commercial license or stop
                      production use.
```

The bracketed numbers are placeholders for the licensor to decide.

## Decisions for the licensor

1. **Size measure and limit.** Headcount is simple to check and hard to game, but a one-person
   company with a large cloud bill is "small" under it. Alternatives: annual revenue, or the
   number of monitored services or nodes. Headcount is proposed.
2. **Hosted and managed use.** Clause (b) blocks resale as a service (the main commercial
   risk). Decide whether consultants who run Aegis for a client's own systems are covered:
   as drafted, they are not, and the client's headcount counts.
3. **Cure period.** 90 days avoids a surprise cut-off for a team that grows past the limit.
   Shorten or remove it if you prefer a hard limit.
4. **Versions already published.** BUSL-1.1 applies per version. A grant added now covers
   only versions published with it. Versions published under `Additional Use Grant: None` keep
   that wording until each converts to Apache-2.0 on its Change Date.
5. **Commercial license.** The terms, price and contact path are not drafted here. The README
   and `LICENSE` point to the project's GitHub page for now.
6. **Contributions.** If outside contributions are accepted, check that the contribution terms
   let the licensor relicense them.

## How to adopt it

1. Settle the open numbers and have the text reviewed.
2. Edit the `Additional Use Grant:` line in `LICENSE` (the licensor's change, not an automated one).
3. Update the "Production use" bullet in the README License section, which describes the old terms.
4. Record it in the changelog and tag a release. The grant applies from that release on.
