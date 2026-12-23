# Licensing

[LICENSE](../LICENSE) says what you may do with Aegis; this page describes the license key and how the control plane reports it.

## Trial

An installation without a key shows a 30-day trial. It starts when the control plane first runs on a database, or at the first start after an upgrade from a release without license keys. All replicas on one database share it.

## Install a key

Set `AEGIS_LICENSE_KEY` to the key you received and restart the control plane:

- Docker Compose: add it to `.env`.
- Kubernetes or Helm: add it to the Secret that holds `AEGIS_API_KEY` (`aegis-secrets` by default).

Settings → License then shows the customer, plan and last day. `GET /api/license` returns the same without the key.

The key is verified with a public key built into Aegis. The check makes no network call, so it works in an air-gapped installation, and nothing about your installation is sent to the vendor.

## When a trial or license ends

Nothing is switched off. Detection, investigation, approvals and remediation keep working, because an incident tool must not stop during an incident. The control plane logs a warning at startup and the control room shows a banner:

| State | Meaning | Banner |
|-------|---------|--------|
| `trial` | No key, within 30 days | Last 7 days |
| `trial_expired` | No key, after 30 days | Yes |
| `licensed` | Valid key | Last 30 days |
| `expired` | The key's last day has passed (UTC) | Yes |
| `invalid` | The key is incomplete, altered or signed by someone else | Yes |

To renew, replace the key and restart.

## Issuing keys (vendor)

Once, create the signing key outside the repository:

```bash
python3 scripts/license_admin.py keygen ~/aegis-license-signing.pem
```

It prints the public key. Set that as `PUBLIC_KEY` in `aegis/license.py` and ship a release with it. Back up the private key and never share it: anyone who has it can issue licenses, and replacing it makes every key already sold invalid in later releases.

For each sale:

```bash
python3 scripts/license_admin.py issue --signing-key ~/aegis-license-signing.pem \
  --customer "Example Ltd" --plan production --expires 2027-12-31
```

The key is printed on standard output. The command refuses to issue a key that the `PUBLIC_KEY` in the checkout would not accept. Keys cannot be revoked, so set the expiry to the paid period.
