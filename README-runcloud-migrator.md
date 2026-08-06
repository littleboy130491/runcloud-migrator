# RunCloud WordPress Migrator

A conservative command-line migration tool for cloning selected or all WordPress applications between two servers in the same RunCloud account/workspace.

It performs these operations:

1. Inventories source WordPress applications, domains, and linked databases.
2. Clones selected applications and databases using RunCloud API.
3. Keeps public DNS unchanged while cloning and testing.
4. Re-adds alias domains.
5. Installs or updates RunCloud Hub.
6. Adds per-site Nginx rules to block `xmlrpc.php` and PHP execution under `wp-content/uploads` and `wp-includes`.
7. Runs `nginx-rc -t`; automatically restores the previous file if validation fails.
8. Creates a new destination backup instance and requests an immediate snapshot.
9. Tests the site against the destination IP using the real Host header and, optionally, WP-CLI.
10. Changes Cloudflare records only through a separate explicit `cutover` command.
11. Records the old Cloudflare values for rollback.

It deliberately does **not** migrate historical backup snapshots, cron jobs, firewall rules, SSH keys, Supervisor jobs, or old custom Nginx configurations.

## Requirements

- Python 3.10 or newer.
- RunCloud API access and a bearer token.
- Both servers visible in the same RunCloud account/workspace.
- SSH access to the destination server as `root`, or as a sudo-enabled user, is needed for automatic Nginx configuration and optional WP-CLI checks. If SSH is unavailable, the Nginx step is skipped; set `validation.nginx_required` to `true` if that omission must fail readiness.
- `wp` installed on the destination server when WP-CLI validation is enabled.
- A Cloudflare API token with `Zone:Read` and `DNS:Edit` for automatic cutover.

No third-party Python packages are required.

## Install

```bash
mkdir -p ~/runcloud-migrator
cd ~/runcloud-migrator

cp /path/to/runcloud_migrator.py .
cp /path/to/runcloud-migrator.example.json runcloud-migrator.json
chmod 700 runcloud_migrator.py
chmod 600 runcloud-migrator.json
```

Edit `runcloud-migrator.json` and set:

- `source_server_id`
- `destination_server_id`
- `destination_system_user`
- SSH identity file and user
- Backup schedule and retention

The server IDs are visible in RunCloud dashboard URLs and through the RunCloud `GET /servers` API.

Create a `.env` file beside the configuration file. The script loads it automatically; existing shell environment variables take precedence:

```bash
cp .env.example .env
chmod 600 .env
```

Set both values in `.env`:

```text
RUNCLOUD_API_TOKEN=YOUR_RUNCLOUD_TOKEN
CLOUDFLARE_API_TOKEN=YOUR_CLOUDFLARE_TOKEN
```

You can use a different dotenv path with `--env-file PATH`. The credentials are never printed and RunCloud Hub secrets are redacted before state is saved.

The script never writes either token to the state file.

Each process writes a JSON file under `logs/`. Besides the total and aggregate counts, `api_requests` records every API attempt with its sequence number, service, method, endpoint, query parameters, HTTP status, duration, retry attempt, and outcome. Request/response bodies and credentials are excluded.

## Confirm SSH first

The default example connects as root to the destination IP returned by RunCloud:

```bash
ssh -i ~/.ssh/id_ed25519 root@DESTINATION_SERVER_IP 'nginx-rc -t && wp --info'
```

When using a non-root SSH user, set:

```json
{
  "ssh": {
    "user": "your-sudo-user",
    "sudo": true
  }
}
```

Password prompts are not supported. SSH and sudo must work non-interactively.

## 1. Inventory

```bash
./runcloud_migrator.py --config runcloud-migrator.json inventory
```

For complete JSON output:

```bash
./runcloud_migrator.py --config runcloud-migrator.json inventory --json
```

`migrate --all` includes only applications whose RunCloud `type` is `wordpress`. A custom application can still be migrated by naming it explicitly with `--sites`, but it will fail validation unless it is actually WordPress.

## 2. Preflight

Run the read-only checks before cloning:

```bash
./runcloud_migrator.py --config runcloud-migrator.json preflight \
  --sites example.com
```

Preflight verifies both RunCloud servers, the source WordPress app and database, destination name/database collisions, Cloudflare zone access, and the current DNS records. A detailed JSON report is available with:

```bash
./runcloud_migrator.py --config runcloud-migrator.json report \
  --sites example.com
```

## 3. Pilot selected sites

Start with one small site and one representative site:

```bash
./runcloud_migrator.py --config runcloud-migrator.json pilot \
  --sites example.com,another-site.co.id
```

The `pilot` command performs the migration and destination preparation but **does not change DNS**.

For non-interactive execution:

```bash
./runcloud_migrator.py --config runcloud-migrator.json pilot \
  --sites example.com,another-site.co.id \
  --yes
```

## 4. Inspect status

```bash
./runcloud_migrator.py --config runcloud-migrator.json status
```

Re-run validation:

```bash
./runcloud_migrator.py --config runcloud-migrator.json validate \
  --sites example.com
```

The destination is tested through its IP with `Host: example.com`, so public DNS can remain on the old server.

Nginx configuration and security-rule runtime checks are best-effort by default. SSH login, permissions, `nginx-rc` access, or runtime-check failures are logged as warnings and do not block migration. Set `validation.nginx_required` to `true` when the security checks must block readiness and cutover. A skipped or failed check still requires manual review before relying on the protection.

For full browser testing, temporarily add this on your workstation:

```text
DESTINATION_SERVER_IP example.com
DESTINATION_SERVER_IP www.example.com
```

Linux/macOS hosts file: `/etc/hosts`

Windows hosts file: `C:\Windows\System32\drivers\etc\hosts`

Remove the entries after testing.

## 5. Cut over selected sites

Only sites with successful validation are eligible:

```bash
./runcloud_migrator.py --config runcloud-migrator.json cutover \
  --sites example.com \
  --yes
```

The cutover command:

- Finds the Cloudflare zone using the configured token.
- Finds A records for the application's primary and alias domains.
- Changes only A records currently pointing to the source server IP.
- Preserves Cloudflare proxy status and other DNS records.
- Builds and saves the complete DNS plan before making any change.
- Refuses partial cutover by default when a domain or record cannot be handled safely.
- Stores each old value immediately as changes are applied.
- Automatically rolls back already-applied records if a later Cloudflare update fails.
- Requests RunCloud SSL deployment after the DNS update unless `--skip-ssl` is used.

Records that are unavailable, point elsewhere, use another provider, or require manual handling are reported and not overwritten. By default, one unresolved required record prevents all DNS changes for that site.

When the zone has an `AAAA` record, configure both `cloudflare.source_ipv6` and `cloudflare.destination_ipv6`, or remove/handle the IPv6 record manually before cutover. This prevents traffic from continuing to reach the old server through IPv6.

## 6. Roll back DNS

```bash
./runcloud_migrator.py --config runcloud-migrator.json rollback \
  --sites example.com \
  --yes
```

This restores the exact origin IP recorded before the script's cutover.

## 7. Migrate all WordPress sites

After the pilot succeeds:

```bash
./runcloud_migrator.py --config runcloud-migrator.json migrate --all --yes
```

Review the results:

```bash
./runcloud_migrator.py --config runcloud-migrator.json status
```

Cut over all validated sites:

```bash
./runcloud_migrator.py --config runcloud-migrator.json cutover --all-ready --yes
```

The script works sequentially, one application at a time, to avoid aggressively loading both servers.

## Nginx rule location

The default file created for each destination app is:

```text
/etc/nginx-rc/extra.d/APP_NAME.location.main-before.zz-migration-wordpress-security.conf
```

The script first backs up an existing file with the same name, writes the new rules, runs:

```bash
nginx-rc -t
```

It reloads Nginx only when that test succeeds. On failure, it removes the new file and restores the previous version.

After a successful pilot, verify the generated file on the destination:

```bash
cat /etc/nginx-rc/extra.d/APP_NAME.location.main-before.zz-migration-wordpress-security.conf
nginx-rc -t
```

## Backup storage

The default configuration creates a full TAR backup in the existing RunCloud Backblaze B2 integration, once per day, with one week retention. The script discovers the matching integration through `GET /settings/externalapi`; B2 credentials stay inside RunCloud and are not added to `.env`.

```json
{
  "backup": {
    "storage": "external",
    "integration_label": "Backblaze B2",
    "integration_id": null,
    "format": "tar",
    "frequency": "1 day",
    "retention": "1 week"
  }
}
```

The tool creates a backup instance for the cloned web-app and database IDs, then requests an on-demand snapshot. It does not move old snapshots. To create or reconcile backups for an already-cloned site without rerunning migration:

```bash
./runcloud_migrator.py --config runcloud-migrator.json backup \
  --sites example.com --yes
```

If a site already has an old RunCloud-storage backup, the command leaves it untouched and creates the requested B2 backup. This avoids deleting an existing recovery point.

## Important data-consistency warning

RunCloud cloning is a point-in-time operation. Changes written to the old site after cloning—orders, form submissions stored in WordPress, new users, comments, uploads, and edited content—are not automatically synchronized by this script.

For frequently changing sites:

1. Schedule a short maintenance window.
2. Enable maintenance or otherwise stop writes on the source.
3. Run the migration, validation, and cutover together.
4. Confirm the new site before reopening writes.

For a long pilot, use a low-change site. Do not test a busy transactional site for hours and then cut over the stale clone.

## State and resuming

The default state file is:

```text
runcloud-migration-state.json
```

Do not delete it during the migration. It contains:

- Source and destination application IDs
- Clone state
- Hub/Nginx/backup results
- Validation results
- Cloudflare changes and rollback data

Re-running a command is designed to resume completed post-clone steps. If a destination application with the same name exists, the script verifies its primary domain and linked database before using it.

## Common issues

### `No linked database was found`

Confirm the database is linked to the source web application in RunCloud. The clone API needs the source database ID.

### `Destination database already exists`

Use a temporary suffix:

```json
{
  "clone": {
    "app_name_suffix": "-migrated",
    "database_name_suffix": "_migrated"
  }
}
```

Be aware that changing the destination app name changes the default Nginx filename, but does not change the public domain.

### `Nginx auto-discovery failed` or Nginx test failure

The example already uses RunCloud's standard `location.main-before` filename convention. Confirm the destination application uses the standard RunCloud Nginx structure and inspect:

```bash
cat /etc/nginx-rc/conf.d/APP_NAME.d/main.conf
```

The file should include a matching pattern under `/etc/nginx-rc/extra.d/`.

### `WPCLI_MISSING`

Install WP-CLI on the destination, or temporarily disable it:

```json
{
  "validation": {
    "wp_cli": false
  }
}
```

### Cloudflare zone not accessible

Confirm the token includes the zone and has `Zone:Read` plus `DNS:Edit`. The script reports the domain for manual cutover instead of guessing.

### SSL request fails

Run the cutover with `--skip-ssl`, verify DNS, then deploy Let's Encrypt from the RunCloud dashboard. SSL deployment is deliberately performed only after public DNS changes.
