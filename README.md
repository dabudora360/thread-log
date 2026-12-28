# Thread Log

Personal, password-encrypted thread log. Thread text is collected on a
schedule, stored only as ciphertext, and deleted 7 days after collection.
The viewer decrypts in the browser; the password never leaves the device.

## Setup

1. Scheduled collection runs on Cloudflare (daily, 05:17 JST), because
   the source blocks GitHub Actions IPs. The Cloudflare Worker holds two
   secrets: `FUTABA_PASSWORD` (the passphrase) and `GITHUB_TOKEN` (a
   fine-grained token limited to this repository, Contents read/write).
   Changing the passphrase later makes previously stored data unreadable.
2. Enable GitHub Pages: **Settings → Pages → Deploy from a branch**,
   branch `main`, folder `/ (root)`.
3. The **Collect** GitHub workflow is a manual fallback only
   (`collect.mjs`); it is not scheduled.

## Notes

- Collection targets are listed in `tags.json` (`board` + `tag` pairs);
  add an entry to collect another tag. A tag that fails to load is
  skipped without failing the run.
- Only text is collected; images are never downloaded or referenced.
- Each thread is deleted 7 days after it was first collected.
- Stored files under `data/` contain ciphertext only (AES-256-GCM,
  key derived from the passphrase with PBKDF2-SHA256). Titles and other
  metadata are inside the encrypted payloads.
- The viewer remembers the passphrase in the browser's local storage;
  use the "パスワードを忘れる" button to clear it on a device.
