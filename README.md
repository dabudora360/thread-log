# Thread Log

Personal, password-encrypted thread log. Thread text is collected on a
schedule, stored only as ciphertext, and deleted 7 days after collection.
The viewer decrypts in the browser; the password never leaves the device.

## Setup

1. In the repository, go to **Settings → Secrets and variables → Actions**
   and add a repository secret named `FUTABA_PASSWORD` with a long
   passphrase as its value. The collector refuses to run without it, and
   changing it later makes previously stored data unreadable.
2. Enable GitHub Pages: **Settings → Pages → Deploy from a branch**,
   branch `main`, folder `/ (root)`.
3. Run the **Collect** workflow once manually (Actions tab →
   Collect → Run workflow), or wait for the schedule (every 6 hours).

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
