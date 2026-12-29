# MPL Auction App

Single-page app (`index.html`) with Supabase shared data, installable as an app (PWA), hosted free on GitHub Pages.

## 1. Supabase (one time)
1. supabase.com > New project.
2. SQL Editor > New query > paste `supabase-schema.sql` > Run.
3. Project Settings > API: copy **Project URL** and **anon public** key.
4. Paste both into `supabase-config.js`.

## 2. Test on your PC
Open `index.html` in Chrome. The sync status at the top should show connected. Open it on a second device/browser: changes appear within a few seconds.

## 3. Publish
```
cd C:\Users\anuma\Downloads\mpl-auction-app
git add .
git commit -m "Supabase + enrolment switch"
git push
```
GitHub repo > Settings > Pages > Source: **GitHub Actions**. After the workflow finishes your link is `https://<your-user>.github.io/<repo>/`.

## 4. Install as an app
- Android Chrome: menu > Install app
- iPhone Safari: Share > Add to Home Screen
- PC Chrome/Edge: install icon in the address bar

## Notes
- `mpl-supabase.js` is no longer used; you can delete it.
- Every release: change `CACHE = "mpl-v1"` in `sw.js` to `mpl-v2`, etc.
- The anon key is public by design. Passwords in the app are client-side only, so they stop accidents, not determined attackers.


## Passwords (not stored in the web page)
Passwords are checked on the Supabase server, so they cannot be read in the browser or on GitHub.
1. Run `supabase-schema.sql` once in Supabase > SQL Editor.
2. Open the private file `set-passwords.sql` (kept on your computer, never uploaded), put your own passwords, and run it.
3. To change a password later, edit that file and run it again.

## More tournaments (SPL and others)
- Run `supabase-schema.sql` once in Supabase (safe to run again, MPL passwords and data are kept).
- On the MPL page press the `+` button at the top. Enter a short code (for example SPL), a name, one username, one password and the MPL admin password.
- The new tournament opens at `https://YOUR-SITE/?t=SPL` with its own data and its own logins. MPL opens at the normal link.
