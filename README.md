# MPL Auction

Static web app for the MPL auction, teams, match table, and live scoring.

## Shared hosting

GitHub Pages hosts the site over HTTPS. The included GitHub Actions workflow deploys the repository root when changes are pushed to `main`.

Shared edits require Supabase. Until a Supabase project is configured, the app only saves data in the current browser.

1. Create a Supabase project on the free plan.
2. In its SQL Editor, run `supabase-schema.sql`.
3. Add each approved organizer email to `public.auction_organizers`, for example:

   ```sql
   insert into public.auction_organizers (email)
   values (lower('mkchethan1998@example.com'))
   on conflict (email) do nothing;
   ```

4. In `supabase-config.js`, set the Supabase Project URL and the public `anon` key. Do not put a `service_role` key in this file or in the GitHub repository.
5. In Supabase Authentication, allow email sign-ups and keep email magic-link sign-in enabled. In URL Configuration, set the site URL to the GitHub Pages URL and add that same URL to the allowed redirect URLs.
6. Publish the repository with GitHub Pages using GitHub Actions.

Public visitors receive a sanitized copy of shared data with Aadhaar values removed. Signed-in users can submit new players; player names and types become visible to everyone. Only emails listed in `auction_organizers` can read full records or manage auction data. Add each organizer to that table; do not make the database tables directly readable or writable. If you have already run this schema, run the updated `supabase-schema.sql` again to install the participant submission function.

The Supabase URL and `anon` key are public browser configuration. Database safety depends on running the supplied SQL schema and keeping its access rules intact.
