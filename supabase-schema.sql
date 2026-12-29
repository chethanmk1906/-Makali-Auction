-- Run once: Supabase > SQL Editor > New query > paste > Run
-- Safe to run again. It also UNDOES any staff-only (login required) rules added earlier,
-- so the app works with the anon public key again. Existing data is kept.

create table if not exists public.mpl_state (
  k text primary key,
  v jsonb,
  updated_at timestamptz not null default now()
);

alter table public.mpl_state enable row level security;

-- remove every old policy on mpl_state (including staff-only ones)
do $$
declare p record;
begin
  for p in select policyname from pg_policies where schemaname = 'public' and tablename = 'mpl_state' loop
    execute format('drop policy if exists %I on public.mpl_state', p.policyname);
  end loop;
end $$;

create policy "mpl read"   on public.mpl_state for select to anon, authenticated using (true);
create policy "mpl insert" on public.mpl_state for insert to anon, authenticated with check (true);
create policy "mpl update" on public.mpl_state for update to anon, authenticated using (true) with check (true);

grant usage on schema public to anon, authenticated;
grant select, insert, update on public.mpl_state to anon, authenticated;

create or replace function public.mpl_touch() returns trigger language plpgsql as $$
begin new.updated_at = now(); return new; end $$;
drop trigger if exists mpl_touch on public.mpl_state;
create trigger mpl_touch before update on public.mpl_state
  for each row execute function public.mpl_touch();

-- ============================================================
-- PASSWORD CHECK ON THE SERVER (passwords are NOT in the web page)
-- The page only asks "is this password right?" and gets true/false.
-- Hashes live in mpl_secrets, which the public key cannot read.
-- ============================================================
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.mpl_secrets (
  k text primary key,
  h text not null
);
alter table public.mpl_secrets enable row level security;
-- no policies on purpose: anon / authenticated cannot read or write it
revoke all on public.mpl_secrets from anon, authenticated;

create or replace function public.mpl_check(act text, usr text, pw text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare hh text;
begin
  perform pg_sleep(0.3);
  select s.h into hh from public.mpl_secrets s where s.k = act;
  if hh is null then return false; end if;
  return hh = crypt(coalesce(usr,'') || chr(1) || coalesce(pw,''), hh);
end $$;

revoke all on function public.mpl_check(text, text, text) from public;
grant execute on function public.mpl_check(text, text, text) to anon, authenticated;

-- ============================================================
-- CHANGE PASSWORDS FROM THE APP (Score Edit tab > eye button)
-- Needs the admin password (stored as a hash, never in the page).
-- ============================================================
create or replace function public.mpl_set(adm text, tgt text, nu text, np text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare hh text;
begin
  perform pg_sleep(0.3);
  select s.h into hh from public.mpl_secrets s where s.k = 'pwadm';
  if hh is null then return false; end if;
  if hh <> crypt(chr(1) || coalesce(adm,''), hh) then return false; end if;
  if tgt not in ('org','mt','umpire','player','clear','undo','result','clearmatch','admin','bideye','sale','pwadm') then return false; end if;
  if length(coalesce(np,'')) < 4 then return false; end if;
  if tgt in ('org','mt','umpire') and length(trim(coalesce(nu,''))) = 0 then return false; end if;
  insert into public.mpl_secrets(k, h)
  values (tgt, crypt(case when tgt in ('org','mt','umpire') then trim(nu) else '' end || chr(1) || np, gen_salt('bf')))
  on conflict (k) do update set h = excluded.h;
  return true;
end $$;

revoke all on function public.mpl_set(text, text, text, text) from public;
grant execute on function public.mpl_set(text, text, text, text) to anon, authenticated;
