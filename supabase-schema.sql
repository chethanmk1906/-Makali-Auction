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

-- ============================================================
-- MORE TOURNAMENTS (child tournaments such as SPL under the parent MPL)
-- Each child has its own data (keys like SPL~p) and its own passwords (keys like SPL~org).
-- ============================================================
create table if not exists public.mpl_tournaments (
  code text primary key,
  name text,
  created_at timestamptz not null default now()
);
alter table public.mpl_tournaments enable row level security;
drop policy if exists "mpl tournaments read" on public.mpl_tournaments;
create policy "mpl tournaments read" on public.mpl_tournaments for select to anon, authenticated using (true);
revoke all on public.mpl_tournaments from anon, authenticated;
grant select on public.mpl_tournaments to anon, authenticated;

-- Logins and passwords of child tournaments are also kept here so the MPL organiser can see them
-- (stored as plain text on purpose; only the functions below can read them, only for the MPL organiser).
create table if not exists public.mpl_child_pw (
  k text primary key,
  usr text,
  pw text
);
alter table public.mpl_child_pw enable row level security;
revoke all on public.mpl_child_pw from anon, authenticated;

create or replace function public.mpl_check(act text, usr text, pw text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare hh text; ph text;
begin
  perform pg_sleep(0.3);
  select s.h into hh from public.mpl_secrets s where s.k = act;
  if hh is not null and hh = crypt(coalesce(usr,'') || chr(1) || coalesce(pw,''), hh) then return true; end if;
  -- the parent tournament (MPL) admin password also opens any child tournament (key looks like SPL~org)
  if position('~' in act) > 0 then
    select s.h into ph from public.mpl_secrets s where s.k = 'pwadm';
    if ph is not null and ph = crypt(chr(1) || coalesce(pw,''), ph) then return true; end if;
  end if;
  return false;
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
declare hh text; ph text; pre text := ''; base text := tgt; ok boolean := false;
begin
  perform pg_sleep(0.3);
  if position('~' in tgt) > 0 then
    pre := split_part(tgt, '~', 1) || '~';
    base := substr(tgt, length(pre) + 1);
    if not exists (select 1 from public.mpl_tournaments t where t.code = split_part(tgt, '~', 1)) then return false; end if;
  end if;
  select s.h into hh from public.mpl_secrets s where s.k = pre || 'pwadm';
  if hh is not null and hh = crypt(chr(1) || coalesce(adm,''), hh) then ok := true; end if;
  if not ok and pre <> '' then
    select s.h into ph from public.mpl_secrets s where s.k = 'pwadm';
    if ph is not null and ph = crypt(chr(1) || coalesce(adm,''), ph) then ok := true; end if;
  end if;
  if not ok then return false; end if;
  if base not in ('org','mt','umpire','player','clear','undo','result','clearmatch','admin','bideye','sale','pwadm') then return false; end if;
  if length(coalesce(np,'')) < 4 then return false; end if;
  if base in ('org','mt','umpire') and length(trim(coalesce(nu,''))) = 0 then return false; end if;
  insert into public.mpl_secrets(k, h)
  values (tgt, crypt(case when base in ('org','mt','umpire') then trim(nu) else '' end || chr(1) || np, gen_salt('bf')))
  on conflict (k) do update set h = excluded.h;
  if pre <> '' then
    insert into public.mpl_child_pw(k, usr, pw)
    values (tgt, case when base in ('org','mt','umpire') then trim(nu) else '' end, np)
    on conflict (k) do update set usr = excluded.usr, pw = excluded.pw;
  end if;
  return true;
end $$;

revoke all on function public.mpl_set(text, text, text, text) from public;
grant execute on function public.mpl_set(text, text, text, text) to anon, authenticated;

-- ============================================================
-- CREATE A NEW TOURNAMENT FROM THE APP (+ button on the main page)
-- Needs the MPL organiser login (the one used in the Auction tab).
-- One user name and one password are set for all logins and all action passwords.
-- ============================================================
drop function if exists public.mpl_create(text, text, text, text, text);

create or replace function public.mpl_create(ou text, op text, code text, nm text, usr text, pw text)
returns boolean
language plpgsql
security definer
set search_path = public, extensions
as $$
declare oh text; c text := upper(trim(coalesce(code,''))); u text := trim(coalesce(usr,'')); kk text;
begin
  perform pg_sleep(0.3);
  select s.h into oh from public.mpl_secrets s where s.k = 'org';
  if oh is null or oh <> crypt(coalesce(ou,'') || chr(1) || coalesce(op,''), oh) then return false; end if;
  if c !~ '^[A-Z0-9]{2,12}$' or c = 'MPL' then return false; end if;
  if exists (select 1 from public.mpl_tournaments t where t.code = c) then return false; end if;
  if length(u) = 0 or length(coalesce(pw,'')) < 4 then return false; end if;
  insert into public.mpl_tournaments(code, name) values (c, left(trim(coalesce(nm,c)), 60));
  foreach kk in array array['org','mt','umpire'] loop
    insert into public.mpl_secrets(k, h) values (c || '~' || kk, crypt(u || chr(1) || pw, gen_salt('bf')))
    on conflict (k) do update set h = excluded.h;
    insert into public.mpl_child_pw(k, usr, pw) values (c || '~' || kk, u, pw)
    on conflict (k) do update set usr = excluded.usr, pw = excluded.pw;
  end loop;
  foreach kk in array array['player','clear','undo','result','clearmatch','admin','bideye','sale','pwadm'] loop
    insert into public.mpl_secrets(k, h) values (c || '~' || kk, crypt(chr(1) || pw, gen_salt('bf')))
    on conflict (k) do update set h = excluded.h;
    insert into public.mpl_child_pw(k, usr, pw) values (c || '~' || kk, '', pw)
    on conflict (k) do update set usr = excluded.usr, pw = excluded.pw;
  end loop;
  return true;
end $$;

revoke all on function public.mpl_create(text, text, text, text, text, text) from public;
grant execute on function public.mpl_create(text, text, text, text, text, text) to anon, authenticated;

-- The MPL organiser can read the logins and passwords of a child tournament (returns null if the login is wrong)
create or replace function public.mpl_child_view(ou text, op text, code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare oh text;
begin
  perform pg_sleep(0.3);
  select s.h into oh from public.mpl_secrets s where s.k = 'org';
  if oh is null or oh <> crypt(coalesce(ou,'') || chr(1) || coalesce(op,''), oh) then return null; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('k', c.k, 'usr', c.usr, 'pw', c.pw) order by c.k)
                   from public.mpl_child_pw c where split_part(c.k, '~', 1) = upper(trim(coalesce(code,'')))), '[]'::jsonb);
end $$;

revoke all on function public.mpl_child_view(text, text, text) from public;
grant execute on function public.mpl_child_view(text, text, text) to anon, authenticated;
