create table if not exists public.auction_state (
  singleton boolean primary key default true check (singleton),
  version bigint not null default 0,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

insert into public.auction_state (singleton)
values (true)
on conflict (singleton) do nothing;

create table if not exists public.auction_organizers (
  email text primary key check (email = lower(email))
);

alter table public.auction_state enable row level security;
alter table public.auction_organizers enable row level security;

revoke all on public.auction_state from anon, authenticated;
revoke all on public.auction_organizers from anon, authenticated;

create or replace function public.is_auction_organizer()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1
    from public.auction_organizers
    where email = lower(coalesce(auth.jwt() ->> 'email', ''))
  );
$$;

create or replace function public.strip_aadhaar(value jsonb)
returns jsonb
language plpgsql
immutable
set search_path = public, pg_temp
as $$
declare
  result jsonb;
  public_players text;
begin
  if jsonb_typeof(value) = 'object' then
    select coalesce(
      jsonb_object_agg(key, public.strip_aadhaar(item))
        filter (where regexp_replace(lower(key), '[^a-z]', '', 'g') not in ('aadhar', 'aadhaar')),
      '{}'::jsonb
    )
    into result
    from jsonb_each(value) as fields(key, item);

    if jsonb_typeof(result -> 'p') = 'string' then
      select coalesce(
        string_agg(
          split_part(line, '|', 1) || '||' || split_part(line, '|', 3),
          E'\n' order by line_number
        ),
        ''
      )
      into public_players
      from regexp_split_to_table(result ->> 'p', E'\n') with ordinality as players(line, line_number);

      result := jsonb_set(
        result,
        '{p}',
        to_jsonb(public_players),
        true
      );
    end if;

    return result;
  elsif jsonb_typeof(value) = 'array' then
    select coalesce(
      jsonb_agg(public.strip_aadhaar(item) order by item_number),
      '[]'::jsonb
    )
    into result
    from jsonb_array_elements(value) with ordinality as items(item, item_number);

    return result;
  end if;

  return value;
end;
$$;

create or replace function public.get_public_auction_state()
returns jsonb
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select jsonb_build_object(
    'version', version,
    'data', public.strip_aadhaar(data)
  )
  from public.auction_state
  where singleton = true;
$$;

create or replace function public.get_organizer_auction_state()
returns jsonb
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
declare
  result jsonb;
begin
  if not public.is_auction_organizer() then
    raise exception 'Organizer access required';
  end if;

  select jsonb_build_object('version', version, 'data', data)
  into result
  from public.auction_state
  where singleton = true;

  return result;
end;
$$;

create or replace function public.merge_organizer_auction_state(changes jsonb)
returns bigint
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  new_version bigint;
begin
  if not public.is_auction_organizer() then
    raise exception 'Organizer access required';
  end if;
  if jsonb_typeof(changes) <> 'object' then
    raise exception 'Changes must be a JSON object';
  end if;

  update public.auction_state
  set data = data || changes,
      version = version + 1,
      updated_at = now()
  where singleton = true
  returning version into new_version;

  return new_version;
end;
$$;

revoke all on function public.is_auction_organizer() from public, anon;
revoke all on function public.strip_aadhaar(jsonb) from public, anon, authenticated;
revoke all on function public.get_public_auction_state() from public;
revoke all on function public.get_organizer_auction_state() from public, anon;
revoke all on function public.merge_organizer_auction_state(jsonb) from public, anon;

grant execute on function public.is_auction_organizer() to authenticated;
grant execute on function public.get_public_auction_state() to anon, authenticated;
grant execute on function public.get_organizer_auction_state() to authenticated;
grant execute on function public.merge_organizer_auction_state(jsonb) to authenticated;
