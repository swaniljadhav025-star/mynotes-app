-- Notes app: accounts (unique ID + password) and per-user notes.
-- Run this ONCE in Supabase: SQL Editor -> New query -> paste -> Run.

create extension if not exists pgcrypto with schema extensions;

create sequence if not exists app_rev;

create table if not exists app_users (
  username     text primary key check (username ~ '^[a-z0-9_.]{3,20}$'),
  pass_hash    text not null,
  created_at   timestamptz not null default now(),
  failed       int not null default 0,
  locked_until timestamptz
);

create table if not exists app_sessions (
  token_hash text primary key,
  username   text not null references app_users(username) on delete cascade,
  created_at timestamptz not null default now()
);

create table if not exists app_notes (
  username text not null references app_users(username) on delete cascade,
  note_id  text not null,
  json     text not null default '',
  deleted  boolean not null default false,
  rev      bigint not null default nextval('app_rev'),
  primary key (username, note_id)
);
create index if not exists app_notes_rev on app_notes (username, rev);

-- Nobody can read the tables directly. Everything goes through the functions below.
alter table app_users    enable row level security;
alter table app_sessions enable row level security;
alter table app_notes    enable row level security;
revoke all on app_users, app_sessions, app_notes from anon, authenticated;

-- helper: token -> username (or null)
create or replace function app_who(p_token text) returns text
language sql security definer set search_path = public, extensions as $$
  select username from app_sessions
  where token_hash = encode(digest(coalesce(p_token,''), 'sha256'), 'hex')
    and created_at > now() - interval '365 days'
$$;

create or replace function app_available(p_user text) returns boolean
language sql security definer set search_path = public, extensions as $$
  select not exists (select 1 from app_users where username = lower(trim(p_user)))
$$;

create or replace function app_signup(p_user text, p_pass text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare u text := lower(trim(coalesce(p_user,''))); tok text;
begin
  if u !~ '^[a-z0-9_.]{3,20}$' then return json_build_object('error','bad_username'); end if;
  if length(coalesce(p_pass,'')) < 20 then return json_build_object('error','bad_password'); end if;
  if exists (select 1 from app_users where username = u) then
    return json_build_object('error','username_taken');
  end if;
  begin
    insert into app_users(username, pass_hash) values (u, crypt(p_pass, gen_salt('bf', 8)));
  exception when unique_violation then
    return json_build_object('error','username_taken');
  end;
  tok := encode(gen_random_bytes(32), 'hex');
  insert into app_sessions(token_hash, username) values (encode(digest(tok,'sha256'),'hex'), u);
  return json_build_object('token', tok, 'username', u);
end $$;

create or replace function app_login(p_user text, p_pass text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare r app_users%rowtype; tok text; u text := lower(trim(coalesce(p_user,'')));
begin
  select * into r from app_users where username = u;
  if not found then
    perform pg_sleep(0.4);
    return json_build_object('error','bad_login');
  end if;
  if r.locked_until is not null and r.locked_until > now() then
    return json_build_object('error','locked');
  end if;
  if crypt(coalesce(p_pass,''), r.pass_hash) <> r.pass_hash then
    update app_users
       set locked_until = case when failed + 1 >= 8 then now() + interval '10 minutes' else locked_until end,
           failed = case when failed + 1 >= 8 then 0 else failed + 1 end
     where username = u;
    return json_build_object('error','bad_login');
  end if;
  update app_users set failed = 0, locked_until = null where username = u;
  tok := encode(gen_random_bytes(32), 'hex');
  insert into app_sessions(token_hash, username) values (encode(digest(tok,'sha256'),'hex'), u);
  return json_build_object('token', tok, 'username', u);
end $$;

create or replace function app_logout(p_token text) returns json
language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from app_sessions where token_hash = encode(digest(coalesce(p_token,''),'sha256'),'hex');
  return json_build_object('ok', true);
end $$;

create or replace function app_change_password(p_token text, p_old text, p_new text) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare u text := app_who(p_token); r app_users%rowtype;
begin
  if u is null then return json_build_object('error','auth'); end if;
  if length(coalesce(p_new,'')) < 20 then return json_build_object('error','bad_password'); end if;
  select * into r from app_users where username = u;
  if crypt(coalesce(p_old,''), r.pass_hash) <> r.pass_hash then return json_build_object('error','bad_login'); end if;
  update app_users set pass_hash = crypt(p_new, gen_salt('bf', 8)) where username = u;
  delete from app_sessions
   where username = u and token_hash <> encode(digest(p_token,'sha256'),'hex');
  return json_build_object('ok', true);
end $$;

-- changed notes since revision p_since
create or replace function app_pull(p_token text, p_since bigint default 0) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare u text := app_who(p_token); res json; mx bigint;
begin
  if u is null then return json_build_object('error','auth'); end if;
  select coalesce(json_agg(json_build_object('id', note_id, 'json', json, 'deleted', deleted, 'rev', rev) order by rev), '[]'::json),
         coalesce(max(rev), p_since)
    into res, mx
    from app_notes where username = u and rev > p_since;
  return json_build_object('notes', res, 'rev', greatest(mx, p_since));
end $$;

-- upsert notes: p_notes = [{id, json, deleted}]
create or replace function app_push(p_token text, p_notes jsonb) returns json
language plpgsql security definer set search_path = public, extensions as $$
declare u text := app_who(p_token); n jsonb; cnt int := 0;
begin
  if u is null then return json_build_object('error','auth'); end if;
  if jsonb_typeof(p_notes) <> 'array' or jsonb_array_length(p_notes) > 100 then
    return json_build_object('error','bad_request');
  end if;
  for n in select * from jsonb_array_elements(p_notes) loop
    insert into app_notes(username, note_id, json, deleted)
    values (u, left(n->>'id', 80), coalesce(n->>'json',''), coalesce((n->>'deleted')::boolean, false))
    on conflict (username, note_id) do update
      set json = excluded.json, deleted = excluded.deleted, rev = nextval('app_rev');
    cnt := cnt + 1;
  end loop;
  return json_build_object('ok', true, 'count', cnt);
end $$;

grant execute on function app_available(text), app_signup(text,text), app_login(text,text),
  app_logout(text), app_change_password(text,text,text), app_pull(text,bigint), app_push(text,jsonb)
  to anon, authenticated;
revoke execute on function app_who(text) from anon, authenticated, public;
