-- Grain & Kerf accounts: shared shop inventory, shared projects, public read-only links.
-- Run once in the Grain & Kerf Supabase project (SQL editor or migration).

create extension if not exists pgcrypto;

-- ---------- tables ----------
create table if not exists public.gk_profiles (
  user_id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '' check (char_length(display_name) <= 60),
  created_at timestamptz not null default now()
);

create table if not exists public.gk_shops (
  id uuid primary key default gen_random_uuid(),
  name text not null default 'My shop' check (char_length(name) between 1 and 60),
  owner_id uuid not null references auth.users(id) on delete cascade,
  invite_code text not null unique default upper(substr(encode(gen_random_bytes(6), 'hex'), 1, 8)),
  public_token text unique,
  created_at timestamptz not null default now()
);

create table if not exists public.gk_shop_members (
  shop_id uuid not null references public.gk_shops(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null default 'member' check (role in ('owner', 'member')),
  joined_at timestamptz not null default now(),
  primary key (shop_id, user_id)
);
create index if not exists gk_shop_members_user on public.gk_shop_members(user_id);

-- One row per app item. kind 'stock', 'used' and 'tools' (the shop's tool list) belong to a shop (shared by its members);
-- kind 'project' and 'setting' belong to the owner, and can be shared item by item.
create table if not exists public.gk_items (
  id text primary key check (char_length(id) between 4 and 64),
  owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
  shop_id uuid references public.gk_shops(id) on delete cascade,
  kind text not null check (kind in ('stock', 'used', 'tools', 'project', 'setting')),
  data jsonb not null check (pg_column_size(data) < 200000),
  public_token text unique,
  updated_at timestamptz not null default now(),
  updated_by uuid default auth.uid(),
  constraint gk_items_shop_kind check ((kind in ('stock', 'used', 'tools')) = (shop_id is not null))
);
create index if not exists gk_items_shop on public.gk_items(shop_id) where shop_id is not null;
create index if not exists gk_items_owner on public.gk_items(owner_id);

create table if not exists public.gk_item_shares (
  item_id text not null references public.gk_items(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  shared_by uuid not null default auth.uid() references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (item_id, user_id)
);
create index if not exists gk_item_shares_user on public.gk_item_shares(user_id);

-- ---------- helpers (security definer so policies don't recurse) ----------
create or replace function public.gk_is_member(p_shop uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from gk_shop_members where shop_id = p_shop and user_id = auth.uid());
$$;

create or replace function public.gk_shares_shop_with(p_user uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from gk_shop_members a join gk_shop_members b on a.shop_id = b.shop_id
                 where a.user_id = auth.uid() and b.user_id = p_user);
$$;

-- ---------- row level security ----------
alter table public.gk_profiles enable row level security;
alter table public.gk_shops enable row level security;
alter table public.gk_shop_members enable row level security;
alter table public.gk_items enable row level security;
alter table public.gk_item_shares enable row level security;

drop policy if exists gk_profiles_read on public.gk_profiles;
create policy gk_profiles_read on public.gk_profiles for select to authenticated
  using (user_id = auth.uid() or public.gk_shares_shop_with(user_id));
drop policy if exists gk_profiles_write on public.gk_profiles;
create policy gk_profiles_write on public.gk_profiles for all to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());

drop policy if exists gk_shops_read on public.gk_shops;
create policy gk_shops_read on public.gk_shops for select to authenticated using (public.gk_is_member(id));
drop policy if exists gk_shops_rename on public.gk_shops;
create policy gk_shops_rename on public.gk_shops for update to authenticated
  using (owner_id = auth.uid()) with check (owner_id = auth.uid());
-- shops are created, joined and deleted only through the functions below

drop policy if exists gk_members_read on public.gk_shop_members;
create policy gk_members_read on public.gk_shop_members for select to authenticated using (public.gk_is_member(shop_id));

drop policy if exists gk_items_read on public.gk_items;
create policy gk_items_read on public.gk_items for select to authenticated using (
  owner_id = auth.uid()
  or (shop_id is not null and public.gk_is_member(shop_id))
  or exists (select 1 from public.gk_item_shares s where s.item_id = id and s.user_id = auth.uid()));
drop policy if exists gk_items_insert on public.gk_items;
create policy gk_items_insert on public.gk_items for insert to authenticated with check (
  owner_id = auth.uid() and public_token is null and (shop_id is null or public.gk_is_member(shop_id)));
drop policy if exists gk_items_update on public.gk_items;
create policy gk_items_update on public.gk_items for update to authenticated
  using (owner_id = auth.uid() or (shop_id is not null and public.gk_is_member(shop_id)))
  with check (shop_id is null or public.gk_is_member(shop_id));
drop policy if exists gk_items_delete on public.gk_items;
create policy gk_items_delete on public.gk_items for delete to authenticated
  using (owner_id = auth.uid() or (shop_id is not null and public.gk_is_member(shop_id)));

drop policy if exists gk_shares_read on public.gk_item_shares;
create policy gk_shares_read on public.gk_item_shares for select to authenticated
  using (user_id = auth.uid() or shared_by = auth.uid());
drop policy if exists gk_shares_delete on public.gk_item_shares;
create policy gk_shares_delete on public.gk_item_shares for delete to authenticated
  using (user_id = auth.uid() or shared_by = auth.uid());

-- Owner and public token can't be changed through a plain update; stamp who changed it.
create or replace function public.gk_items_guard() returns trigger
language plpgsql set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    if current_user in ('authenticated', 'anon') then
      new.owner_id := old.owner_id;
      new.public_token := old.public_token;
      new.kind := old.kind;
    end if;
  end if;
  new.updated_at := now();
  new.updated_by := coalesce(auth.uid(), new.updated_by);
  return new;
end $$;
drop trigger if exists gk_items_guard on public.gk_items;
create trigger gk_items_guard before insert or update on public.gk_items
  for each row execute function public.gk_items_guard();

-- ---------- functions the app calls ----------
-- First sign-in: make a profile and a personal shop. Returns the user's shops.
create or replace function public.gk_bootstrap(p_name text default '') returns setof public.gk_shops
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); s uuid;
begin
  if me is null then raise exception 'not signed in'; end if;
  insert into gk_profiles(user_id, display_name) values (me, left(coalesce(nullif(trim(p_name), ''), ''), 60))
    on conflict (user_id) do update set display_name = case when excluded.display_name <> '' then excluded.display_name else gk_profiles.display_name end;
  if not exists (select 1 from gk_shop_members where user_id = me) then
    insert into gk_shops(name, owner_id) values ('My shop', me) returning id into s;
    insert into gk_shop_members(shop_id, user_id, role) values (s, me, 'owner');
  end if;
  return query select sh.* from gk_shops sh join gk_shop_members m on m.shop_id = sh.id and m.user_id = me order by sh.created_at;
end $$;

create or replace function public.gk_join_shop(p_code text) returns public.gk_shops
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid(); sh gk_shops;
begin
  if me is null then raise exception 'not signed in'; end if;
  select * into sh from gk_shops where invite_code = upper(trim(p_code));
  if not found then raise exception 'That invite code doesn''t match a shop.'; end if;
  if (select count(*) from gk_shop_members where shop_id = sh.id) >= 25 then raise exception 'That shop is full (25 members).'; end if;
  insert into gk_shop_members(shop_id, user_id, role) values (sh.id, me, 'member') on conflict do nothing;
  return sh;
end $$;

create or replace function public.gk_leave_shop(p_shop uuid) returns void
language plpgsql security definer set search_path = public as $$
declare me uuid := auth.uid();
begin
  if exists (select 1 from gk_shops where id = p_shop and owner_id = me) then
    raise exception 'You own this shop. Delete it or remove members instead.';
  end if;
  delete from gk_shop_members where shop_id = p_shop and user_id = me;
end $$;

create or replace function public.gk_remove_member(p_shop uuid, p_user uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  if not exists (select 1 from gk_shops where id = p_shop and owner_id = auth.uid()) then raise exception 'Only the shop owner can remove members.'; end if;
  if p_user = auth.uid() then raise exception 'You can''t remove yourself from your own shop.'; end if;
  delete from gk_shop_members where shop_id = p_shop and user_id = p_user;
end $$;

create or replace function public.gk_new_invite(p_shop uuid) returns text
language plpgsql security definer set search_path = public as $$
declare c text := upper(substr(encode(gen_random_bytes(6), 'hex'), 1, 8));
begin
  update gk_shops set invite_code = c where id = p_shop and owner_id = auth.uid();
  if not found then raise exception 'Only the shop owner can change the invite code.'; end if;
  return c;
end $$;

-- Turn the shop's public read-only inventory link on or off. Any member may do it.
create or replace function public.gk_shop_public(p_shop uuid, p_on boolean) returns text
language plpgsql security definer set search_path = public as $$
declare t text;
begin
  if not gk_is_member(p_shop) then raise exception 'Not a member of that shop.'; end if;
  t := case when p_on then encode(gen_random_bytes(12), 'hex') end;
  update gk_shops set public_token = case when p_on then coalesce(public_token, t) else null end where id = p_shop returning public_token into t;
  return t;
end $$;

create or replace function public.gk_item_public(p_item text, p_on boolean) returns text
language plpgsql security definer set search_path = public as $$
declare t text;
begin
  update gk_items set public_token = case when p_on then coalesce(public_token, encode(gen_random_bytes(12), 'hex')) else null end
    where id = p_item and owner_id = auth.uid() and kind = 'project' returning public_token into t;
  if not found then raise exception 'Only the owner can share this project.'; end if;
  return t;
end $$;

-- Share a project with another Grain & Kerf user by email. They see it under "Shared with me".
create or replace function public.gk_share_item(p_item text, p_email text) returns text
language plpgsql security definer set search_path = public, auth as $$
declare u uuid;
begin
  if not exists (select 1 from gk_items where id = p_item and owner_id = auth.uid() and kind = 'project') then
    raise exception 'Only the owner can share this project.'; end if;
  select id into u from auth.users where lower(email) = lower(trim(p_email));
  if u is null then return 'no_account'; end if;
  if u = auth.uid() then return 'self'; end if;
  insert into gk_item_shares(item_id, user_id, shared_by) values (p_item, u, auth.uid()) on conflict do nothing;
  return 'shared';
end $$;

-- Who a project is shared with (emails), for the owner only.
create or replace function public.gk_item_shared_with(p_item text) returns table(user_id uuid, email text)
language sql stable security definer set search_path = public, auth as $$
  select s.user_id, u.email::text from gk_item_shares s join auth.users u on u.id = s.user_id
  join gk_items i on i.id = s.item_id where s.item_id = p_item and i.owner_id = auth.uid();
$$;

-- Read-only public view. Works without signing in. Never returns emails or ids.
create or replace function public.gk_public(p_token text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare sh gk_shops; it gk_items;
begin
  if p_token is null or char_length(p_token) < 16 then return null; end if;
  select * into sh from gk_shops where public_token = p_token;
  if found then
    return jsonb_build_object('type', 'inventory', 'name', sh.name,
      'items', coalesce((select jsonb_agg(i.data order by i.updated_at desc) from gk_items i where i.shop_id = sh.id and i.kind = 'stock'), '[]'::jsonb));
  end if;
  select * into it from gk_items where public_token = p_token and kind = 'project';
  if found then return jsonb_build_object('type', 'project', 'item', it.data); end if;
  return null;
end $$;

-- Members of a shop with display names (no emails), for the shop panel.
create or replace function public.gk_shop_people(p_shop uuid) returns table(user_id uuid, name text, role text, is_me boolean)
language sql stable security definer set search_path = public as $$
  select m.user_id, coalesce(nullif(p.display_name, ''), 'Member'), m.role, m.user_id = auth.uid()
  from gk_shop_members m left join gk_profiles p on p.user_id = m.user_id
  where m.shop_id = p_shop and gk_is_member(p_shop) order by m.joined_at;
$$;

create or replace function public.gk_delete_shop(p_shop uuid) returns void
language plpgsql security definer set search_path = public as $$
begin
  delete from gk_shops where id = p_shop and owner_id = auth.uid();
  if not found then raise exception 'Only the shop owner can delete it.'; end if;
end $$;

revoke all on function public.gk_is_member(uuid), public.gk_shares_shop_with(uuid) from public, anon;
revoke all on function public.gk_bootstrap(text), public.gk_join_shop(text), public.gk_leave_shop(uuid), public.gk_remove_member(uuid, uuid),
  public.gk_new_invite(uuid), public.gk_shop_public(uuid, boolean), public.gk_item_public(text, boolean), public.gk_share_item(text, text),
  public.gk_item_shared_with(text), public.gk_shop_people(uuid), public.gk_delete_shop(uuid) from public, anon;
grant execute on function public.gk_is_member(uuid), public.gk_shares_shop_with(uuid), public.gk_bootstrap(text), public.gk_join_shop(text),
  public.gk_leave_shop(uuid), public.gk_remove_member(uuid, uuid), public.gk_new_invite(uuid), public.gk_shop_public(uuid, boolean),
  public.gk_item_public(text, boolean), public.gk_share_item(text, text), public.gk_item_shared_with(text), public.gk_shop_people(uuid),
  public.gk_delete_shop(uuid) to authenticated;
grant execute on function public.gk_public(text) to anon, authenticated;

grant select, insert, update, delete on public.gk_items to authenticated;
grant select, update on public.gk_shops to authenticated;
grant select on public.gk_shop_members to authenticated;
grant select, insert, update on public.gk_profiles to authenticated;
grant select, delete on public.gk_item_shares to authenticated;
revoke all on public.gk_items, public.gk_shops, public.gk_shop_members, public.gk_profiles, public.gk_item_shares from anon;
alter function public.gk_new_invite(uuid) set search_path = public, extensions;
alter function public.gk_shop_public(uuid, boolean) set search_path = public, extensions;
alter function public.gk_item_public(text, boolean) set search_path = public, extensions;
alter function public.gk_bootstrap(text) set search_path = public, extensions;
