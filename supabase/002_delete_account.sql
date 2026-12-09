-- In-app account deletion (Google Play requirement). Everything the person owns cascades from auth.users.
create or replace function public.gk_delete_account() returns void
language plpgsql security definer set search_path = public, auth as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'not signed in'; end if;
  delete from auth.users where id = me;
end $$;
revoke all on function public.gk_delete_account() from public, anon;
grant execute on function public.gk_delete_account() to authenticated;
