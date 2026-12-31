-- =============================================================================
-- OMN1 TEAMS APP v6.6.1 (v17) — GROUP ADMINS, MULTI-PIN, PERSISTENT RATE LIMITS, ACCOUNT CLEANUP & HARDENING
-- Make sure NO text is highlighted in the SQL Editor before clicking "Run".
-- =============================================================================

create extension if not exists pgcrypto;
grant usage on schema public to anon, authenticated, service_role;

-- 1. Reliable helper to read the signed-in user's email (JWT claim + auth.users fallback)
create or replace function public.teams_auth_email()
returns text
language sql
stable
security definer
set search_path = public, auth
as $fn$
  select lower(coalesce(
    nullif(current_setting('request.jwt.claim.email', true), ''),
    nullif(
      jsonb_extract_path_text(
        coalesce(
          nullif(current_setting('request.jwt.claim', true), ''),
          nullif(current_setting('request.jwt.claims', true), ''),
          '{}'
        )::jsonb,
        'email'
      ),
      ''
    ),
    (select u.email from auth.users u where u.id = auth.uid()),
    ''
  ));
$fn$;

revoke all on function public.teams_auth_email() from public, anon;
grant execute on function public.teams_auth_email() to authenticated, service_role;

create or replace function public.is_group_admin(p_admins text[], p_members text[], p_email text)
returns boolean
language sql
immutable
as $fn$
  select case
    when p_email is null or trim(p_email) = '' then false
    when coalesce(array_length(p_admins, 1), 0) = 0 then exists (select 1 from unnest(coalesce(p_members, '{}'::text[])) as m where lower(m) = lower(p_email))
    else exists (select 1 from unnest(p_admins) as a where lower(a) = lower(p_email))
  end;
$fn$;
revoke all on function public.is_group_admin(text[], text[], text) from public, anon;
grant execute on function public.is_group_admin(text[], text[], text) to authenticated, service_role;

-- 2. Chat Threads table (created early so RPCs can return/reference it)
create table if not exists public.chat_threads (
  id uuid primary key default gen_random_uuid(),
  dm_key text unique,
  name text not null default 'Chat',
  type text not null default 'dm',
  members text[] not null default '{}',
  pinned_message_id uuid,
  pinned_message_ids uuid[] not null default '{}',
  created_by uuid,
  admin_emails text[] not null default '{}',
  avatar_url text not null default '',
  created_at timestamptz not null default now()
);

alter table public.chat_threads add column if not exists dm_key text;
alter table public.chat_threads add column if not exists name text not null default 'Chat';
alter table public.chat_threads add column if not exists type text not null default 'dm';
alter table public.chat_threads add column if not exists members text[] not null default '{}';
alter table public.chat_threads add column if not exists pinned_message_id uuid;
alter table public.chat_threads add column if not exists disappear_after_sec int not null default 0;
alter table public.chat_threads add column if not exists avatar_url text not null default '';
alter table public.chat_threads add column if not exists created_by uuid;
alter table public.chat_threads add column if not exists admin_emails text[] not null default '{}';
alter table public.chat_threads add column if not exists pinned_message_ids uuid[] not null default '{}';

-- Backfill legacy group chats so existing members are not locked out of admin controls
update public.chat_threads
set admin_emails = members
where coalesce(type, 'dm') = 'group'
  and coalesce(array_length(admin_emails, 1), 0) = 0
  and coalesce(array_length(members, 1), 0) > 0;

-- Backfill pinned_message_ids from legacy pinned_message_id
update public.chat_threads
set pinned_message_ids = array[pinned_message_id]
where pinned_message_id is not null
  and coalesce(array_length(pinned_message_ids, 1), 0) = 0;
alter table public.chat_threads add column if not exists created_at timestamptz not null default now();

update public.chat_threads set dm_key = null where dm_key = '';
update public.chat_threads
set members = (
  select coalesce(array_agg(distinct lower(trim(m)) order by lower(trim(m))), '{}')
  from unnest(members) as m
  where trim(coalesce(m, '')) <> ''
)
where exists (
  select 1 from unnest(members) as m where m <> lower(trim(m))
);
drop index if exists public.idx_chat_threads_dm_key;
create unique index if not exists idx_chat_threads_dm_key
  on public.chat_threads (dm_key);

-- 3. Primary RPC for "+ Add User" (/rest/v1/rpc/create_or_get_dm)
create or replace function public.create_or_get_dm(p_target_email text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_uid uuid := auth.uid();
  v_my_email text;
  v_target_email text := lower(trim(coalesce(p_target_email, '')));
  v_target_id uuid;
  v_target_name text;
  v_target_avatar text;
  v_dm_key text;
  v_members text[];
  v_thread public.chat_threads;
begin
  if v_uid is null then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated. Please sign out and sign back in.');
  end if;

  select lower(u.email) into v_my_email
  from auth.users u
  where u.id = v_uid;

  if v_my_email is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Could not verify your account email.');
  end if;

  if v_target_email = '' or position('@' in v_target_email) = 0 then
    return jsonb_build_object('ok', false, 'error', 'Please enter a valid email address.');
  end if;

  if v_target_email = v_my_email then
    return jsonb_build_object('ok', false, 'error', 'You cannot start a DM with yourself.');
  end if;

  select
    u.id,
    coalesce(nullif(trim(u.raw_user_meta_data ->> 'full_name'), ''), split_part(lower(u.email), '@', 1)),
    coalesce(u.raw_user_meta_data ->> 'avatar_url', '')
  into v_target_id, v_target_name, v_target_avatar
  from auth.users u
  where lower(u.email) = v_target_email
  limit 1;

  if v_target_id is null then
    return jsonb_build_object(
      'ok', false,
      'user_not_found', true,
      'target_email', v_target_email
    );
  end if;

  v_members := array[least(v_my_email, v_target_email), greatest(v_my_email, v_target_email)];
  v_dm_key := 'dm:' || v_members[1] || '|' || v_members[2];

  insert into public.chat_threads (dm_key, name, type, members)
  values (v_dm_key, v_target_name, 'dm', v_members)
  on conflict (dm_key) do update
  set members = (
    select array_agg(distinct m order by m)
    from unnest(public.chat_threads.members || excluded.members) as m
  )
  returning * into v_thread;

  return jsonb_build_object(
    'ok', true,
    'thread', to_jsonb(v_thread),
    'target_user', jsonb_build_object(
      'id', v_target_id,
      'email', v_target_email,
      'name', v_target_name,
      'avatar_url', v_target_avatar
    )
  );
end;
$fn$;

revoke all on function public.create_or_get_dm(text) from public, anon;
grant execute on function public.create_or_get_dm(text) to authenticated, service_role;

-- 4. RPC to leave/delete a conversation cleanly without requiring service_role on Vercel
create or replace function public.leave_chat_thread(p_thread_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_uid uuid := auth.uid();
  v_my_email text := public.teams_auth_email();
  v_my_name text;
  v_thread public.chat_threads;
  v_remaining text[];
  v_rem_admins text[];
  v_promoted_email text;
  v_sys_msg public.chat_messages;
begin
  if v_uid is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  select * into v_thread
  from public.chat_threads
  where id = p_thread_id;

  if v_thread.id is null then
    return jsonb_build_object('ok', false, 'error', 'Chat thread not found');
  end if;

  if not exists (select 1 from unnest(v_thread.members) as m where lower(m) = v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Forbidden');
  end if;

  select coalesce(array_agg(m), '{}')
  into v_remaining
  from unnest(v_thread.members) as m
  where lower(m) <> v_my_email;

  if coalesce(array_length(v_remaining, 1), 0) > 0 then
    if coalesce(v_thread.type, 'dm') = 'group' then
      select coalesce(nullif(trim(p.display_name), ''), split_part(v_my_email, '@', 1))
      into v_my_name
      from public.profiles p
      where p.id = v_uid or lower(p.email) = v_my_email
      limit 1;
      v_my_name := coalesce(nullif(v_my_name, ''), split_part(v_my_email, '@', 1));

      insert into public.chat_messages (thread_id, sender_id, sender_email, sender_name, text, file_data, reactions)
      values (
        p_thread_id,
        v_uid,
        v_my_email,
        v_my_name,
        v_my_name || ' left the group',
        jsonb_build_object(
          'isSystemEvent', true,
          'eventType', 'member_left',
          'actorEmail', v_my_email,
          'actorName', v_my_name
        ),
        '{}'::jsonb
      )
      returning * into v_sys_msg;
    end if;

    select coalesce(array_agg(a), '{}')
    into v_rem_admins
    from unnest(coalesce(v_thread.admin_emails, '{}'::text[])) as a
    where lower(a) <> v_my_email and lower(a) = any(select lower(x) from unnest(v_remaining) as x);

    if coalesce(v_thread.type, 'dm') = 'group' and coalesce(array_length(v_rem_admins, 1), 0) = 0 then
      v_promoted_email := lower(v_remaining[1]);
      v_rem_admins := array[v_promoted_email];
    end if;

    update public.chat_threads
    set members = v_remaining,
        admin_emails = v_rem_admins
    where id = p_thread_id;

    return jsonb_build_object(
      'ok', true,
      'left_thread_id', p_thread_id,
      'group_name', v_thread.name,
      'remaining_members', to_jsonb(v_remaining),
      'remaining_admins', to_jsonb(v_rem_admins),
      'system_message', case when v_sys_msg.id is not null then to_jsonb(v_sys_msg) else null end
    );
  else
    delete from public.chat_messages where thread_id = p_thread_id;
    delete from public.chat_threads where id = p_thread_id;
    return jsonb_build_object('ok', true, 'deleted_thread_id', p_thread_id);
  end if;
end;
$fn$;

revoke all on function public.leave_chat_thread(uuid) from public, anon;
grant execute on function public.leave_chat_thread(uuid) to authenticated, service_role;

-- 4a. RPC to add registered people from your chats/contacts to an existing group chat
create or replace function public.add_group_members(p_thread_id uuid, p_emails text[])
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_my_email text := public.teams_auth_email();
  v_thread public.chat_threads;
  v_email text;
  v_clean_email text;
  v_exists boolean;
  v_added text[] := '{}';
  v_added_names text[] := '{}';
  v_not_found text[] := '{}';
  v_next_members text[];
  v_uid uuid := auth.uid();
  v_actor_name text;
  v_found_name text;
  v_sys_msg public.chat_messages;
begin
  if auth.uid() is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  select * into v_thread from public.chat_threads where id = p_thread_id;
  if v_thread.id is null then
    return jsonb_build_object('ok', false, 'error', 'Group chat not found');
  end if;

  if coalesce(v_thread.type, 'dm') <> 'group' then
    return jsonb_build_object('ok', false, 'error', 'Members can only be added to group chats');
  end if;

  if not exists (select 1 from unnest(v_thread.members) as m where lower(m) = v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Forbidden: you are not a member of this group');
  end if;
  if not public.is_group_admin(v_thread.admin_emails, v_thread.members, v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Only group admins can add members');
  end if;

  v_next_members := coalesce(
    (select array_agg(distinct lower(trim(m)) order by lower(trim(m))) from unnest(v_thread.members) as m where trim(coalesce(m, '')) <> ''),
    '{}'::text[]
  );

  for v_email in select * from unnest(coalesce(p_emails, '{}'::text[])) limit 50
  loop
    v_clean_email := lower(trim(coalesce(v_email, '')));
    if v_clean_email = '' or position('@' in v_clean_email) = 0 then
      continue;
    end if;
    if v_clean_email = any(v_next_members) then
      continue;
    end if;
    if coalesce(array_length(v_next_members, 1), 0) >= 100 then
      exit;
    end if;
    select exists(
      select 1 from auth.users u where lower(u.email) = v_clean_email
      union all
      select 1 from public.profiles p where lower(p.email) = v_clean_email
    ) into v_exists;
    if v_exists then
      v_next_members := array_append(v_next_members, v_clean_email);
      v_added := array_append(v_added, v_clean_email);
      select coalesce(nullif(trim(p.display_name), ''), split_part(v_clean_email, '@', 1))
      into v_found_name
      from public.profiles p
      where lower(p.email) = v_clean_email
      limit 1;
      v_added_names := array_append(v_added_names, coalesce(nullif(v_found_name, ''), split_part(v_clean_email, '@', 1)));
    else
      v_not_found := array_append(v_not_found, v_clean_email);
    end if;
  end loop;

  if coalesce(array_length(v_added, 1), 0) > 0 then
    update public.chat_threads
    set members = (
      select array_agg(distinct m order by m)
      from unnest(v_next_members) as m
    )
    where id = p_thread_id
    returning * into v_thread;

    select coalesce(nullif(trim(p.display_name), ''), split_part(v_my_email, '@', 1))
    into v_actor_name
    from public.profiles p
    where p.id = v_uid or lower(p.email) = v_my_email
    limit 1;
    v_actor_name := coalesce(nullif(v_actor_name, ''), split_part(v_my_email, '@', 1));

    insert into public.chat_messages (thread_id, sender_id, sender_email, sender_name, text, file_data, reactions)
    values (
      p_thread_id,
      v_uid,
      v_my_email,
      v_actor_name,
      v_actor_name || ' added ' || array_to_string(v_added_names, ', ') || ' to the group',
      jsonb_build_object(
        'isSystemEvent', true,
        'eventType', 'members_added',
        'actorEmail', v_my_email,
        'actorName', v_actor_name,
        'addedEmails', to_jsonb(v_added)
      ),
      '{}'::jsonb
    )
    returning * into v_sys_msg;
  end if;

  return jsonb_build_object(
    'ok', true,
    'thread', to_jsonb(v_thread),
    'added', to_jsonb(v_added),
    'not_found', to_jsonb(v_not_found),
    'system_message', case when v_sys_msg.id is not null then to_jsonb(v_sys_msg) else null end
  );
end;
$fn$;

revoke all on function public.add_group_members(uuid, text[]) from public, anon;
grant execute on function public.add_group_members(uuid, text[]) to authenticated, service_role;

-- 4a2. RPC to update group chat name and/or group profile picture & notify members
create or replace function public.update_group_info(
  p_thread_id uuid,
  p_name text default null,
  p_avatar_url text default null,
  p_remove_avatar boolean default false
)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_uid uuid := auth.uid();
  v_my_email text := public.teams_auth_email();
  v_actor_name text;
  v_thread public.chat_threads;
  v_next_name text;
  v_next_avatar text;
  v_changes text[] := '{}';
  v_event_type text := 'group_updated';
  v_sys_msg public.chat_messages;
begin
  if v_uid is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  select * into v_thread from public.chat_threads where id = p_thread_id;
  if v_thread.id is null then
    return jsonb_build_object('ok', false, 'error', 'Group chat not found');
  end if;

  if coalesce(v_thread.type, 'dm') <> 'group' then
    return jsonb_build_object('ok', false, 'error', 'Only group chats can be updated here');
  end if;

  if not exists (select 1 from unnest(v_thread.members) as m where lower(m) = v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Forbidden: you are not a member of this group');
  end if;
  if not public.is_group_admin(v_thread.admin_emails, v_thread.members, v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Only group admins can change the group name or photo');
  end if;

  select coalesce(nullif(trim(p.display_name), ''), split_part(v_my_email, '@', 1))
  into v_actor_name
  from public.profiles p
  where p.id = v_uid or lower(p.email) = v_my_email
  limit 1;
  v_actor_name := coalesce(nullif(v_actor_name, ''), split_part(v_my_email, '@', 1));

  v_next_name := v_thread.name;
  v_next_avatar := coalesce(v_thread.avatar_url, '');

  if p_name is not null then
    if length(trim(p_name)) = 0 then
      return jsonb_build_object('ok', false, 'error', 'Group name cannot be empty');
    end if;
    if left(trim(p_name), 100) is distinct from v_thread.name then
      v_next_name := left(trim(p_name), 100);
      v_changes := array_append(v_changes, 'changed the group name to "' || v_next_name || '"');
      v_event_type := 'group_renamed';
    end if;
  end if;

  if coalesce(p_remove_avatar, false) then
    if coalesce(v_thread.avatar_url, '') <> '' then
      v_next_avatar := '';
      v_changes := array_append(v_changes, 'removed the group photo');
      if v_event_type = 'group_updated' then v_event_type := 'group_photo_removed'; end if;
    end if;
  elsif p_avatar_url is not null and trim(p_avatar_url) <> '' then
    if length(trim(p_avatar_url)) > 350000 then
      return jsonb_build_object('ok', false, 'error', 'Group photo exceeds size limit');
    end if;
    if not (trim(p_avatar_url) ~* '^https://' or trim(p_avatar_url) ~* '^data:image/(jpeg|png|webp|gif);base64,') then
      return jsonb_build_object('ok', false, 'error', 'Invalid group photo format (PNG, JPEG, WebP, or GIF only)');
    end if;
    if trim(p_avatar_url) is distinct from coalesce(v_thread.avatar_url, '') then
      v_next_avatar := trim(p_avatar_url);
      v_changes := array_append(v_changes, 'changed the group photo');
      if v_event_type = 'group_updated' then v_event_type := 'group_photo_updated'; end if;
    end if;
  end if;

  if coalesce(array_length(v_changes, 1), 0) > 0 then
    update public.chat_threads
    set name = v_next_name, avatar_url = v_next_avatar
    where id = p_thread_id
    returning * into v_thread;

    insert into public.chat_messages (thread_id, sender_id, sender_email, sender_name, text, file_data, reactions)
    values (
      p_thread_id,
      v_uid,
      v_my_email,
      v_actor_name,
      v_actor_name || ' ' || array_to_string(v_changes, ' and '),
      jsonb_build_object(
        'isSystemEvent', true,
        'eventType', v_event_type,
        'actorEmail', v_my_email,
        'actorName', v_actor_name
      ),
      '{}'::jsonb
    )
    returning * into v_sys_msg;
  end if;

  return jsonb_build_object(
    'ok', true,
    'thread', to_jsonb(v_thread),
    'changes', to_jsonb(v_changes),
    'system_message', case when v_sys_msg.id is not null then to_jsonb(v_sys_msg) else null end
  );
end;
$fn$;

revoke all on function public.update_group_info(uuid, text, text, boolean) from public, anon;
grant execute on function public.update_group_info(uuid, text, text, boolean) to authenticated, service_role;

-- 4a3. RPCs for Group Admin controls (remove member & promote/demote admin)
create or replace function public.remove_group_member(p_thread_id uuid, p_target_email text)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_uid uuid := auth.uid();
  v_my_email text := public.teams_auth_email();
  v_target text := lower(trim(coalesce(p_target_email, '')));
  v_thread public.chat_threads;
  v_actor_name text;
  v_target_name text;
  v_next_members text[];
  v_next_admins text[];
  v_sys_msg public.chat_messages;
begin
  if v_uid is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;
  if v_target = '' then
    return jsonb_build_object('ok', false, 'error', 'Missing target member email');
  end if;
  if v_target = v_my_email then
    return jsonb_build_object('ok', false, 'error', 'Use Leave Group to remove yourself');
  end if;
  select * into v_thread from public.chat_threads where id = p_thread_id;
  if v_thread.id is null or coalesce(v_thread.type, 'dm') <> 'group' then
    return jsonb_build_object('ok', false, 'error', 'Group chat not found');
  end if;
  if not public.is_group_admin(v_thread.admin_emails, v_thread.members, v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Only group admins can remove members');
  end if;
  if not exists (select 1 from unnest(v_thread.members) as m where lower(m) = v_target) then
    return jsonb_build_object('ok', false, 'error', 'User is not in this group');
  end if;

  select coalesce(array_agg(lower(m) order by lower(m)), '{}') into v_next_members
  from unnest(v_thread.members) as m where lower(m) <> v_target;
  select coalesce(array_agg(lower(a) order by lower(a)), '{}') into v_next_admins
  from unnest(coalesce(v_thread.admin_emails, '{}'::text[])) as a where lower(a) <> v_target;
  if coalesce(array_length(v_next_admins, 1), 0) = 0 and coalesce(array_length(v_next_members, 1), 0) > 0 then
    v_next_admins := array[v_next_members[1]];
  end if;

  select coalesce(nullif(trim(display_name), ''), split_part(v_my_email, '@', 1)) into v_actor_name
  from public.profiles where id = v_uid or lower(email) = v_my_email limit 1;
  select coalesce(nullif(trim(display_name), ''), split_part(v_target, '@', 1)) into v_target_name
  from public.profiles where lower(email) = v_target limit 1;
  v_actor_name := coalesce(nullif(v_actor_name, ''), split_part(v_my_email, '@', 1));
  v_target_name := coalesce(nullif(v_target_name, ''), split_part(v_target, '@', 1));

  update public.chat_threads
  set members = v_next_members, admin_emails = v_next_admins
  where id = p_thread_id
  returning * into v_thread;

  insert into public.chat_messages (thread_id, sender_id, sender_email, sender_name, text, file_data, reactions)
  values (
    p_thread_id, v_uid, v_my_email, v_actor_name,
    v_actor_name || ' removed ' || v_target_name || ' from the group',
    jsonb_build_object('isSystemEvent', true, 'eventType', 'member_removed', 'actorEmail', v_my_email, 'actorName', v_actor_name, 'removedEmail', v_target),
    '{}'::jsonb
  )
  returning * into v_sys_msg;

  return jsonb_build_object('ok', true, 'thread', to_jsonb(v_thread), 'removed', v_target, 'system_message', to_jsonb(v_sys_msg));
end;
$fn$;
revoke all on function public.remove_group_member(uuid, text) from public, anon;
grant execute on function public.remove_group_member(uuid, text) to authenticated, service_role;

create or replace function public.set_group_admin(p_thread_id uuid, p_target_email text, p_is_admin boolean)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_uid uuid := auth.uid();
  v_my_email text := public.teams_auth_email();
  v_target text := lower(trim(coalesce(p_target_email, '')));
  v_thread public.chat_threads;
  v_actor_name text;
  v_target_name text;
  v_next_admins text[];
  v_sys_msg public.chat_messages;
begin
  if v_uid is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;
  select * into v_thread from public.chat_threads where id = p_thread_id;
  if v_thread.id is null or coalesce(v_thread.type, 'dm') <> 'group' then
    return jsonb_build_object('ok', false, 'error', 'Group chat not found');
  end if;
  if not public.is_group_admin(v_thread.admin_emails, v_thread.members, v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Only group admins can manage admin roles');
  end if;
  if not exists (select 1 from unnest(v_thread.members) as m where lower(m) = v_target) then
    return jsonb_build_object('ok', false, 'error', 'User is not a member of this group');
  end if;

  if coalesce(p_is_admin, false) then
    select coalesce(array_agg(distinct lower(x) order by lower(x)), '{}') into v_next_admins
    from unnest(coalesce(v_thread.admin_emails, '{}'::text[]) || array[v_target]) as x;
  else
    select coalesce(array_agg(distinct lower(x) order by lower(x)), '{}') into v_next_admins
    from unnest(coalesce(v_thread.admin_emails, '{}'::text[])) as x where lower(x) <> v_target;
    if coalesce(array_length(v_next_admins, 1), 0) = 0 then
      return jsonb_build_object('ok', false, 'error', 'A group must keep at least one admin');
    end if;
  end if;

  select coalesce(nullif(trim(display_name), ''), split_part(v_my_email, '@', 1)) into v_actor_name
  from public.profiles where id = v_uid or lower(email) = v_my_email limit 1;
  select coalesce(nullif(trim(display_name), ''), split_part(v_target, '@', 1)) into v_target_name
  from public.profiles where lower(email) = v_target limit 1;
  v_actor_name := coalesce(nullif(v_actor_name, ''), split_part(v_my_email, '@', 1));
  v_target_name := coalesce(nullif(v_target_name, ''), split_part(v_target, '@', 1));

  update public.chat_threads set admin_emails = v_next_admins where id = p_thread_id returning * into v_thread;

  insert into public.chat_messages (thread_id, sender_id, sender_email, sender_name, text, file_data, reactions)
  values (
    p_thread_id, v_uid, v_my_email, v_actor_name,
    v_actor_name || case when coalesce(p_is_admin, false) then ' made ' || v_target_name || ' a group admin' else ' removed admin role from ' || v_target_name end,
    jsonb_build_object('isSystemEvent', true, 'eventType', 'admin_updated', 'actorEmail', v_my_email, 'actorName', v_actor_name, 'targetEmail', v_target, 'isAdmin', coalesce(p_is_admin, false)),
    '{}'::jsonb
  )
  returning * into v_sys_msg;

  return jsonb_build_object('ok', true, 'thread', to_jsonb(v_thread), 'system_message', to_jsonb(v_sys_msg));
end;
$fn$;
revoke all on function public.set_group_admin(uuid, text, boolean) from public, anon;
grant execute on function public.set_group_admin(uuid, text, boolean) to authenticated, service_role;



-- 4b. RPC for live interactive poll voting inside chat bubbles
create or replace function public.vote_chat_poll(p_message_id uuid, p_option_index int)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_my_email text := public.teams_auth_email();
  v_msg public.chat_messages;
  v_members text[];
  v_fd jsonb;
  v_opts jsonb;
  v_new_opts jsonb := '[]'::jsonb;
  v_opt jsonb;
  v_voters jsonb;
  v_idx int := 0;
begin
  if auth.uid() is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  select * into v_msg from public.chat_messages where id = p_message_id;
  if v_msg.id is null then
    return jsonb_build_object('ok', false, 'error', 'Poll message not found');
  end if;

  select members into v_members from public.chat_threads where id = v_msg.thread_id;
  if v_members is null or not exists (select 1 from unnest(v_members) as m where lower(m) = v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Forbidden');
  end if;

  v_fd := coalesce(v_msg.file_data, '{}'::jsonb);
  if coalesce((v_fd ->> 'isPoll')::boolean, false) is not true then
    return jsonb_build_object('ok', false, 'error', 'Message is not a poll');
  end if;
  v_opts := coalesce(v_fd -> 'options', '[]'::jsonb);

  for v_opt in select * from jsonb_array_elements(v_opts)
  loop
    select coalesce(jsonb_agg(val), '[]'::jsonb)
    into v_voters
    from jsonb_array_elements_text(coalesce(v_opt -> 'voters', '[]'::jsonb)) as val
    where lower(val) <> v_my_email;

    if v_idx = p_option_index then
      v_voters := v_voters || to_jsonb(v_my_email);
    end if;

    v_new_opts := v_new_opts || jsonb_build_array(
      jsonb_build_object(
        'text', coalesce(v_opt ->> 'text', 'Option'),
        'voters', v_voters,
        'votes', jsonb_array_length(v_voters)
      )
    );
    v_idx := v_idx + 1;
  end loop;

  v_fd := jsonb_set(v_fd, '{options}', v_new_opts);

  update public.chat_messages
  set file_data = v_fd
  where id = p_message_id
  returning * into v_msg;

  return jsonb_build_object('ok', true, 'message', to_jsonb(v_msg));
end;
$fn$;

revoke all on function public.vote_chat_poll(uuid, int) from public, anon;
grant execute on function public.vote_chat_poll(uuid, int) to authenticated, service_role;

-- 5. Public Profiles Directory (self-heals even if public.profiles already existed!)
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text not null default '',
  avatar_url text not null default '',
  updated_at timestamptz not null default now()
);

alter table public.profiles add column if not exists email text;
alter table public.profiles add column if not exists display_name text not null default '';
alter table public.profiles add column if not exists avatar_url text not null default '';
alter table public.profiles add column if not exists updated_at timestamptz not null default now();

create index if not exists idx_profiles_email_lower on public.profiles (lower(email));

alter table public.profiles enable row level security;

drop policy if exists "teams_profiles_select" on public.profiles;
create policy "teams_profiles_select"
  on public.profiles
  for select
  to authenticated
  using (true);

drop policy if exists "teams_profiles_insert_own" on public.profiles;
create policy "teams_profiles_insert_own"
  on public.profiles
  for insert
  to authenticated
  with check (
    id = (select auth.uid())
    and lower(email) = public.teams_auth_email()
    and (
      coalesce(avatar_url, '') = ''
      or avatar_url ~* '^https://'
      or avatar_url ~* '^data:image/(jpeg|png|webp|gif);base64,'
    )
  );

drop policy if exists "teams_profiles_update_own" on public.profiles;
create policy "teams_profiles_update_own"
  on public.profiles
  for update
  to authenticated
  using (id = (select auth.uid()))
  with check (
    id = (select auth.uid())
    and lower(email) = public.teams_auth_email()
    and (
      coalesce(avatar_url, '') = ''
      or avatar_url ~* '^https://'
      or avatar_url ~* '^data:image/(jpeg|png|webp|gif);base64,'
    )
  );

insert into public.profiles (id, email, display_name, avatar_url, updated_at)
select
  u.id,
  lower(u.email),
  coalesce(nullif(trim(u.raw_user_meta_data ->> 'full_name'), ''), split_part(lower(u.email), '@', 1)),
  coalesce(u.raw_user_meta_data ->> 'avatar_url', ''),
  now()
from auth.users u
where u.email is not null
on conflict (id) do update
set
  email = excluded.email,
  display_name = coalesce(nullif(excluded.display_name, ''), public.profiles.display_name),
  avatar_url = coalesce(nullif(excluded.avatar_url, ''), public.profiles.avatar_url),
  updated_at = now();

create or replace function public.handle_auth_user_sync()
returns trigger
language plpgsql
security definer
set search_path = public, auth
as $fn$
begin
  if new.email is not null then
    insert into public.profiles (id, email, display_name, avatar_url, updated_at)
    values (
      new.id,
      lower(new.email),
      coalesce(nullif(trim(new.raw_user_meta_data ->> 'full_name'), ''), split_part(lower(new.email), '@', 1)),
      coalesce(new.raw_user_meta_data ->> 'avatar_url', ''),
      now()
    )
    on conflict (id) do update
    set
      email = excluded.email,
      display_name = coalesce(nullif(excluded.display_name, ''), public.profiles.display_name),
      avatar_url = coalesce(nullif(excluded.avatar_url, ''), public.profiles.avatar_url),
      updated_at = now();
  end if;
  return new;
end;
$fn$;

drop trigger if exists on_auth_user_synced on auth.users;
create trigger on_auth_user_synced
  after insert or update on auth.users
  for each row execute function public.handle_auth_user_sync();

-- 6. Chat Messages table
create table if not exists public.chat_messages (
  id uuid primary key default gen_random_uuid(),
  thread_id uuid not null references public.chat_threads(id) on delete cascade,
  sender_id uuid,
  sender_email text not null default '',
  sender_name text,
  text text not null default '',
  file_data jsonb,
  reactions jsonb not null default '{}'::jsonb,
  delivered_at timestamptz,
  read_by jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

alter table public.chat_messages add column if not exists thread_id uuid references public.chat_threads(id) on delete cascade;
alter table public.chat_messages add column if not exists sender_id uuid;
alter table public.chat_messages add column if not exists sender_email text not null default '';
alter table public.chat_messages add column if not exists sender_name text;
alter table public.chat_messages add column if not exists text text not null default '';
alter table public.chat_messages add column if not exists file_data jsonb;
alter table public.chat_messages add column if not exists reactions jsonb not null default '{}'::jsonb;
alter table public.chat_messages add column if not exists delivered_at timestamptz;
alter table public.chat_messages add column if not exists read_by jsonb not null default '{}'::jsonb;
alter table public.chat_messages add column if not exists reply_to jsonb;
alter table public.chat_messages add column if not exists is_silent boolean not null default false;
alter table public.chat_messages add column if not exists expires_at timestamptz;
alter table public.chat_messages add column if not exists created_at timestamptz not null default now();

alter table public.chat_messages replica identity full;
alter table public.chat_threads replica identity full;

create index if not exists idx_chat_messages_thread_created
  on public.chat_messages (thread_id, created_at asc);

create index if not exists idx_chat_threads_members
  on public.chat_threads using gin (members);

-- (Note: do NOT backfill delivered_at = created_at so offline messages keep a true single 'Sent' tick until received.)
-- 6b. RPCs for Double-Tick Delivery & Real-Time Read Receipts
create or replace function public.mark_messages_delivered(p_thread_ids uuid[])
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_my_email text := public.teams_auth_email();
  v_updated_ids uuid[];
  v_now timestamptz := now();
begin
  if auth.uid() is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  with updated as (
    update public.chat_messages m
    set delivered_at = v_now
    where m.thread_id = any(coalesce(p_thread_ids, '{}'::uuid[]))
      and lower(m.sender_email) <> v_my_email
      and m.delivered_at is null
      and exists (
        select 1 from public.chat_threads t
        where t.id = m.thread_id and exists (select 1 from unnest(t.members) as tm where lower(tm) = v_my_email)
      )
    returning m.id
  )
  select coalesce(array_agg(id), '{}'::uuid[]) into v_updated_ids from updated;

  return jsonb_build_object(
    'ok', true,
    'delivered_at', v_now,
    'updated_ids', to_jsonb(v_updated_ids)
  );
end;
$fn$;

revoke all on function public.mark_messages_delivered(uuid[]) from public, anon;
grant execute on function public.mark_messages_delivered(uuid[]) to authenticated, service_role;

create or replace function public.mark_thread_messages_read(p_thread_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_my_email text := public.teams_auth_email();
  v_members text[];
  v_updated_ids uuid[];
  v_now timestamptz := now();
begin
  if auth.uid() is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  select members into v_members from public.chat_threads where id = p_thread_id;
  if v_members is null or not exists (select 1 from unnest(v_members) as m where lower(m) = v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Forbidden');
  end if;

  with updated as (
    update public.chat_messages m
    set
      delivered_at = coalesce(m.delivered_at, v_now),
      read_by = jsonb_set(coalesce(m.read_by, '{}'::jsonb), array[v_my_email], to_jsonb(v_now::text), true)
    where m.thread_id = p_thread_id
      and lower(m.sender_email) <> v_my_email
      and not (coalesce(m.read_by, '{}'::jsonb) ? v_my_email)
    returning m.id
  )
  select coalesce(array_agg(id), '{}'::uuid[]) into v_updated_ids from updated;

  return jsonb_build_object(
    'ok', true,
    'thread_id', p_thread_id,
    'reader_email', v_my_email,
    'read_at', v_now,
    'updated_ids', to_jsonb(v_updated_ids)
  );
end;
$fn$;

revoke all on function public.mark_thread_messages_read(uuid) from public, anon;
grant execute on function public.mark_thread_messages_read(uuid) to authenticated, service_role;

-- 7. Meetings table
create table if not exists public.meetings (
  id uuid primary key default gen_random_uuid(),
  title text not null default 'Meeting',
  description text default '',
  room_code text unique not null,
  start_time timestamptz not null default now(),
  host_id uuid,
  host_email text not null default '',
  invitees text[] not null default '{}',
  pin_hash text,
  reminder_sent boolean not null default false,
  created_at timestamptz not null default now()
);

alter table public.meetings add column if not exists title text not null default 'Meeting';
alter table public.meetings add column if not exists description text default '';
alter table public.meetings add column if not exists room_code text;
alter table public.meetings add column if not exists start_time timestamptz not null default now();
alter table public.meetings add column if not exists host_id uuid;
alter table public.meetings add column if not exists host_email text not null default '';
alter table public.meetings add column if not exists invitees text[] not null default '{}';
alter table public.meetings add column if not exists pin_hash text;
alter table public.meetings add column if not exists reminder_sent boolean not null default false;
alter table public.meetings add column if not exists recurrence text not null default 'none';
alter table public.meetings add column if not exists rsvps jsonb not null default '{}'::jsonb;
alter table public.meetings add column if not exists timezone text not null default 'UTC';
alter table public.meetings add column if not exists waiting_room boolean not null default false;
alter table public.meetings add column if not exists created_at timestamptz not null default now();

create unique index if not exists idx_meetings_room_code
  on public.meetings (room_code);

-- 8. Row Level Security (RLS)
alter table public.chat_threads enable row level security;
alter table public.chat_messages enable row level security;
-- Note: public.meetings is intentionally server-only (accessed via /api/meetings & /api/livekit-token with service_role).
alter table public.meetings enable row level security;

do $do$
declare
  pol record;
begin
  for pol in
    select policyname, tablename
    from pg_policies
    where schemaname = 'public'
      and tablename in ('chat_threads', 'chat_messages', 'meetings')
  loop
    execute format('drop policy if exists %I on public.%I', pol.policyname, pol.tablename);
  end loop;
end;
$do$;

create policy "teams_threads_select"
  on public.chat_threads
  for select
  to authenticated
  using (exists (select 1 from unnest(members) as m where lower(m) = public.teams_auth_email()));

create policy "teams_threads_insert"
  on public.chat_threads
  for insert
  to authenticated
  with check (exists (select 1 from unnest(members) as m where lower(m) = public.teams_auth_email()));

create policy "teams_threads_update"
  on public.chat_threads
  for update
  to authenticated
  using (exists (select 1 from unnest(members) as m where lower(m) = public.teams_auth_email()))
  with check (exists (select 1 from unnest(members) as m where lower(m) = public.teams_auth_email()));

create policy "teams_messages_select"
  on public.chat_messages
  for select
  to authenticated
  using (
    exists (
      select 1
      from public.chat_threads t
      where t.id = chat_messages.thread_id
        and exists (select 1 from unnest(t.members) as tm where lower(tm) = public.teams_auth_email())
    )
  );

create policy "teams_messages_insert"
  on public.chat_messages
  for insert
  to authenticated
  with check (
    sender_id = (select auth.uid())
    and lower(sender_email) = public.teams_auth_email()
    and delivered_at is null
    and coalesce(read_by, '{}'::jsonb) = '{}'::jsonb
    and exists (
      select 1
      from public.chat_threads t
      where t.id = chat_messages.thread_id
        and exists (select 1 from unnest(t.members) as tm where lower(tm) = public.teams_auth_email())
    )
  );

create policy "teams_messages_update_own"
  on public.chat_messages
  for update
  to authenticated
  using (sender_id = auth.uid())
  with check (sender_id = auth.uid());

create policy "teams_messages_delete_own"
  on public.chat_messages
  for delete
  to authenticated
  using (sender_id = auth.uid());

-- 9. Enable Supabase Realtime on chat_messages & chat_threads
do $do$
begin
  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'chat_messages'
  ) then
    alter publication supabase_realtime add table public.chat_messages;
  end if;

  if not exists (
    select 1 from pg_publication_tables
    where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'chat_threads'
  ) then
    alter publication supabase_realtime add table public.chat_threads;
  end if;
end;
$do$;

-- 10. Public 'avatars' storage bucket (restrict MIME types to raster images only — blocks SVG/HTML stored XSS)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('avatars', 'avatars', true, 2097152, array['image/jpeg', 'image/png', 'image/webp', 'image/gif'])
on conflict (id) do update
set
  public = true,
  file_size_limit = 2097152,
  allowed_mime_types = array['image/jpeg', 'image/png', 'image/webp', 'image/gif'];

drop policy if exists "Public can view avatars" on storage.objects;
create policy "Public can view avatars"
  on storage.objects for select
  using (bucket_id = 'avatars');

drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users can upload own avatar"
  on storage.objects for insert
  to authenticated
  with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid()::text));

drop policy if exists "Users can update own avatar" on storage.objects;
create policy "Users can update own avatar"
  on storage.objects for update
  to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid()::text));

drop policy if exists "Users can delete own avatar" on storage.objects;
create policy "Users can delete own avatar"
  on storage.objects for delete
  to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid()::text));


-- 10b. Scheduled Messages table (v6.6.0)
create table if not exists public.scheduled_messages (
  id uuid primary key default gen_random_uuid(),
  thread_id uuid not null references public.chat_threads(id) on delete cascade,
  sender_id uuid not null,
  sender_email text not null default '',
  sender_name text not null default '',
  text text not null default '',
  is_silent boolean not null default false,
  reply_to jsonb,
  send_at timestamptz not null,
  status text not null default 'pending', -- pending | sending | sent
  sent_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists idx_scheduled_messages_due
  on public.scheduled_messages (status, send_at asc);

alter table public.scheduled_messages enable row level security;

drop policy if exists "teams_scheduled_select_own" on public.scheduled_messages;
create policy "teams_scheduled_select_own"
  on public.scheduled_messages for select
  to authenticated
  using (sender_id = auth.uid());

drop policy if exists "teams_scheduled_insert_own" on public.scheduled_messages;
create policy "teams_scheduled_insert_own"
  on public.scheduled_messages for insert
  to authenticated
  with check (
    sender_id = (select auth.uid())
    and lower(sender_email) = public.teams_auth_email()
    and status = 'pending'
    and exists (
      select 1 from public.chat_threads t
      where t.id = scheduled_messages.thread_id
        and exists (select 1 from unnest(t.members) as tm where lower(tm) = public.teams_auth_email())
    )
  );

drop policy if exists "teams_scheduled_delete_own" on public.scheduled_messages;
create policy "teams_scheduled_delete_own"
  on public.scheduled_messages for delete
  to authenticated
  using (sender_id = auth.uid());

-- 10c. Background Push Subscriptions table (v6.6.0)
create table if not exists public.push_subscriptions (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  user_email text not null default '',
  endpoint text not null unique,
  p256dh text not null default '',
  auth text not null default '',
  platform text not null default 'web',
  updated_at timestamptz not null default now()
);

create index if not exists idx_push_subs_email_lower on public.push_subscriptions (lower(user_email));

alter table public.push_subscriptions enable row level security;

drop policy if exists "teams_push_own" on public.push_subscriptions;
create policy "teams_push_own"
  on public.push_subscriptions for all
  to authenticated
  using (user_id = (select auth.uid()))
  with check (
    user_id = (select auth.uid())
    and lower(user_email) = public.teams_auth_email()
  );

-- 10d. RPC for toggling interactive AI Task List items inside chat messages
create or replace function public.toggle_chat_task(p_message_id uuid, p_task_index int)
returns jsonb
language plpgsql
security definer
set search_path = public, auth
as $fn$
declare
  v_my_email text := public.teams_auth_email();
  v_msg public.chat_messages;
  v_members text[];
  v_fd jsonb;
  v_items jsonb;
  v_new_items jsonb := '[]'::jsonb;
  v_item jsonb;
  v_idx int := 0;
  v_done boolean;
begin
  if auth.uid() is null or v_my_email = '' then
    return jsonb_build_object('ok', false, 'error', 'Not authenticated');
  end if;

  select * into v_msg from public.chat_messages where id = p_message_id;
  if v_msg.id is null then
    return jsonb_build_object('ok', false, 'error', 'Task message not found');
  end if;

  select members into v_members from public.chat_threads where id = v_msg.thread_id;
  if v_members is null or not exists (select 1 from unnest(v_members) as m where lower(m) = v_my_email) then
    return jsonb_build_object('ok', false, 'error', 'Forbidden');
  end if;

  v_fd := coalesce(v_msg.file_data, '{}'::jsonb);
  if coalesce((v_fd ->> 'isTaskList')::boolean, false) is not true then
    return jsonb_build_object('ok', false, 'error', 'Message is not a task list');
  end if;
  v_items := coalesce(v_fd -> 'items', '[]'::jsonb);

  for v_item in select * from jsonb_array_elements(v_items)
  loop
    v_done := coalesce((v_item ->> 'done')::boolean, false);
    if v_idx = p_task_index then
      v_done := not v_done;
      v_item := jsonb_set(v_item, '{done}', to_jsonb(v_done), true);
      v_item := jsonb_set(v_item, '{updatedBy}', to_jsonb(v_my_email), true);
    end if;
    v_new_items := v_new_items || jsonb_build_array(v_item);
    v_idx := v_idx + 1;
  end loop;

  v_fd := jsonb_set(v_fd, '{items}', v_new_items);

  update public.chat_messages
  set file_data = v_fd
  where id = p_message_id
  returning * into v_msg;

  return jsonb_build_object('ok', true, 'message', to_jsonb(v_msg));
end;
$fn$;

revoke all on function public.toggle_chat_task(uuid, int) from public, anon;
grant execute on function public.toggle_chat_task(uuid, int) to authenticated, service_role;

-- 10e. Cleanup RPC for expired disappearing messages
create or replace function public.purge_expired_chat_messages()
returns int
language plpgsql
security definer
set search_path = public
as $fn$
declare
  v_count int;
begin
  delete from public.chat_messages
  where expires_at is not null and expires_at <= now();
  get diagnostics v_count = row_count;
  return v_count;
end;
$fn$;

revoke all on function public.purge_expired_chat_messages() from public, anon, authenticated;
grant execute on function public.purge_expired_chat_messages() to service_role;

-- 10f. Explicit table GRANTs (required by Supabase Data API since Oct 30, 2026)
revoke all on table public.chat_threads, public.chat_messages, public.profiles, public.scheduled_messages, public.push_subscriptions, public.meetings from anon;
grant select, insert, update, delete on table public.chat_threads to authenticated;
grant select, insert, update, delete on table public.chat_messages to authenticated;
grant select, insert, update on table public.profiles to authenticated;
grant select, insert, update, delete on table public.scheduled_messages to authenticated;
grant select, insert, update, delete on table public.push_subscriptions to authenticated;
grant all on table public.chat_threads, public.chat_messages, public.profiles, public.meetings, public.scheduled_messages, public.push_subscriptions to service_role;

-- 10g. Column-immutability triggers (prevent direct client tampering with ownership, receipts & thread metadata)
create or replace function public.protect_chat_message_columns()
returns trigger
language plpgsql
set search_path = ''
as $fn$
begin
  if current_user = 'authenticated' then
    if new.id is distinct from old.id
      or new.thread_id is distinct from old.thread_id
      or new.sender_id is distinct from old.sender_id
      or lower(new.sender_email) is distinct from lower(old.sender_email)
      or new.created_at is distinct from old.created_at
      or new.delivered_at is distinct from old.delivered_at
      or new.read_by is distinct from old.read_by
      or new.file_data is distinct from old.file_data
      or new.expires_at is distinct from old.expires_at then
      raise exception 'Immutable chat message columns cannot be modified directly';
    end if;
  end if;
  return new;
end;
$fn$;

drop trigger if exists trg_protect_chat_message_columns on public.chat_messages;
create trigger trg_protect_chat_message_columns
  before update on public.chat_messages
  for each row execute function public.protect_chat_message_columns();

create or replace function public.protect_chat_thread_columns()
returns trigger
language plpgsql
set search_path = ''
as $fn$
begin
  if current_user = 'authenticated' then
    if new.id is distinct from old.id
      or new.dm_key is distinct from old.dm_key
      or new.type is distinct from old.type
      or new.created_at is distinct from old.created_at
      or new.members is distinct from old.members
      or new.name is distinct from old.name
      or coalesce(new.avatar_url, '') is distinct from coalesce(old.avatar_url, '')
      or new.created_by is distinct from old.created_by
      or new.admin_emails is distinct from old.admin_emails
      or new.pinned_message_ids is distinct from old.pinned_message_ids then
      raise exception 'Thread identity, name, avatar, pins, admins, and membership must be updated via server API or RPC';
    end if;
  end if;
  return new;
end;
$fn$;

drop trigger if exists trg_protect_chat_thread_columns on public.chat_threads;
create trigger trg_protect_chat_thread_columns
  before update on public.chat_threads
  for each row execute function public.protect_chat_thread_columns();


-- 10h. Persistent Serverless Rate Limits (service_role only — survives Vercel cold starts)
create table if not exists public.api_rate_limits (
  key text primary key,
  count int not null default 1,
  reset_at timestamptz not null default now()
);
alter table public.api_rate_limits enable row level security;
revoke all on table public.api_rate_limits from public, anon, authenticated;
grant all on table public.api_rate_limits to service_role;

create or replace function public.check_rate_limit(p_key text, p_max int, p_window_sec int)
returns jsonb
language plpgsql
security definer
set search_path = public
as $fn$
declare
  v_now timestamptz := now();
  v_rec public.api_rate_limits;
  v_win interval := make_interval(secs => greatest(1, least(86400, coalesce(p_window_sec, 60))));
begin
  if coalesce(trim(p_key), '') = '' then
    return jsonb_build_object('allowed', true, 'count', 0, 'retry_after_sec', 0);
  end if;

  insert into public.api_rate_limits (key, count, reset_at)
  values (left(trim(p_key), 240), 1, v_now + v_win)
  on conflict (key) do update
  set
    count = case when public.api_rate_limits.reset_at <= v_now then 1 else public.api_rate_limits.count + 1 end,
    reset_at = case when public.api_rate_limits.reset_at <= v_now then v_now + v_win else public.api_rate_limits.reset_at end
  returning * into v_rec;

  -- Opportunistic cleanup of expired buckets (~2% of calls)
  if random() < 0.02 then
    delete from public.api_rate_limits where reset_at <= v_now;
  end if;

  if v_rec.count > greatest(1, coalesce(p_max, 60)) then
    return jsonb_build_object(
      'allowed', false,
      'count', v_rec.count,
      'retry_after_sec', greatest(1, ceil(extract(epoch from (v_rec.reset_at - v_now)))::int)
    );
  end if;

  return jsonb_build_object('allowed', true, 'count', v_rec.count, 'retry_after_sec', 0);
end;
$fn$;

revoke all on function public.check_rate_limit(text, int, int) from public, anon, authenticated;
grant execute on function public.check_rate_limit(text, int, int) to service_role;

-- 11. Force PostgREST to reload schema cache IMMEDIATELY (prevents 404 on /rest/v1/rpc/create_or_get_dm)
NOTIFY pgrst, 'reload schema';

-- 12. Optional v17 columns & tables (meeting duration/recurring reminders, cross-device mute/block, past-meeting archives)
alter table public.meetings add column if not exists duration_min int not null default 60;
alter table public.meetings add column if not exists last_reminder_occ text;

create table if not exists public.user_thread_prefs (
  user_id uuid not null references auth.users(id) on delete cascade,
  user_email text not null,
  thread_id uuid not null references public.chat_threads(id) on delete cascade,
  muted_until timestamptz,
  archived boolean not null default false,
  updated_at timestamptz not null default now(),
  primary key (user_id, thread_id)
);
alter table public.user_thread_prefs enable row level security;
drop policy if exists "teams_thread_prefs_own" on public.user_thread_prefs;
create policy "teams_thread_prefs_own"
  on public.user_thread_prefs
  for all
  to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));
create index if not exists idx_user_thread_prefs_email_thread on public.user_thread_prefs (lower(user_email), thread_id);

create table if not exists public.user_blocks (
  user_id uuid not null references auth.users(id) on delete cascade,
  user_email text not null,
  blocked_email text not null,
  created_at timestamptz not null default now(),
  primary key (user_id, blocked_email)
);
alter table public.user_blocks enable row level security;
drop policy if exists "teams_user_blocks_own" on public.user_blocks;
create policy "teams_user_blocks_own"
  on public.user_blocks
  for all
  to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));
create index if not exists idx_user_blocks_email_target on public.user_blocks (lower(user_email), lower(blocked_email));

create table if not exists public.meeting_archives (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  user_email text not null,
  room_code text not null,
  title text not null default '',
  transcript_lines jsonb not null default '[]'::jsonb,
  summary_text text not null default '',
  attendance_csv text not null default '',
  created_at timestamptz not null default now()
);
alter table public.meeting_archives enable row level security;
drop policy if exists "teams_meeting_archives_own" on public.meeting_archives;
create policy "teams_meeting_archives_own"
  on public.meeting_archives
  for all
  to authenticated
  using (user_id = (select auth.uid()))
  with check (user_id = (select auth.uid()));
create index if not exists idx_meeting_archives_user_created on public.meeting_archives (user_id, created_at desc);

NOTIFY pgrst, 'reload schema';

