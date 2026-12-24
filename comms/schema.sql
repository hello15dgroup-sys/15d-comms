-- 15D Wings communications directory and access-control schema.
-- Message bodies and live connection state are persisted in per-conversation
-- SQLite Durable Objects. This Postgres schema is the authoritative directory
-- and membership ACL. Apply once to the shared Supabase project.

create table if not exists public.comms_conversations (
  id uuid primary key default gen_random_uuid(),
  conversation_key text not null unique,
  scope_type text not null check (scope_type in ('ORM', 'MISSION')),
  scope_key text not null,
  channel_type text not null check (channel_type in (
    'ORM_DIRECT',
    'MISSION_ICC_PROTOCOL',
    'MISSION_CLIENT_ICC',
    'MISSION_CLIENT_PROTOCOL'
  )),
  mission_id text,
  orm_identity text,
  status text not null default 'ACTIVE'
    check (status in ('ACTIVE', 'SUSPENDED', 'CLOSED')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),

  constraint comms_scope_shape check (
    (
      scope_type = 'ORM'
      and orm_identity = scope_key
      and mission_id is null
      and channel_type = 'ORM_DIRECT'
    )
    or
    (
      scope_type = 'MISSION'
      and mission_id = scope_key
      and orm_identity is null
      and channel_type in (
        'MISSION_ICC_PROTOCOL',
        'MISSION_CLIENT_ICC',
        'MISSION_CLIENT_PROTOCOL'
      )
    )
  ),

  constraint comms_canonical_key check (
    (
      scope_type = 'ORM'
      and scope_key = upper(scope_key)
      and scope_key ~ '^[A-Z0-9_-]{3,80}$'
      and conversation_key = 'orm:' || scope_key || ':icc-occ'
    )
    or
    (
      scope_type = 'MISSION'
      and scope_key = upper(scope_key)
      and scope_key ~ '^15D-(?:(?:SUB72|XPR|MTLEG)-)?[A-Z0-9]{3,24}$'
      and conversation_key = 'mission:' || scope_key || ':' ||
        case channel_type
          when 'MISSION_ICC_PROTOCOL' then 'icc-protocol'
          when 'MISSION_CLIENT_ICC' then 'client-icc'
          when 'MISSION_CLIENT_PROTOCOL' then 'client-protocol'
          else 'invalid'
        end
    )
  )
);

create table if not exists public.comms_conversation_memberships (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null
    references public.comms_conversations(id) on delete cascade,
  user_id text not null,
  actor_type text not null
    check (actor_type in ('ICC', 'OCC', 'CLIENT', 'PROTOCOL')),
  actor_id text not null,
  role text not null default 'PARTICIPANT',
  can_voice boolean not null default false,
  can_video boolean not null default false,
  can_screen_share boolean not null default false,
  status text not null default 'ACTIVE'
    check (status in ('ACTIVE', 'SUSPENDED', 'REVOKED')),
  joined_at timestamptz not null default now(),
  revoked_at timestamptz,
  unique (conversation_id, user_id, actor_type, actor_id)
);

create index if not exists comms_membership_user_active_idx
  on public.comms_conversation_memberships (user_id, conversation_id)
  where status = 'ACTIVE';

create index if not exists comms_membership_conversation_active_idx
  on public.comms_conversation_memberships (conversation_id, user_id)
  where status = 'ACTIVE';

create index if not exists comms_conversation_scope_idx
  on public.comms_conversations (scope_type, scope_key, status);

-- Append-only record of ICC intervention in mission conversations.
create table if not exists public.comms_conversation_audit (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.comms_conversations(id) on delete restrict,
  mission_id text,
  orm_identity text,
  action text not null check (action in (
    'ICC_ENTERED', 'CHAT_SUSPENDED', 'CHAT_RESUMED', 'CHAT_CLOSED'
  )),
  actor_user_id text not null,
  actor_staff_id text not null,
  reason text,
  metadata jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  constraint comms_audit_scope_exactly_one check (
    (mission_id is not null and orm_identity is null)
    or (mission_id is null and orm_identity is not null)
  )
);

create index if not exists comms_audit_mission_created_idx
  on public.comms_conversation_audit (mission_id, created_at desc)
  where mission_id is not null;
create index if not exists comms_audit_orm_created_idx
  on public.comms_conversation_audit (orm_identity, created_at desc)
  where orm_identity is not null;
create index if not exists comms_audit_conversation_created_idx
  on public.comms_conversation_audit (conversation_id, created_at desc);

create or replace function public.reject_comms_audit_mutation()
returns trigger
language plpgsql
set search_path = ''
as $
begin
  raise exception 'Communications audit records are append-only';
end;
$;
revoke all on function public.reject_comms_audit_mutation() from public, anon, authenticated;
drop trigger if exists comms_audit_append_only on public.comms_conversation_audit;
create trigger comms_audit_append_only
before update or delete on public.comms_conversation_audit
for each row execute function public.reject_comms_audit_mutation();

alter table public.comms_conversations enable row level security;
alter table public.comms_conversation_memberships enable row level security;
alter table public.comms_conversation_audit enable row level security;

-- No direct browser table access. The communications Worker mediates access
-- after validating the issuer assertion and active conversation membership.
revoke all on public.comms_conversations from public, anon, authenticated;
revoke all on public.comms_conversation_memberships from public, anon, authenticated;
revoke all on public.comms_conversation_audit from public, anon, authenticated;

grant select, insert, update, delete
  on public.comms_conversations to service_role;
grant select, insert, update, delete
  on public.comms_conversation_memberships to service_role;
grant select, insert on public.comms_conversation_audit to service_role;
