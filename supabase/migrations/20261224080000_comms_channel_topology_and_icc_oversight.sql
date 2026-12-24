-- Canonical 15D communications topology and ICC oversight audit.
-- Mission rooms are strictly Client↔Protocol, Protocol↔ICC, Client↔ICC.
-- OCC↔ICC is ORM-scoped only. No OCC mission rooms or multi-stakeholder group room.

alter table public.comms_conversations
  drop constraint if exists comms_conversations_channel_type_check;
alter table public.comms_conversations
  add constraint comms_conversations_channel_type_check
  check (channel_type in (
    'ORM_DIRECT',
    'MISSION_ICC_PROTOCOL',
    'MISSION_CLIENT_ICC',
    'MISSION_CLIENT_PROTOCOL'
  ));

alter table public.comms_conversations
  drop constraint if exists comms_scope_shape;
alter table public.comms_conversations
  add constraint comms_scope_shape check (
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
  );

alter table public.comms_conversations
  drop constraint if exists comms_canonical_key;
alter table public.comms_conversations
  add constraint comms_canonical_key check (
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
      and mission_id = scope_key
      and conversation_key = 'mission:' || scope_key || ':' ||
        case channel_type
          when 'MISSION_ICC_PROTOCOL' then 'icc-protocol'
          when 'MISSION_CLIENT_ICC' then 'client-icc'
          when 'MISSION_CLIENT_PROTOCOL' then 'client-protocol'
          else 'invalid'
        end
    )
  );

create table if not exists public.comms_conversation_audit (
  id uuid primary key default gen_random_uuid(),
  conversation_id uuid not null references public.comms_conversations(id) on delete restrict,
  mission_id text,
  orm_identity text,
  action text not null check (action in (
    'ICC_ENTERED',
    'CHAT_SUSPENDED',
    'CHAT_RESUMED',
    'CHAT_CLOSED'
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

alter table public.comms_conversation_audit enable row level security;
revoke all on public.comms_conversation_audit from public, anon, authenticated;
grant select, insert on public.comms_conversation_audit to service_role;

create or replace function public.reject_comms_audit_mutation()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  raise exception 'Communications audit records are append-only';
end;
$$;

revoke all on function public.reject_comms_audit_mutation() from public, anon, authenticated;
drop trigger if exists comms_audit_append_only on public.comms_conversation_audit;
create trigger comms_audit_append_only
before update or delete on public.comms_conversation_audit
for each row execute function public.reject_comms_audit_mutation();
