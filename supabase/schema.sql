-- ============================================================
-- PhishGuard - Supabase schema
-- Run this in the Supabase Dashboard: SQL Editor > New query
-- ============================================================

-- ---------- Users table (profile data, keyed to auth.users) ----------
create table if not exists public.users (
  id uuid primary key references auth.users(id) on delete cascade,
  email text,
  display_name text,
  created_at timestamptz not null default now()
);

alter table public.users enable row level security;

create policy "Users can read own profile"
  on public.users for select
  using (auth.uid() = id);

-- Auto-create a profile row whenever a user signs up
create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  insert into public.users (id, email, display_name)
  values (
    new.id,
    new.email,
    coalesce(new.raw_user_meta_data->>'display_name', split_part(new.email, '@', 1))
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- ---------- URL_Analysis table ----------
create table if not exists public.url_analysis (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  url text not null,
  risk_score integer not null check (risk_score between 0 and 100),
  risk_level text not null check (risk_level in ('Low', 'Medium', 'High', 'Critical')),
  findings jsonb not null default '[]'::jsonb,
  recommendations jsonb not null default '[]'::jsonb,
  created_at timestamptz not null default now()
);

create index if not exists url_analysis_user_created_idx
  on public.url_analysis (user_id, created_at desc);

alter table public.url_analysis enable row level security;

create policy "Users can view own analyses"
  on public.url_analysis for select
  using (auth.uid() = user_id);

create policy "Users can insert own analyses"
  on public.url_analysis for insert
  with check (auth.uid() = user_id);

create policy "Users can delete own analyses"
  on public.url_analysis for delete
  using (auth.uid() = user_id);

-- ---------- Grants (required on newer Supabase projects) ----------
grant usage on schema public to authenticated, service_role;
grant select on public.users to authenticated;
grant all on public.users to service_role;
grant select, insert, delete on public.url_analysis to authenticated;
grant all on public.url_analysis to service_role;
