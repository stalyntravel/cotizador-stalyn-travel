-- Ejecutar una sola vez en Supabase > SQL Editor.
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  full_name text not null default '',
  role text not null default 'seller' check (role in ('admin','seller')),
  created_at timestamptz not null default now()
);
create table if not exists public.quotes (
  id uuid primary key default gen_random_uuid(),
  passenger text not null,
  document_number text,
  trip_type text not null default 'Solo ida',
  airline text not null,
  origin text not null,
  destination text not null,
  departure_date date not null,
  departure_time text,
  arrival_date date,
  arrival_time text,
  flight_number text,
  fare text,
  baggage text not null default '1 mochila (artículo personal)',
  currency text not null check (currency in ('COP','PEN','USD')),
  price numeric(14,2) not null check (price >= 0),
  stops text,
  conditions text,
  created_by uuid not null references auth.users(id),
  created_at timestamptz not null default now()
);
create or replace function public.handle_new_user() returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, full_name, role)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name',''), 'seller')
  on conflict (id) do nothing;
  return new;
end; $$;
drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created after insert on auth.users for each row execute procedure public.handle_new_user();
alter table public.profiles enable row level security;
alter table public.quotes enable row level security;
-- Función SECURITY DEFINER para consultar el rol sin provocar recursión de políticas RLS.
create or replace function public.is_admin() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;
drop policy if exists "read own profile or admin" on public.profiles;
create policy "read own profile or admin" on public.profiles for select to authenticated using (id = auth.uid() or public.is_admin());
drop policy if exists "update own profile limited" on public.profiles;
create policy "update own profile limited" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid() and role = 'seller');
drop policy if exists "seller reads own quotes admin reads all" on public.quotes;
create policy "seller reads own quotes admin reads all" on public.quotes for select to authenticated using (created_by = auth.uid() or public.is_admin());
drop policy if exists "seller inserts own quotes" on public.quotes;
create policy "seller inserts own quotes" on public.quotes for insert to authenticated with check (created_by = auth.uid());
drop policy if exists "seller updates own quotes admin updates all" on public.quotes;
create policy "seller updates own quotes admin updates all" on public.quotes for update to authenticated using (created_by = auth.uid() or public.is_admin()) with check (created_by = auth.uid() or public.is_admin());
drop policy if exists "admin deletes quotes" on public.quotes;
create policy "admin deletes quotes" on public.quotes for delete to authenticated using (public.is_admin());
-- Después de crear tu primer usuario desde Supabase Authentication > Users,
-- ejecuta esta instrucción sustituyendo el correo por el tuyo:
-- update public.profiles p set role='admin', full_name='Administrador STALYN TRAVEL'
-- from auth.users u where p.id=u.id and u.email='TU_CORREO';
