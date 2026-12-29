-- Запустить ОДИН раз в Supabase -> SQL Editor (после database.sql и db-update.sql).
-- Можно запускать повторно, данные не удаляются.
alter table public.users add column if not exists created_at timestamptz default now();

create table if not exists public.orders (
  id bigint generated always as identity (start with 1001) primary key,
  user_id text not null,
  items jsonb not null,
  total numeric not null,
  place text not null default '',
  comment text not null default '',
  status text not null default 'awaiting'
    check (status in ('awaiting','paid','assembling','ready','done','cancelled')),
  note text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.messages (
  id bigint generated always as identity primary key,
  user_id text not null,
  sender text not null check (sender in ('user','admin')),
  text text not null check (char_length(text) <= 500),
  seen boolean not null default false,
  created_at timestamptz not null default now()
);

-- Доступ только у сервера: из браузера напрямую читать и писать нельзя
alter table public.orders enable row level security;
alter table public.messages enable row level security;
revoke all on public.orders, public.messages from anon, authenticated;
grant select, insert, update, delete on public.orders, public.messages to service_role;

-- Регистрация с 18 лет; функции теперь возвращают ещё и uid
create or replace function public.register_user(p_email text, p_phone text, p_password text, p_birth date, p_city text, p_tg text)
returns json language plpgsql set search_path = public, extensions as $$
declare u users%rowtype;
begin
  if p_password is null or char_length(p_password) < 8 or octet_length(p_password) > 72 then
    raise exception 'Пароль: от 8 символов и не больше 72 байт';
  end if;
  if p_birth is null or p_birth > current_date - interval '18 years' then
    raise exception 'Регистрация только с 18 лет';
  end if;
  if coalesce(lower(trim(p_email)), '') !~ '^[^\s@]+@[^\s@]+\.[^\s@]{2,}$' or coalesce(p_phone, '') !~ '^\+[0-9]{10,15}$' then
    raise exception 'Проверьте email и телефон';
  end if;
  insert into users (email, phone, password_hash, birth_date, city, tg)
  values (lower(trim(p_email)), p_phone, crypt(p_password, gen_salt('bf', 12)), p_birth, left(p_city, 100), left(p_tg, 40))
  returning * into u;
  return json_build_object('uid', u.id::text, 'email', u.email, 'phone', u.phone, 'birth', to_char(u.birth_date, 'DD.MM.YYYY'), 'city', u.city, 'tg', u.tg);
end $$;

create or replace function public.check_login(p_login text, p_password text)
returns json language plpgsql set search_path = public, extensions as $$
declare u users%rowtype;
begin
  select * into u from users where lower(email) = lower(p_login) or phone = p_login for update;
  if not found or u.locked_until > now() then return null; end if;
  if u.password_hash <> crypt(p_password, u.password_hash) then
    update users set
      failed_attempts = case when u.failed_attempts >= 4 then 0 else u.failed_attempts + 1 end,
      locked_until    = case when u.failed_attempts >= 4 then now() + interval '15 minutes' end
    where id = u.id;
    return null;
  end if;
  update users set failed_attempts = 0, locked_until = null where id = u.id;
  return json_build_object('uid', u.id::text, 'email', u.email, 'phone', u.phone, 'birth', to_char(u.birth_date, 'DD.MM.YYYY'), 'city', u.city, 'tg', u.tg);
end $$;

-- Временный пароль от администратора
create or replace function public.admin_reset_password(p_id text, p_new text)
returns boolean language plpgsql set search_path = public, extensions as $$
begin
  update users set password_hash = crypt(p_new, gen_salt('bf', 12)), failed_attempts = 0, locked_until = null
  where id::text = p_id;
  return found;
end $$;

revoke execute on function public.admin_reset_password(text, text) from public, anon, authenticated;
grant execute on function public.admin_reset_password(text, text) to service_role;
