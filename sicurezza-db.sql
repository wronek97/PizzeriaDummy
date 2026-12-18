-- ============================================================
-- Sicurezza nel database (Supabase) - Pizzeria Dummy
-- ============================================================
-- Da eseguire in Supabase: SQL Editor -> New query -> incolla
-- tutto -> Run. Si può rieseguire: è idempotente e sostituisce
-- policy e funzioni con la versione qui sotto.
--
-- Ordine di messa in opera:
--   1. Esegui questo SQL.
--   2. Subito dopo carica su GitHub le pagine aggiornate
--      (index.html, manage.html, queue.html): le vecchie queue e
--      manage accedevano direttamente alla tabella orders e da
--      questo momento il database le respinge. La pagina clienti
--      continua a funzionare anche con la vecchia index.html.
--
-- Cosa cambia, in breve:
--   * orders: NESSUN accesso diretto, né anonimo né da loggato.
--     Si passa solo da tre funzioni che controllano il ruolo
--     nel database:
--       - create_order(...)       clienti: crea l'ordine, verifica
--                                 disponibilità e ricalcola il
--                                 totale dai prezzi veri del menù;
--       - get_orders_staff()      dipendente/proprietario: ordini
--                                 SENZA totale e senza prezzi;
--       - update_order_status()   dipendente/proprietario: cambia
--                                 stato, timestamp nel database;
--       - get_orders_owner()      solo proprietario: ordini CON
--                                 totale (report vendite).
--     Modificare l'HTML o chiamare le API a mano non aggira nulla:
--     decide il database in base al ruolo in profiles.
--   * menu_items: lettura pubblica (clienti), modifiche solo
--     proprietario (policy RLS).
--   * profiles: ognuno legge solo la propria riga; nessuno può
--     scrivere da API, quindi un dipendente non può promuoversi
--     a proprietario. I ruoli si assegnano solo da SQL Editor.
--   * Foto (bucket menu-images): lettura pubblica dell'URL, ma
--     caricamento/rinomina/eliminazione solo proprietario.
--
-- Nota: resta consigliato spegnere "Allow new users to sign up"
-- in Authentication -> Providers -> Email. Anche se qualcuno si
-- registrasse, senza una riga in profiles non accede a nulla.
-- ============================================================

begin;
-- Funzioni ricreate da zero: evita l'errore 42P13 se cambia il tipo restituito.
drop function if exists public.create_order(text,int,text,text,text,jsonb,numeric,text);
drop function if exists public.get_orders_staff();
drop function if exists public.update_order_status(bigint,text);
drop function if exists public.get_orders_owner();
drop function if exists public.get_payment_queue();
alter table public.orders add column if not exists completed_at timestamptz;
do $$ declare c record; begin
 for c in select conname from pg_constraint where conrelid='public.orders'::regclass and contype='c' and pg_get_constraintdef(oid) like '%status%' loop
  execute format('alter table public.orders drop constraint %I',c.conname);
 end loop;
end $$;
alter table public.orders add constraint orders_status_check check (status in ('new','preparing','ready','delivered','completed','cancelled'));

-- ------------------------------------------------------------
-- 1. Via tutte le policy esistenti sulle tre tabelle e quelle
--    del bucket menu-images: ripartiamo da zero, così non resta
--    nessuna policy vecchia più permissiva.
-- ------------------------------------------------------------
do $$
declare pol record;
begin
  for pol in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename in ('orders', 'menu_items', 'profiles')
  loop
    execute format('drop policy %I on %I.%I',
                   pol.policyname, pol.schemaname, pol.tablename);
  end loop;

  for pol in
    select policyname
    from pg_policies
    where schemaname = 'storage'
      and tablename = 'objects'
      and (coalesce(qual, '') || coalesce(with_check, ''))
          like '%menu-images%'
  loop
    execute format('drop policy %I on storage.objects', pol.policyname);
  end loop;
end $$;

-- ------------------------------------------------------------
-- 2. Tabella orders: RLS attiva, nessuna policy, nessun permesso
--    diretto. L'unico accesso è tramite le funzioni qui sotto
--    (security definer, cioè eseguite con i diritti del
--    proprietario della funzione dopo il controllo del ruolo).
-- ------------------------------------------------------------
alter table public.orders enable row level security;
revoke all on table public.orders from public, anon, authenticated;

-- ------------------------------------------------------------
-- 3. Tabella profiles: ognuno legge solo il proprio ruolo.
--    Nessuna scrittura da API (niente insert/update/delete).
-- ------------------------------------------------------------
alter table public.profiles enable row level security;
revoke all on table public.profiles from public, anon, authenticated;
grant select on table public.profiles to authenticated;

create policy "profiles: leggo solo il mio ruolo"
  on public.profiles for select
  to authenticated
  using (id = auth.uid());

-- ------------------------------------------------------------
-- 4. Tabella menu_items: lettura per tutti (è il menù pubblico,
--    comprese le voci non disponibili, che la pagina clienti
--    mostra come "Non disponibile"), scrittura solo owner.
-- ------------------------------------------------------------
alter table public.menu_items enable row level security;
revoke all on table public.menu_items from public, anon, authenticated;
grant select on table public.menu_items to anon, authenticated;
grant insert, update, delete on table public.menu_items to authenticated;

-- Se id è una colonna serial, serve anche la sua sequenza per
-- inserire nuove voci (con identity non serve, ma non guasta).
do $$
declare seq text := pg_get_serial_sequence('public.menu_items', 'id');
begin
  if seq is not null then
    execute format('grant usage, select on sequence %s to authenticated', seq);
  end if;
end $$;

create policy "menu_items: lettura pubblica"
  on public.menu_items for select
  to anon, authenticated
  using (true);

create policy "menu_items: inserimento solo proprietario"
  on public.menu_items for insert
  to authenticated
  with check (exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'owner'
  ));

create policy "menu_items: modifica solo proprietario"
  on public.menu_items for update
  to authenticated
  using (exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'owner'
  ))
  with check (exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'owner'
  ));

create policy "menu_items: eliminazione solo proprietario"
  on public.menu_items for delete
  to authenticated
  using (exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'owner'
  ));

-- ------------------------------------------------------------
-- 5. Foto su Storage (bucket pubblico menu-images): l'URL
--    pubblico resta leggibile da tutti, ma elencare, caricare,
--    rinominare (move = select + update) ed eliminare file è
--    riservato al proprietario. Niente policy SELECT pubblica:
--    farebbe ricomparire l'avviso "Clients can list all files".
-- ------------------------------------------------------------
create policy "menu-images: elenco solo proprietario"
  on storage.objects for select
  to authenticated
  using (
    bucket_id = 'menu-images'
    and exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role = 'owner'
    )
  );

create policy "menu-images: caricamento solo proprietario"
  on storage.objects for insert
  to authenticated
  with check (
    bucket_id = 'menu-images'
    and exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role = 'owner'
    )
  );

create policy "menu-images: modifica solo proprietario"
  on storage.objects for update
  to authenticated
  using (
    bucket_id = 'menu-images'
    and exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role = 'owner'
    )
  )
  with check (
    bucket_id = 'menu-images'
    and exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role = 'owner'
    )
  );

create policy "menu-images: eliminazione solo proprietario"
  on storage.objects for delete
  to authenticated
  using (
    bucket_id = 'menu-images'
    and exists (
      select 1 from public.profiles p
      where p.id = auth.uid() and p.role = 'owner'
    )
  );

-- ------------------------------------------------------------
-- 6. create_order: unico modo per i clienti di creare un ordine.
--    Stessa firma di prima (la vecchia index.html continua a
--    funzionare). Il database non si fida del client:
--      - tipo, tavolo, nome, orari e lunghezze sono validati;
--      - ogni voce deve esistere ed essere disponibile ADESSO
--        (se il manager la rende non disponibile mentre il
--        cliente ordina, l'ordine viene rifiutato con
--        ITEM_UNAVAILABLE:<nome>);
--      - nome, categoria e prezzo salvati sono quelli veri del
--        menù e il totale è ricalcolato qui: se differisce da
--        quello visto dal cliente, rifiuto con PRICE_CHANGED
--        invece di registrare un totale diverso.
-- ------------------------------------------------------------
create or replace function public.create_order(
  p_type text,
  p_table_number int,
  p_name text,
  p_phone text,
  p_pickup_time text,
  p_items jsonb,
  p_total numeric,
  p_notes text
) returns bigint
language plpgsql
security definer
set search_path = ''
as $$
declare
  elem jsonb;
  menu_row public.menu_items%rowtype;
  qty numeric;
  snapshot jsonb := '[]'::jsonb;
  computed_total numeric := 0;
  new_id bigint;
  clean_name text := nullif(btrim(coalesce(p_name, '')), '');
  clean_phone text := nullif(btrim(coalesce(p_phone, '')), '');
  clean_notes text := nullif(btrim(coalesce(p_notes, '')), '');
begin
  if p_type not in ('table', 'takeaway') then
    raise exception 'INVALID_ORDER_TYPE';
  end if;
  if p_type = 'table' then
    if p_table_number is null or p_table_number < 1 or p_table_number > 9999 then
      raise exception 'INVALID_TABLE_NUMBER';
    end if;
  else
    if clean_name is null then
      raise exception 'NAME_REQUIRED';
    end if;
    if p_pickup_time is null
       or p_pickup_time !~ '^([01][0-9]|2[0-3]):[0-5][0-9]$' then
      raise exception 'INVALID_PICKUP_TIME';
    end if;
  end if;
  if length(coalesce(clean_name, '')) > 100
     or length(coalesce(clean_phone, '')) > 30
     or length(coalesce(clean_notes, '')) > 500 then
    raise exception 'FIELD_TOO_LONG';
  end if;
  if p_items is null or jsonb_typeof(p_items) <> 'array'
     or jsonb_array_length(p_items) < 1
     or jsonb_array_length(p_items) > 100 then
    raise exception 'INVALID_ITEMS';
  end if;

  for elem in select * from jsonb_array_elements(p_items) loop
    qty := nullif(elem ->> 'quantity', '')::numeric;
    if qty is null or qty <> trunc(qty) or qty < 1 or qty > 99 then
      raise exception 'INVALID_QUANTITY';
    end if;

    -- Voce dal menù vero: per id numerico, oppure per nome se
    -- arriva dal menù di riserva incorporato nella pagina.
    if coalesce(elem ->> 'id', '') ~ '^[0-9]+$' then
      select * into menu_row
      from public.menu_items
      where id = (elem ->> 'id')::bigint
      for share;
    else
      select * into menu_row
      from public.menu_items
      where lower(name) = lower(coalesce(elem ->> 'name', ''))
      order by id
      limit 1
      for share;
    end if;

    if not found or not coalesce(menu_row.available, false) then
      raise exception 'ITEM_UNAVAILABLE:%',
        coalesce(menu_row.name, elem ->> 'name', '');
    end if;

    computed_total := computed_total + menu_row.price * qty;
    snapshot := snapshot || jsonb_build_object(
      'id', menu_row.id,
      'name', menu_row.name,
      'category', menu_row.category,
      'quantity', qty::int,
      'unit_price', menu_row.price,
      'subtotal', round(menu_row.price * qty, 2)
    );
  end loop;

  computed_total := round(computed_total, 2);
  if p_total is null or abs(p_total - computed_total) > 0.01 then
    raise exception 'PRICE_CHANGED';
  end if;

  insert into public.orders
    (type, table_number, name, phone, pickup_time, items, total, notes, status)
  values (
    p_type,
    case when p_type = 'table' then p_table_number else null end,
    clean_name,
    case when p_type = 'takeaway' then clean_phone else null end,
    case when p_type = 'takeaway' then p_pickup_time else null end,
    snapshot,
    computed_total,
    clean_notes,
    'new'
  )
  returning id into new_id;

  return new_id;
end;
$$;

revoke all on function public.create_order(text, int, text, text, text, jsonb, numeric, text)
  from public;
grant execute on function public.create_order(text, int, text, text, text, jsonb, numeric, text)
  to anon, authenticated;

-- ------------------------------------------------------------
-- 7. get_orders_staff: ordini per la coda (dipendente e
--    proprietario). Niente colonna total e niente prezzi dentro
--    items: dai dati restituiti il totale non si può ricavare.
-- ------------------------------------------------------------
create or replace function public.get_orders_staff()
returns table (
  id bigint,
  type text,
  table_number int,
  name text,
  phone text,
  pickup_time text,
  items jsonb,
  notes text,
  created_at timestamptz,
  accepted_at timestamptz,
  prepared_at timestamptz,
  delivered_at timestamptz,
  completed_at timestamptz,
  status text
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role in ('employee', 'owner')
  ) then
    raise exception 'Accesso riservato ai dipendenti'
      using errcode = '42501';
  end if;

  return query
  select
    o.id::bigint,
    o.type::text,
    o.table_number::int,
    o.name::text,
    o.phone::text,
    o.pickup_time::text,
    coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', elem -> 'id',
        'name', elem ->> 'name',
        'category', elem ->> 'category',
        'quantity', coalesce(elem -> 'quantity', elem -> 'qty')
      ))
      from jsonb_array_elements(
        case when jsonb_typeof(o.items) = 'array'
             then o.items else '[]'::jsonb end
      ) as elem
    ), '[]'::jsonb),
    o.notes::text,
    o.created_at::timestamptz,
    o.accepted_at::timestamptz,
    o.prepared_at::timestamptz,
    o.delivered_at::timestamptz,
    o.completed_at::timestamptz,
    o.status::text
  from public.orders o
  order by o.created_at desc;
end;
$$;

revoke all on function public.get_orders_staff() from public, anon;
grant execute on function public.get_orders_staff() to authenticated;

-- ------------------------------------------------------------
-- 8. update_order_status: cambio di stato dalla coda. Solo
--    dipendente/proprietario, solo stati validi, timestamp
--    registrati dal database (tornando indietro, quelli degli
--    stati successivi vengono azzerati). Restituisce la riga
--    aggiornata, sempre senza totale e senza prezzi.
-- ------------------------------------------------------------
create or replace function public.update_order_status(
  p_id bigint,
  p_status text
)
returns table (
  id bigint,
  type text,
  table_number int,
  name text,
  phone text,
  pickup_time text,
  items jsonb,
  notes text,
  created_at timestamptz,
  accepted_at timestamptz,
  prepared_at timestamptz,
  delivered_at timestamptz,
  completed_at timestamptz,
  status text
)
language plpgsql
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role in ('employee', 'owner')
  ) then
    raise exception 'Accesso riservato ai dipendenti'
      using errcode = '42501';
  end if;
  if p_status not in ('new', 'preparing', 'ready', 'delivered', 'completed', 'cancelled') then
    raise exception 'INVALID_STATUS';
  end if;
  if p_status='completed' and not exists(select 1 from public.orders oo where oo.id=p_id and oo.status='delivered') then raise exception 'INVALID_TRANSITION'; end if;
  if false then
    raise exception 'INVALID_STATUS';
  end if;

  update public.orders o
  set status = p_status,
      accepted_at = case
        when p_status = 'new' then null
        when p_status = 'preparing' then now()
        when p_status in ('ready', 'delivered', 'completed')
          then coalesce(o.accepted_at, now())
        else o.accepted_at
      end,
      prepared_at = case
        when p_status in ('new', 'preparing') then null
        when p_status = 'ready' then now()
        when p_status in ('delivered','completed') then coalesce(o.prepared_at, now())
        else o.prepared_at
      end,
      delivered_at = case
        when p_status in ('new', 'preparing', 'ready') then null
        when p_status = 'delivered' then now()
        else o.delivered_at
      end,
      completed_at = case when p_status='completed' then now() when p_status in ('new','preparing','ready','delivered') then null else o.completed_at end
  where o.id = p_id;

  if not found then
    raise exception 'ORDER_NOT_FOUND';
  end if;

  return query
  select
    o.id::bigint,
    o.type::text,
    o.table_number::int,
    o.name::text,
    o.phone::text,
    o.pickup_time::text,
    coalesce((
      select jsonb_agg(jsonb_build_object(
        'id', elem -> 'id',
        'name', elem ->> 'name',
        'category', elem ->> 'category',
        'quantity', coalesce(elem -> 'quantity', elem -> 'qty')
      ))
      from jsonb_array_elements(
        case when jsonb_typeof(o.items) = 'array'
             then o.items else '[]'::jsonb end
      ) as elem
    ), '[]'::jsonb),
    o.notes::text,
    o.created_at::timestamptz,
    o.accepted_at::timestamptz,
    o.prepared_at::timestamptz,
    o.delivered_at::timestamptz,
    o.completed_at::timestamptz,
    o.status::text
  from public.orders o
  where o.id = p_id;
end;
$$;

revoke all on function public.update_order_status(bigint, text)
  from public, anon;
grant execute on function public.update_order_status(bigint, text)
  to authenticated;

-- ------------------------------------------------------------
-- 9. get_orders_owner: ordini completi, CON totale, per il
--    report vendite. Solo proprietario: il controllo è qui nel
--    database, non nella pagina manage.
-- ------------------------------------------------------------
create or replace function public.get_orders_owner()
returns table (
  id bigint,
  type text,
  table_number int,
  name text,
  phone text,
  pickup_time text,
  items jsonb,
  total numeric,
  notes text,
  created_at timestamptz,
  accepted_at timestamptz,
  prepared_at timestamptz,
  delivered_at timestamptz,
  completed_at timestamptz,
  status text
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if not exists (
    select 1 from public.profiles p
    where p.id = auth.uid() and p.role = 'owner'
  ) then
    raise exception 'Accesso riservato al proprietario'
      using errcode = '42501';
  end if;

  return query
  select
    o.id::bigint,
    o.type::text,
    o.table_number::int,
    o.name::text,
    o.phone::text,
    o.pickup_time::text,
    o.items::jsonb,
    o.total::numeric,
    o.notes::text,
    o.created_at::timestamptz,
    o.accepted_at::timestamptz,
    o.prepared_at::timestamptz,
    o.delivered_at::timestamptz,
    o.completed_at::timestamptz,
    o.status::text
  from public.orders o
  order by o.created_at desc;
end;
$$;

revoke all on function public.get_orders_owner() from public, anon;
grant execute on function public.get_orders_owner() to authenticated;

-- Coda pagamenti: solo ordini delivered, FIFO, con totale e prezzi.
create or replace function public.get_payment_queue()
returns table (id bigint,type text,table_number int,name text,phone text,pickup_time text,items jsonb,total numeric,notes text,created_at timestamptz,accepted_at timestamptz,prepared_at timestamptz,delivered_at timestamptz,completed_at timestamptz,status text)
language plpgsql stable security definer set search_path='' as $$
begin
 if not exists(select 1 from public.profiles p where p.id=auth.uid() and p.role in ('employee','owner')) then raise exception 'Accesso riservato ai dipendenti' using errcode='42501'; end if;
 return query select o.id::bigint,o.type::text,o.table_number::int,o.name::text,o.phone::text,o.pickup_time::text,o.items::jsonb,o.total::numeric,o.notes::text,o.created_at,o.accepted_at,o.prepared_at,o.delivered_at,o.completed_at,o.status::text
 from public.orders o where o.status='delivered' order by coalesce(o.delivered_at,o.created_at) asc,o.id asc;
end $$;
revoke all on function public.get_payment_queue() from public,anon;
grant execute on function public.get_payment_queue() to authenticated;

commit;

-- ============================================================
-- Verifiche facoltative (eseguile una alla volta, se vuoi):
--
-- 1) Policy presenti sulle tre tabelle e sul bucket foto:
--    select schemaname, tablename, policyname, cmd, roles
--    from pg_policies
--    where (schemaname = 'public'
--           and tablename in ('orders', 'menu_items', 'profiles'))
--       or (schemaname = 'storage' and tablename = 'objects')
--    order by schemaname, tablename, policyname;
--    Su orders NON deve comparire nessuna policy. Su
--    storage.objects, oltre a quelle "menu-images: ... solo
--    proprietario", non devono restare policy che diano ad
--    authenticated accesso a tutti i bucket: se ce ne sono,
--    vanno tolte o ristrette.
--
-- 2) Ruoli assegnati:
--    select u.email, p.role
--    from auth.users u
--    left join public.profiles p on p.id = u.id
--    order by u.email;
-- ============================================================
