-- Head Count System: run once in Supabase > SQL Editor

create table profiles(
  id uuid primary key references auth.users on delete cascade,
  full_name text, email text, phone text,
  role_id int not null default 16 check (role_id between 1 and 16),
  status text not null default 'pending' check (status in ('pending','accepted','declined')),
  email_verified boolean not null default false,
  rights jsonb not null default '{}', decided_by uuid, decided_at timestamptz);

create table audit_log(
  id bigserial primary key, at timestamptz not null default now(),
  user_id uuid, officer_name text, phone text, action text not null, details text);

create table teachers(
  tc text primary key default 'T'||upper(substr(md5(random()::text),1,6)),
  owner uuid not null unique references profiles,
  nrc text, tsn text, data jsonb not null default '{}', docs text[] not null default '{}',
  updated_at timestamptz default now());

create table deployments(
  id bigserial primary key, tc text not null references teachers,
  school text not null, date date not null, status text not null default 'deployed',
  reported date, by_name text, by_phone text, created_at timestamptz default now());

-- Role of the signed-in user, only if approved (null otherwise)
create function my_role() returns int language sql stable security definer set search_path=public as
$$ select role_id from profiles where id=auth.uid() and status='accepted' $$;

-- Internal audit writer (not callable from the browser)
create function log_audit(uid uuid, act text, det text default null) returns void
language sql security definer set search_path=public as
$$ insert into audit_log(user_id,officer_name,phone,action,details)
   select uid,full_name,phone,act,det from profiles where id=uid $$;
revoke all on function log_audit(uuid,text,text) from public, anon, authenticated;

-- New signup -> profile (role can never be below 3, so nobody self-registers as Superuser)
create function on_signup() returns trigger language plpgsql security definer set search_path=public as $$
begin
  insert into profiles(id,full_name,email,phone,role_id) values(new.id,
    new.raw_user_meta_data->>'full_name', new.email, new.raw_user_meta_data->>'phone',
    least(greatest(coalesce((new.raw_user_meta_data->>'role_id')::int,16),3),16));
  perform log_audit(new.id,'Registered'); return new;
end $$;
create trigger t_signup after insert on auth.users for each row execute function on_signup();

create function on_confirm() returns trigger language plpgsql security definer set search_path=public as $$
begin
  update profiles set email_verified=true where id=new.id;
  perform log_audit(new.id,'Email confirmed'); return new;
end $$;
create trigger t_confirm after update of email_confirmed_at on auth.users for each row
  when (old.email_confirmed_at is null and new.email_confirmed_at is not null) execute function on_confirm();

-- Row Level Security: browsers can only READ what these policies allow; all writes go through the functions below
alter table profiles enable row level security;
alter table audit_log enable row level security;
alter table teachers enable row level security;
alter table deployments enable row level security;

create policy p_sel on profiles for select using (id=auth.uid() or my_role()=2);
create policy a_sel on audit_log for select using (my_role() in (1,2) or user_id=auth.uid());
create policy t_sel on teachers for select using (my_role() is not null and (owner=auth.uid() or my_role()<=10));
create policy d_sel on deployments for select using (my_role() is not null and
  (my_role()<=10 or tc in (select tc from teachers where owner=auth.uid())));

-- Allowed self-logged events only
create function log_event(act text) returns void language plpgsql security definer set search_path=public as $$
begin
  if act in ('Login','Logout','Password changed') and my_role() is not null then
    perform log_audit(auth.uid(),act);
  end if;
end $$;

create function decide_user(p_user uuid, p_status text, p_rights jsonb default '{}') returns void
language plpgsql security definer set search_path=public as $$
begin
  if coalesce(my_role(),0)<>2 then raise exception 'Superuser only'; end if;
  if p_status not in ('accepted','declined') then raise exception 'Invalid status'; end if;
  update profiles set status=p_status,decided_by=auth.uid(),decided_at=now(),rights=p_rights
    where id=p_user and role_id>2;
  perform log_audit(auth.uid(),'Superuser '||p_status,p_user::text);
end $$;

create function save_teacher(p jsonb, p_docs text[]) returns jsonb language plpgsql security definer set search_path=public as $$
declare t teachers; d boolean;
begin
  if my_role() is null then raise exception 'Account not approved'; end if;
  insert into teachers(owner,nrc,tsn,data,docs)
    values(auth.uid(),nullif(p->>'nrc',''),nullif(p->>'tsn',''),p,p_docs)
  on conflict (owner) do update
    set nrc=excluded.nrc,tsn=excluded.tsn,data=excluded.data,docs=excluded.docs,updated_at=now()
  returning * into t;
  select exists(select 1 from teachers x where x.tc<>t.tc and
    ((t.nrc is not null and x.nrc=t.nrc) or (t.tsn is not null and x.tsn=t.tsn))) into d;
  perform log_audit(auth.uid(),'Profile saved',t.tc);
  return jsonb_build_object('tc',t.tc,'dup',d);
end $$;

create function deploy_teacher(p_tc text, p_school text, p_date date) returns void
language plpgsql security definer set search_path=public as $$
declare me profiles;
begin
  select * into me from profiles where id=auth.uid() and status='accepted';
  if me.id is null or not (me.role_id in (1,2) or me.role_id between 4 and 9) then
    raise exception 'Not permitted'; end if;
  if exists(select 1 from deployments where tc=p_tc and status<>'cancelled') then
    raise exception 'Blocked: teacher already has an open deployment.'; end if;
  insert into deployments(tc,school,date,by_name,by_phone) values(p_tc,p_school,p_date,me.full_name,me.phone);
  perform log_audit(auth.uid(),'Deployed',p_tc||' → '||p_school);
end $$;

create function receive_teacher(p_tc text, p_reported date) returns void
language plpgsql security definer set search_path=public as $$
declare t teachers;
begin
  if coalesce(my_role(),0) not in (10,11) then raise exception 'Not permitted'; end if;
  select * into t from teachers where tc=p_tc;
  if t.tc is null or cardinality(t.docs)<12
     or (select count(*) from jsonb_each_text(t.data) where value<>'')<10 then
    raise exception 'Teacher profile is incomplete'; end if;
  update deployments set status='received',reported=p_reported where tc=p_tc and status='deployed';
  if not found then raise exception 'No pending deployment'; end if;
  perform log_audit(auth.uid(),'Receipt confirmed',p_tc);
end $$;

-- FIRST SUPERUSER: register in the app, confirm the email code, then run this once:
-- update profiles set role_id=2, status='accepted' where email='you@example.com';
