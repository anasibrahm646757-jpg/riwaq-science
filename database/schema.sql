-- Riwaq Science: schema for GitHub Pages + Supabase
-- Run once in the Supabase SQL Editor. Do not add API secrets or passwords here.

create table if not exists public.rw_teacher_allowlist (
  user_id uuid primary key references auth.users(id) on delete cascade,
  added_at timestamptz not null default now()
);

create table if not exists public.rw_exams (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(title) between 2 and 100),
  topic text not null default 'Science · Grade 4' check (char_length(topic) <= 100),
  description text not null default '' check (char_length(description) <= 220),
  duration_minutes integer not null default 10 check (duration_minutes between 1 and 90),
  is_published boolean not null default false,
  created_at timestamptz not null default now()
);

create table if not exists public.rw_questions (
  id uuid primary key default gen_random_uuid(),
  exam_id uuid not null references public.rw_exams(id) on delete cascade,
  position integer not null check (position > 0),
  prompt text not null check (char_length(prompt) between 1 and 1200),
  options jsonb not null check (jsonb_typeof(options) = 'array' and jsonb_array_length(options) between 2 and 6),
  answer_index integer not null check (answer_index >= 0),
  explanation text not null default '' check (char_length(explanation) <= 1200),
  unique (exam_id, position)
);

create table if not exists public.rw_attempts (
  id uuid primary key default gen_random_uuid(),
  exam_id uuid not null references public.rw_exams(id) on delete cascade,
  student_user_id uuid not null,
  student_name text not null check (char_length(student_name) between 1 and 40),
  answers jsonb not null check (jsonb_typeof(answers) = 'array'),
  score integer not null check (score >= 0),
  total integer not null check (total > 0 and score <= total),
  submitted_at timestamptz not null default now()
);

create index if not exists rw_questions_exam_order_idx on public.rw_questions(exam_id, position);
create index if not exists rw_attempts_submitted_idx on public.rw_attempts(submitted_at desc);
create index if not exists rw_attempts_exam_idx on public.rw_attempts(exam_id);

create or replace function public.rw_is_teacher()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (select 1 from public.rw_teacher_allowlist a where a.user_id = auth.uid());
$$;

-- Public-facing views deliberately omit answer_index and explanations.
create or replace view public.rw_public_exams with (security_invoker = true, security_barrier = true) as
select e.id, e.title, e.topic, e.description, e.duration_minutes,
       count(q.id)::integer as question_count, e.created_at
from public.rw_exams e
join public.rw_questions q on q.exam_id = e.id
where e.is_published = true
group by e.id;

create or replace view public.rw_student_questions with (security_invoker = true, security_barrier = true) as
select q.id, q.exam_id, q.position, q.prompt, q.options
from public.rw_questions q
join public.rw_exams e on e.id = q.exam_id
where e.is_published = true;

create or replace function public.rw_submit_exam(
  p_exam_id uuid,
  p_student_name text,
  p_answers jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_name text := btrim(coalesce(p_student_name, ''));
  v_total integer;
  v_score integer := 0;
  v_index integer;
  v_selected integer;
  v_correct integer;
  v_option_count integer;
  v_exam_title text;
  v_attempt_id uuid;
begin
  if v_user_id is null then raise exception 'A student session is required.'; end if;
  if char_length(v_name) < 1 or char_length(v_name) > 40 then raise exception 'Student name must be 1 to 40 characters.'; end if;
  if jsonb_typeof(p_answers) <> 'array' then raise exception 'Answers must be an array.'; end if;

  select e.title, count(q.id)::integer into v_exam_title, v_total
  from public.rw_exams e join public.rw_questions q on q.exam_id = e.id
  where e.id = p_exam_id and e.is_published = true
  group by e.id, e.title;
  if v_total is null or v_total = 0 then raise exception 'This exam is not available.'; end if;
  if jsonb_array_length(p_answers) <> v_total then raise exception 'Answer count does not match the exam.'; end if;

  for v_index in 0..(v_total - 1) loop
    v_selected := nullif(p_answers ->> v_index, 'null')::integer;
    select q.answer_index, jsonb_array_length(q.options) into v_correct, v_option_count
    from public.rw_questions q where q.exam_id = p_exam_id and q.position = v_index + 1;
    if v_correct is null then raise exception 'Exam question data is incomplete.'; end if;
    if v_selected is not null then
      if v_selected < 0 or v_selected >= v_option_count then raise exception 'Answer is outside the allowed options.'; end if;
      if v_selected = v_correct then v_score := v_score + 1; end if;
    end if;
  end loop;

  insert into public.rw_attempts(exam_id, student_user_id, student_name, answers, score, total)
  values (p_exam_id, v_user_id, v_name, p_answers, v_score, v_total)
  returning id into v_attempt_id;
  return jsonb_build_object('attempt_id', v_attempt_id, 'title', v_exam_title, 'score', v_score, 'total', v_total);
end;
$$;

-- Atomic teacher save: edits never leave a published exam half-written.
create or replace function public.rw_save_exam(p_exam_id uuid, p_exam_data jsonb)
returns uuid
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
  v_exam_id uuid;
  v_question jsonb;
  v_position integer := 0;
  v_options jsonb;
  v_answer_index integer;
  v_duration integer;
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  if jsonb_typeof(p_exam_data->'questions') <> 'array' or jsonb_array_length(p_exam_data->'questions') < 1 then
    raise exception 'At least one question is required.';
  end if;
  v_duration := coalesce((p_exam_data->>'duration_minutes')::integer, 10);
  if v_duration < 1 or v_duration > 90 then raise exception 'Duration must be between 1 and 90 minutes.'; end if;

  if p_exam_id is null then
    insert into public.rw_exams(title, topic, description, duration_minutes, is_published)
    values (btrim(p_exam_data->>'title'), coalesce(nullif(btrim(p_exam_data->>'topic'), ''), 'Science · Grade 4'),
            coalesce(p_exam_data->>'description', ''), v_duration, coalesce((p_exam_data->>'is_published')::boolean, false))
    returning id into v_exam_id;
  else
    update public.rw_exams set
      title = btrim(p_exam_data->>'title'),
      topic = coalesce(nullif(btrim(p_exam_data->>'topic'), ''), 'Science · Grade 4'),
      description = coalesce(p_exam_data->>'description', ''),
      duration_minutes = v_duration,
      is_published = coalesce((p_exam_data->>'is_published')::boolean, false)
    where id = p_exam_id returning id into v_exam_id;
    if v_exam_id is null then raise exception 'Exam not found.'; end if;
    delete from public.rw_questions where exam_id = v_exam_id;
  end if;

  for v_question in select value from jsonb_array_elements(p_exam_data->'questions') loop
    v_position := v_position + 1;
    v_options := v_question->'options';
    v_answer_index := (v_question->>'answerIndex')::integer;
    if jsonb_typeof(v_options) <> 'array' or jsonb_array_length(v_options) < 2 or jsonb_array_length(v_options) > 6 then
      raise exception 'Each question needs between 2 and 6 options.';
    end if;
    if v_answer_index < 0 or v_answer_index >= jsonb_array_length(v_options) then
      raise exception 'Correct answer index is outside the options.';
    end if;
    insert into public.rw_questions(exam_id, position, prompt, options, answer_index, explanation)
    values (v_exam_id, v_position, btrim(v_question->>'prompt'), v_options, v_answer_index, coalesce(v_question->>'explanation', ''));
  end loop;
  return v_exam_id;
end;
$$;

alter table public.rw_teacher_allowlist enable row level security;
alter table public.rw_exams enable row level security;
alter table public.rw_questions enable row level security;
alter table public.rw_attempts enable row level security;

drop policy if exists rw_public_read_published_exams on public.rw_exams;
drop policy if exists rw_public_read_published_questions on public.rw_questions;

-- Students read only curated views that omit answer keys.
revoke all on public.rw_teacher_allowlist, public.rw_exams, public.rw_questions, public.rw_attempts from anon;

drop policy if exists rw_teacher_select_exams on public.rw_exams;
create policy rw_teacher_select_exams on public.rw_exams for select to authenticated using (public.rw_is_teacher());
drop policy if exists rw_teacher_insert_exams on public.rw_exams;
create policy rw_teacher_insert_exams on public.rw_exams for insert to authenticated with check (public.rw_is_teacher());
drop policy if exists rw_teacher_update_exams on public.rw_exams;
create policy rw_teacher_update_exams on public.rw_exams for update to authenticated using (public.rw_is_teacher()) with check (public.rw_is_teacher());
drop policy if exists rw_teacher_delete_exams on public.rw_exams;
create policy rw_teacher_delete_exams on public.rw_exams for delete to authenticated using (public.rw_is_teacher());

drop policy if exists rw_teacher_manage_questions on public.rw_questions;
create policy rw_teacher_manage_questions on public.rw_questions for all to authenticated using (public.rw_is_teacher()) with check (public.rw_is_teacher());
drop policy if exists rw_teacher_read_attempts on public.rw_attempts;
create policy rw_teacher_read_attempts on public.rw_attempts for select to authenticated using (public.rw_is_teacher());

revoke all on public.rw_teacher_allowlist from anon, authenticated;
revoke all on public.rw_exams from anon, authenticated;
revoke all on public.rw_questions from anon, authenticated;
revoke all on public.rw_attempts from anon, authenticated;
grant select, insert, update, delete on public.rw_exams to authenticated;
grant select, insert, update, delete on public.rw_questions to authenticated;
grant select on public.rw_attempts to authenticated;
grant select on public.rw_public_exams, public.rw_student_questions to anon, authenticated;

revoke all on function public.rw_is_teacher() from public;
grant execute on function public.rw_is_teacher() to authenticated;
revoke all on function public.rw_is_teacher() from anon;
revoke all on function public.rw_submit_exam(uuid, text, jsonb) from public;
grant execute on function public.rw_submit_exam(uuid, text, jsonb) to authenticated;
revoke all on function public.rw_submit_exam(uuid, text, jsonb) from anon;
revoke all on function public.rw_save_exam(uuid, jsonb) from public;
grant execute on function public.rw_save_exam(uuid, jsonb) to authenticated;
revoke all on function public.rw_save_exam(uuid, jsonb) from anon;



-- Grade selection support (grades 1–6).
alter table public.rw_exams add column if not exists grade smallint not null default 4 check (grade between 1 and 6);
alter table public.rw_attempts add column if not exists student_grade smallint not null default 4 check (student_grade between 1 and 6);

create or replace view public.rw_public_exams with (security_invoker = true, security_barrier = true) as
select e.id, e.title, e.topic, e.description, e.duration_minutes,
       count(q.id)::integer as question_count, e.created_at, e.grade
from public.rw_exams e
join public.rw_questions q on q.exam_id = e.id
where e.is_published = true
group by e.id;

drop function if exists public.rw_submit_exam(uuid,text,jsonb);
create function public.rw_submit_exam(
  p_exam_id uuid, p_student_name text, p_student_grade smallint, p_answers jsonb
)
returns jsonb language plpgsql security definer
set search_path = public, pg_temp
as $$
declare
  v_user_id uuid := auth.uid();
  v_name text := btrim(coalesce(p_student_name, ''));
  v_total integer; v_score integer := 0; v_index integer;
  v_selected integer; v_correct integer; v_option_count integer;
  v_exam_title text; v_exam_grade smallint; v_attempt_id uuid;
begin
  if v_user_id is null then raise exception 'A student session is required.'; end if;
  if char_length(v_name) < 1 or char_length(v_name) > 40 then raise exception 'Student name must be 1 to 40 characters.'; end if;
  if p_student_grade < 1 or p_student_grade > 6 then raise exception 'Invalid student grade.'; end if;
  if jsonb_typeof(p_answers) <> 'array' then raise exception 'Answers must be an array.'; end if;
  select e.title, count(q.id)::integer, e.grade into v_exam_title, v_total, v_exam_grade
  from public.rw_exams e join public.rw_questions q on q.exam_id=e.id
  where e.id=p_exam_id and e.is_published=true group by e.id,e.title,e.grade;
  if v_total is null or v_total=0 then raise exception 'This exam is not available.'; end if;
  if v_exam_grade<>p_student_grade then raise exception 'This exam is not assigned to your grade.'; end if;
  if jsonb_array_length(p_answers)<>v_total then raise exception 'Answer count does not match the exam.'; end if;
  for v_index in 0..(v_total-1) loop
    v_selected:=nullif(p_answers->>v_index,'null')::integer;
    select q.answer_index,jsonb_array_length(q.options) into v_correct,v_option_count
    from public.rw_questions q where q.exam_id=p_exam_id and q.position=v_index+1;
    if v_correct is null then raise exception 'Exam question data is incomplete.'; end if;
    if v_selected is not null then
      if v_selected<0 or v_selected>=v_option_count then raise exception 'Answer is outside the allowed options.'; end if;
      if v_selected=v_correct then v_score:=v_score+1; end if;
    end if;
  end loop;
  insert into public.rw_attempts(exam_id,student_user_id,student_name,student_grade,answers,score,total)
  values(p_exam_id,v_user_id,v_name,p_student_grade,p_answers,v_score,v_total) returning id into v_attempt_id;
  return jsonb_build_object('attempt_id',v_attempt_id,'title',v_exam_title,'score',v_score,'total',v_total,'grade',v_exam_grade);
end;
$$;
revoke all on function public.rw_submit_exam(uuid,text,smallint,jsonb) from public, anon;
grant execute on function public.rw_submit_exam(uuid,text,smallint,jsonb) to authenticated;

create or replace function public.rw_save_exam(p_exam_id uuid, p_exam_data jsonb)
returns uuid language plpgsql security definer
set search_path = public, pg_temp
as $$
declare
  v_exam_id uuid; v_question jsonb; v_position integer:=0;
  v_options jsonb; v_answer_index integer; v_duration integer; v_grade smallint;
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  if jsonb_typeof(p_exam_data->'questions')<>'array' or jsonb_array_length(p_exam_data->'questions')<1 then
    raise exception 'At least one question is required.';
  end if;
  v_duration:=coalesce((p_exam_data->>'duration_minutes')::integer,10);
  v_grade:=coalesce((p_exam_data->>'grade')::smallint,4);
  if v_duration<1 or v_duration>90 then raise exception 'Duration must be between 1 and 90 minutes.'; end if;
  if v_grade<1 or v_grade>6 then raise exception 'Grade must be between 1 and 6.'; end if;
  if p_exam_id is null then
    insert into public.rw_exams(title,topic,description,duration_minutes,grade,is_published)
    values(btrim(p_exam_data->>'title'),coalesce(nullif(btrim(p_exam_data->>'topic'),''),'Science · Grade 4'),
      coalesce(p_exam_data->>'description',''),v_duration,v_grade,coalesce((p_exam_data->>'is_published')::boolean,false))
    returning id into v_exam_id;
  else
    update public.rw_exams set title=btrim(p_exam_data->>'title'),
      topic=coalesce(nullif(btrim(p_exam_data->>'topic'),''),'Science · Grade 4'),
      description=coalesce(p_exam_data->>'description',''),duration_minutes=v_duration,
      grade=v_grade,is_published=coalesce((p_exam_data->>'is_published')::boolean,false)
    where id=p_exam_id returning id into v_exam_id;
    if v_exam_id is null then raise exception 'Exam not found.'; end if;
    delete from public.rw_questions where exam_id=v_exam_id;
  end if;
  for v_question in select value from jsonb_array_elements(p_exam_data->'questions') loop
    v_position:=v_position+1; v_options:=v_question->'options';
    v_answer_index:=(v_question->>'answerIndex')::integer;
    if jsonb_typeof(v_options)<>'array' or jsonb_array_length(v_options)<2 or jsonb_array_length(v_options)>6 then
      raise exception 'Each question needs between 2 and 6 options.';
    end if;
    if v_answer_index<0 or v_answer_index>=jsonb_array_length(v_options) then
      raise exception 'Correct answer index is outside the options.';
    end if;
    insert into public.rw_questions(exam_id,position,prompt,options,answer_index,explanation)
    values(v_exam_id,v_position,btrim(v_question->>'prompt'),v_options,v_answer_index,coalesce(v_question->>'explanation',''));
  end loop;
  return v_exam_id;
end;
$$;
revoke all on function public.rw_save_exam(uuid,jsonb) from public, anon;
grant execute on function public.rw_save_exam(uuid,jsonb) to authenticated;



-- Student reads are column-limited and restricted to published exams.
drop policy if exists rw_public_read_published_exams on public.rw_exams;
create policy rw_public_read_published_exams on public.rw_exams
  for select to anon, authenticated using (is_published = true);
drop policy if exists rw_public_read_published_questions on public.rw_questions;
create policy rw_public_read_published_questions on public.rw_questions
  for select to anon, authenticated using (
    exists (select 1 from public.rw_exams e where e.id = rw_questions.exam_id and e.is_published = true)
  );

revoke all on public.rw_teacher_allowlist, public.rw_exams, public.rw_questions, public.rw_attempts from anon, authenticated;
grant select (id, title, topic, description, duration_minutes, is_published, created_at, grade)
  on public.rw_exams to anon, authenticated;
grant select (id, exam_id, position, prompt, options)
  on public.rw_questions to anon, authenticated;
grant select on public.rw_public_exams, public.rw_student_questions to anon, authenticated;

-- Teacher-only RPCs. Every function checks the allowlist before accessing private data.
create or replace function public.rw_teacher_list_exams()
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
    'id',e.id,'title',e.title,'topic',e.topic,'description',e.description,
    'duration_minutes',e.duration_minutes,'is_published',e.is_published,
    'grade',e.grade,'created_at',e.created_at,
    'question_count',(select count(*) from public.rw_questions q where q.exam_id=e.id)
  ) order by e.created_at desc) from public.rw_exams e), '[]'::jsonb);
end; $$;

create or replace function public.rw_teacher_list_results()
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object(
    'id',a.id,'student_name',a.student_name,'student_grade',a.student_grade,
    'score',a.score,'total',a.total,'submitted_at',a.submitted_at,'exam_title',e.title
  ) order by a.submitted_at desc) from public.rw_attempts a
  left join public.rw_exams e on e.id=a.exam_id), '[]'::jsonb);
end; $$;

create or replace function public.rw_teacher_get_exam(p_exam_id uuid)
returns jsonb language plpgsql security definer set search_path = public, pg_temp as $$
declare v_exam jsonb; v_questions jsonb;
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  select to_jsonb(e) into v_exam from public.rw_exams e where e.id=p_exam_id;
  if v_exam is null then raise exception 'Exam not found.'; end if;
  select coalesce(jsonb_agg(jsonb_build_object(
    'position',q.position,'prompt',q.prompt,'options',q.options,
    'answer_index',q.answer_index,'explanation',q.explanation
  ) order by q.position),'[]'::jsonb) into v_questions
  from public.rw_questions q where q.exam_id=p_exam_id;
  return jsonb_build_object('exam',v_exam,'questions',v_questions);
end; $$;

create or replace function public.rw_teacher_set_exam_published(p_exam_id uuid,p_is_published boolean)
returns boolean language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  update public.rw_exams set is_published=p_is_published where id=p_exam_id;
  if not found then raise exception 'Exam not found.'; end if;
  return true;
end; $$;

create or replace function public.rw_teacher_delete_exam(p_exam_id uuid)
returns boolean language plpgsql security definer set search_path = public, pg_temp as $$
begin
  if not public.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  delete from public.rw_exams where id=p_exam_id;
  if not found then raise exception 'Exam not found.'; end if;
  return true;
end; $$;

revoke all on function public.rw_teacher_list_exams() from public, anon;
revoke all on function public.rw_teacher_list_results() from public, anon;
revoke all on function public.rw_teacher_get_exam(uuid) from public, anon;
revoke all on function public.rw_teacher_set_exam_published(uuid,boolean) from public, anon;
revoke all on function public.rw_teacher_delete_exam(uuid) from public, anon;
grant execute on function public.rw_teacher_list_exams() to authenticated;
grant execute on function public.rw_teacher_list_results() to authenticated;
grant execute on function public.rw_teacher_get_exam(uuid) to authenticated;
grant execute on function public.rw_teacher_set_exam_published(uuid,boolean) to authenticated;
grant execute on function public.rw_teacher_delete_exam(uuid) to authenticated;



-- Course library and lesson progress.
create table if not exists public.rw_courses (
  id uuid primary key default gen_random_uuid(),
  grade smallint not null check (grade between 1 and 6),
  title text not null check (char_length(title) between 2 and 120),
  subject text not null default 'علوم' check (char_length(subject) <= 80),
  description text not null default '' check (char_length(description) <= 500),
  sort_order integer not null default 0,
  is_published boolean not null default false,
  created_at timestamptz not null default now()
);
create table if not exists public.rw_lessons (
  id uuid primary key default gen_random_uuid(),
  course_id uuid not null references public.rw_courses(id) on delete cascade,
  title text not null check (char_length(title) between 2 and 120),
  description text not null default '' check (char_length(description) <= 500),
  video_url text not null default '' check (char_length(video_url) <= 1000),
  resource_url text not null default '' check (char_length(resource_url) <= 1000),
  duration_minutes integer not null default 0 check (duration_minutes between 0 and 600),
  position integer not null default 1 check (position > 0),
  is_published boolean not null default false,
  created_at timestamptz not null default now(),
  unique(course_id, position)
);
create table if not exists public.rw_lesson_progress (
  id uuid primary key default gen_random_uuid(),
  lesson_id uuid not null references public.rw_lessons(id) on delete cascade,
  student_user_id uuid not null references auth.users(id) on delete cascade,
  student_name text not null check (char_length(student_name) between 1 and 40),
  student_grade smallint not null check (student_grade between 1 and 6),
  watched_seconds integer not null default 0 check (watched_seconds >= 0),
  completed boolean not null default false,
  last_seen_at timestamptz not null default now(),
  unique(lesson_id, student_user_id)
);
create index if not exists rw_lessons_course_position_idx on public.rw_lessons(course_id, position);
create index if not exists rw_progress_student_idx on public.rw_lesson_progress(student_user_id, last_seen_at desc);
create index if not exists rw_progress_lesson_idx on public.rw_lesson_progress(lesson_id);

alter table public.rw_courses enable row level security;
alter table public.rw_lessons enable row level security;
alter table public.rw_lesson_progress enable row level security;

drop policy if exists rw_courses_anon_select on public.rw_courses;
create policy rw_courses_anon_select on public.rw_courses for select to anon using (is_published = true);
drop policy if exists rw_courses_select on public.rw_courses;
create policy rw_courses_select on public.rw_courses for select to authenticated using (is_published = true or public.rw_is_teacher());
drop policy if exists rw_teacher_insert_courses on public.rw_courses;
create policy rw_teacher_insert_courses on public.rw_courses for insert to authenticated with check (public.rw_is_teacher());
drop policy if exists rw_teacher_update_courses on public.rw_courses;
create policy rw_teacher_update_courses on public.rw_courses for update to authenticated using (public.rw_is_teacher()) with check (public.rw_is_teacher());
drop policy if exists rw_teacher_delete_courses on public.rw_courses;
create policy rw_teacher_delete_courses on public.rw_courses for delete to authenticated using (public.rw_is_teacher());

drop policy if exists rw_lessons_anon_select on public.rw_lessons;
create policy rw_lessons_anon_select on public.rw_lessons for select to anon using (
  is_published = true and exists (select 1 from public.rw_courses c where c.id=rw_lessons.course_id and c.is_published=true)
);
drop policy if exists rw_lessons_select on public.rw_lessons;
create policy rw_lessons_select on public.rw_lessons for select to authenticated using (
  (is_published = true and exists (select 1 from public.rw_courses c where c.id=rw_lessons.course_id and c.is_published=true))
  or public.rw_is_teacher()
);
drop policy if exists rw_teacher_insert_lessons on public.rw_lessons;
create policy rw_teacher_insert_lessons on public.rw_lessons for insert to authenticated with check (public.rw_is_teacher());
drop policy if exists rw_teacher_update_lessons on public.rw_lessons;
create policy rw_teacher_update_lessons on public.rw_lessons for update to authenticated using (public.rw_is_teacher()) with check (public.rw_is_teacher());
drop policy if exists rw_teacher_delete_lessons on public.rw_lessons;
create policy rw_teacher_delete_lessons on public.rw_lessons for delete to authenticated using (public.rw_is_teacher());

drop policy if exists rw_progress_select_own_or_teacher on public.rw_lesson_progress;
create policy rw_progress_select_own_or_teacher on public.rw_lesson_progress for select to authenticated using (student_user_id=(select auth.uid()) or public.rw_is_teacher());
drop policy if exists rw_student_insert_own_progress on public.rw_lesson_progress;
create policy rw_student_insert_own_progress on public.rw_lesson_progress for insert to authenticated with check (student_user_id=(select auth.uid()));
drop policy if exists rw_student_update_own_progress on public.rw_lesson_progress;
create policy rw_student_update_own_progress on public.rw_lesson_progress for update to authenticated using (student_user_id=(select auth.uid())) with check (student_user_id=(select auth.uid()));

revoke all on public.rw_courses, public.rw_lessons, public.rw_lesson_progress from anon;
grant select on public.rw_courses, public.rw_lessons to anon;
grant select, insert, update, delete on public.rw_courses, public.rw_lessons to authenticated;
grant select, insert, update on public.rw_lesson_progress to authenticated;

create or replace function public.rw_mark_lesson_progress(
  p_lesson_id uuid, p_student_name text, p_student_grade smallint,
  p_completed boolean default false, p_watched_seconds integer default 0
)
returns void language plpgsql set search_path = '' as $$
declare v_user_id uuid := auth.uid(); v_name text := btrim(coalesce(p_student_name,''));
begin
  if v_user_id is null then raise exception 'A student session is required.'; end if;
  if char_length(v_name)<1 or char_length(v_name)>40 then raise exception 'Student name must be 1 to 40 characters.'; end if;
  if p_student_grade<1 or p_student_grade>6 then raise exception 'Invalid student grade.'; end if;
  if p_watched_seconds<0 or p_watched_seconds>21600 then raise exception 'Invalid watch duration.'; end if;
  if not exists(select 1 from public.rw_lessons l join public.rw_courses c on c.id=l.course_id
    where l.id=p_lesson_id and l.is_published=true and c.is_published=true and c.grade=p_student_grade)
  then raise exception 'Lesson is not available for this grade.'; end if;
  insert into public.rw_lesson_progress(lesson_id,student_user_id,student_name,student_grade,watched_seconds,completed,last_seen_at)
  values(p_lesson_id,v_user_id,v_name,p_student_grade,p_watched_seconds,coalesce(p_completed,false),now())
  on conflict(lesson_id,student_user_id) do update set
    student_name=excluded.student_name,student_grade=excluded.student_grade,
    watched_seconds=greatest(public.rw_lesson_progress.watched_seconds,excluded.watched_seconds),
    completed=public.rw_lesson_progress.completed or excluded.completed,last_seen_at=now();
end; $$;
revoke all on function public.rw_mark_lesson_progress(uuid,text,smallint,boolean,integer) from public, anon;
grant execute on function public.rw_mark_lesson_progress(uuid,text,smallint,boolean,integer) to authenticated;

-- Keep privileged helper implementations outside the exposed API schema.
create schema if not exists private;
revoke all on schema private from public;
grant usage on schema private to authenticated;
create or replace function private.rw_is_teacher()
returns boolean language sql stable security definer set search_path = ''
as $$ select exists(select 1 from public.rw_teacher_allowlist a where a.user_id=auth.uid()); $$;
revoke all on function private.rw_is_teacher() from public, anon;
grant execute on function private.rw_is_teacher() to authenticated;
create or replace function public.rw_is_teacher()
returns boolean language sql stable security invoker set search_path = ''
as $$ select private.rw_is_teacher(); $$;
revoke all on function public.rw_is_teacher() from public, anon;
grant execute on function public.rw_is_teacher() to authenticated;

create or replace function private.rw_teacher_list_exams()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id',e.id,'title',e.title,'topic',e.topic,'description',e.description,
    'duration_minutes',e.duration_minutes,'is_published',e.is_published,'grade',e.grade,'created_at',e.created_at,
    'question_count',(select count(*) from public.rw_questions q where q.exam_id=e.id)) order by e.created_at desc)
    from public.rw_exams e),'[]'::jsonb);
end; $$;
create or replace function private.rw_teacher_list_results()
returns jsonb language plpgsql security definer set search_path = '' as $$
begin
  if not private.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id',a.id,'student_name',a.student_name,'student_grade',a.student_grade,
    'score',a.score,'total',a.total,'submitted_at',a.submitted_at,'exam_title',e.title) order by a.submitted_at desc)
    from public.rw_attempts a left join public.rw_exams e on e.id=a.exam_id),'[]'::jsonb);
end; $$;
create or replace function private.rw_teacher_get_exam(p_exam_id uuid)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare v_exam jsonb; v_questions jsonb;
begin
  if not private.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  select to_jsonb(e) into v_exam from public.rw_exams e where e.id=p_exam_id;
  if v_exam is null then raise exception 'Exam not found.'; end if;
  select coalesce(jsonb_agg(jsonb_build_object('position',q.position,'prompt',q.prompt,'options',q.options,
    'answer_index',q.answer_index,'explanation',q.explanation) order by q.position),'[]'::jsonb)
    into v_questions from public.rw_questions q where q.exam_id=p_exam_id;
  return jsonb_build_object('exam',v_exam,'questions',v_questions);
end; $$;
create or replace function private.rw_teacher_set_exam_published(p_exam_id uuid,p_is_published boolean)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not private.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  update public.rw_exams set is_published=p_is_published where id=p_exam_id;
  if not found then raise exception 'Exam not found.'; end if;
  return true;
end; $$;
create or replace function private.rw_teacher_delete_exam(p_exam_id uuid)
returns boolean language plpgsql security definer set search_path = '' as $$
begin
  if not private.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  delete from public.rw_exams where id=p_exam_id;
  if not found then raise exception 'Exam not found.'; end if;
  return true;
end; $$;
grant execute on function private.rw_teacher_list_exams() to authenticated;
grant execute on function private.rw_teacher_list_results() to authenticated;
grant execute on function private.rw_teacher_get_exam(uuid) to authenticated;
grant execute on function private.rw_teacher_set_exam_published(uuid,boolean) to authenticated;
grant execute on function private.rw_teacher_delete_exam(uuid) to authenticated;

create or replace function public.rw_teacher_list_exams()
returns jsonb language sql security invoker set search_path = '' as $$ select private.rw_teacher_list_exams(); $$;
create or replace function public.rw_teacher_list_results()
returns jsonb language sql security invoker set search_path = '' as $$ select private.rw_teacher_list_results(); $$;
create or replace function public.rw_teacher_get_exam(p_exam_id uuid)
returns jsonb language sql security invoker set search_path = '' as $$ select private.rw_teacher_get_exam(p_exam_id); $$;
create or replace function public.rw_teacher_set_exam_published(p_exam_id uuid,p_is_published boolean)
returns boolean language sql security invoker set search_path = '' as $$ select private.rw_teacher_set_exam_published(p_exam_id,p_is_published); $$;
create or replace function public.rw_teacher_delete_exam(p_exam_id uuid)
returns boolean language sql security invoker set search_path = '' as $$ select private.rw_teacher_delete_exam(p_exam_id); $$;
grant execute on function public.rw_teacher_list_exams() to authenticated;
grant execute on function public.rw_teacher_list_results() to authenticated;
grant execute on function public.rw_teacher_get_exam(uuid) to authenticated;
grant execute on function public.rw_teacher_set_exam_published(uuid,boolean) to authenticated;
grant execute on function public.rw_teacher_delete_exam(uuid) to authenticated;



-- Remove obsolete direct-read policies; private RPCs provide teacher access.
drop policy if exists rw_teacher_read_attempts on public.rw_attempts;
drop policy if exists "Users can check their own teacher access" on public.rw_teacher_allowlist;

-- Private function implementations must never inherit PUBLIC execution.
revoke all on function private.rw_teacher_list_exams() from public, anon;
revoke all on function private.rw_teacher_list_results() from public, anon;
revoke all on function private.rw_teacher_get_exam(uuid) from public, anon;
revoke all on function private.rw_teacher_set_exam_published(uuid,boolean) from public, anon;
revoke all on function private.rw_teacher_delete_exam(uuid) from public, anon;



-- Keep exam authoring implementation private; expose only an invoker wrapper.
create or replace function private.rw_save_exam(p_exam_id uuid,p_exam_data jsonb)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  v_exam_id uuid; v_question jsonb; v_position integer:=0;
  v_options jsonb; v_answer_index integer; v_duration integer; v_grade smallint;
begin
  if not private.rw_is_teacher() then raise exception 'Teacher access required.'; end if;
  if jsonb_typeof(p_exam_data->'questions')<>'array' or jsonb_array_length(p_exam_data->'questions')<1 then
    raise exception 'At least one question is required.';
  end if;
  v_duration:=coalesce((p_exam_data->>'duration_minutes')::integer,10);
  v_grade:=coalesce((p_exam_data->>'grade')::smallint,4);
  if v_duration<1 or v_duration>90 then raise exception 'Duration must be between 1 and 90 minutes.'; end if;
  if v_grade<1 or v_grade>6 then raise exception 'Grade must be between 1 and 6.'; end if;
  if p_exam_id is null then
    insert into public.rw_exams(title,topic,description,duration_minutes,grade,is_published)
    values(btrim(p_exam_data->>'title'),coalesce(nullif(btrim(p_exam_data->>'topic'),''),'Science · Grade 4'),
      coalesce(p_exam_data->>'description',''),v_duration,v_grade,coalesce((p_exam_data->>'is_published')::boolean,false))
    returning id into v_exam_id;
  else
    update public.rw_exams set title=btrim(p_exam_data->>'title'),
      topic=coalesce(nullif(btrim(p_exam_data->>'topic'),''),'Science · Grade 4'),
      description=coalesce(p_exam_data->>'description',''),duration_minutes=v_duration,
      grade=v_grade,is_published=coalesce((p_exam_data->>'is_published')::boolean,false)
    where id=p_exam_id returning id into v_exam_id;
    if v_exam_id is null then raise exception 'Exam not found.'; end if;
    delete from public.rw_questions where exam_id=v_exam_id;
  end if;
  for v_question in select value from jsonb_array_elements(p_exam_data->'questions') loop
    v_position:=v_position+1; v_options:=v_question->'options';
    v_answer_index:=(v_question->>'answerIndex')::integer;
    if jsonb_typeof(v_options)<>'array' or jsonb_array_length(v_options)<2 or jsonb_array_length(v_options)>6 then
      raise exception 'Each question needs between 2 and 6 options.';
    end if;
    if v_answer_index<0 or v_answer_index>=jsonb_array_length(v_options) then
      raise exception 'Correct answer index is outside the options.';
    end if;
    insert into public.rw_questions(exam_id,position,prompt,options,answer_index,explanation)
    values(v_exam_id,v_position,btrim(v_question->>'prompt'),v_options,v_answer_index,coalesce(v_question->>'explanation',''));
  end loop;
  return v_exam_id;
end; $$;
revoke all on function private.rw_save_exam(uuid,jsonb) from public, anon;
grant execute on function private.rw_save_exam(uuid,jsonb) to authenticated;
create or replace function public.rw_save_exam(p_exam_id uuid,p_exam_data jsonb)
returns uuid language sql security invoker set search_path = ''
as $$ select private.rw_save_exam(p_exam_id,p_exam_data); $$;
revoke all on function public.rw_save_exam(uuid,jsonb) from public, anon;
grant execute on function public.rw_save_exam(uuid,jsonb) to authenticated;



-- Explicitly enforce invoker wrappers in the exposed public schema.
alter function public.rw_is_teacher() security invoker;
alter function public.rw_teacher_list_exams() security invoker;
alter function public.rw_teacher_list_results() security invoker;
alter function public.rw_teacher_get_exam(uuid) security invoker;
alter function public.rw_teacher_set_exam_published(uuid,boolean) security invoker;
alter function public.rw_teacher_delete_exam(uuid) security invoker;
alter function public.rw_save_exam(uuid,jsonb) security invoker;

-- Retain the retired SMART-TEST records but remove their old client API access.
do $$
declare p record; t text;
begin
  for p in
    select n.nspname,c.relname,pol.polname
    from pg_policy pol
    join pg_class c on c.oid=pol.polrelid
    join pg_namespace n on n.oid=c.relnamespace
    where n.nspname='public'
      and c.relname = any(array['attempt_answers','exam_attempts','exams','profiles','question_keys','question_options','questions','subjects'])
  loop
    execute format('drop policy if exists %I on %I.%I',p.polname,p.nspname,p.relname);
  end loop;
  foreach t in array array['attempt_answers','exam_attempts','exams','profiles','question_keys','question_options','questions','subjects'] loop
    if to_regclass('public.'||t) is not null then
      execute format('revoke all on table public.%I from anon, authenticated',t);
    end if;
  end loop;
  if to_regprocedure('public.get_attempt_review(uuid)') is not null then
    revoke all on function public.get_attempt_review(uuid) from public, anon, authenticated;
  end if;
  if to_regprocedure('public.submit_exam_attempt(uuid,jsonb)') is not null then
    revoke all on function public.submit_exam_attempt(uuid,jsonb) from public, anon, authenticated;
  end if;
end $$;
