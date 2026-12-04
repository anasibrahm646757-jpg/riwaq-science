-- LUMIXA learning library and access hardening.
-- Run after database/schema.sql on the LUMIXA Supabase project.

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to authenticated;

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
  unique (course_id, position)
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
  unique (lesson_id, student_user_id)
);
create index if not exists rw_courses_grade_published_idx on public.rw_courses(grade,is_published,sort_order);
create index if not exists rw_lessons_course_published_idx on public.rw_lessons(course_id,is_published,position);
create index if not exists rw_lesson_progress_student_idx on public.rw_lesson_progress(student_user_id,last_seen_at desc);

alter table public.rw_courses enable row level security;
alter table public.rw_lessons enable row level security;
alter table public.rw_lesson_progress enable row level security;

drop policy if exists rw_public_read_published_courses on public.rw_courses;
drop policy if exists rw_teacher_manage_courses on public.rw_courses;
drop policy if exists rw_courses_select on public.rw_courses;
create policy rw_courses_select on public.rw_courses for select to authenticated
using (is_published=true or public.rw_is_teacher());
create policy rw_courses_anon_select on public.rw_courses for select to anon using (is_published=true);
create policy rw_teacher_insert_courses on public.rw_courses for insert to authenticated with check (public.rw_is_teacher());
create policy rw_teacher_update_courses on public.rw_courses for update to authenticated using (public.rw_is_teacher()) with check (public.rw_is_teacher());
create policy rw_teacher_delete_courses on public.rw_courses for delete to authenticated using (public.rw_is_teacher());

drop policy if exists rw_public_read_published_lessons on public.rw_lessons;
drop policy if exists rw_teacher_manage_lessons on public.rw_lessons;
drop policy if exists rw_lessons_select on public.rw_lessons;
create policy rw_lessons_select on public.rw_lessons for select to authenticated using (
  (is_published=true and exists(select 1 from public.rw_courses c where c.id=rw_lessons.course_id and c.is_published=true))
  or public.rw_is_teacher()
);
create policy rw_lessons_anon_select on public.rw_lessons for select to anon using (
  is_published=true and exists(select 1 from public.rw_courses c where c.id=rw_lessons.course_id and c.is_published=true)
);
create policy rw_teacher_insert_lessons on public.rw_lessons for insert to authenticated with check (public.rw_is_teacher());
create policy rw_teacher_update_lessons on public.rw_lessons for update to authenticated using (public.rw_is_teacher()) with check (public.rw_is_teacher());
create policy rw_teacher_delete_lessons on public.rw_lessons for delete to authenticated using (public.rw_is_teacher());

drop policy if exists rw_student_read_own_progress on public.rw_lesson_progress;
drop policy if exists rw_teacher_read_all_progress on public.rw_lesson_progress;
drop policy if exists rw_progress_select_own_or_teacher on public.rw_lesson_progress;
create policy rw_progress_select_own_or_teacher on public.rw_lesson_progress for select to authenticated
using (student_user_id=(select auth.uid()) or public.rw_is_teacher());
drop policy if exists rw_student_insert_own_progress on public.rw_lesson_progress;
create policy rw_student_insert_own_progress on public.rw_lesson_progress for insert to authenticated
with check (student_user_id=(select auth.uid()));
drop policy if exists rw_student_update_own_progress on public.rw_lesson_progress;
create policy rw_student_update_own_progress on public.rw_lesson_progress for update to authenticated
using (student_user_id=(select auth.uid())) with check (student_user_id=(select auth.uid()));

grant select,insert,update,delete on public.rw_courses,public.rw_lessons to authenticated;
grant select on public.rw_courses,public.rw_lessons to anon;
grant select,insert,update on public.rw_lesson_progress to authenticated;
grant select(user_id) on public.rw_teacher_allowlist to authenticated;

create or replace function public.rw_mark_lesson_progress(
 p_lesson_id uuid,p_student_name text,p_student_grade smallint,p_completed boolean default false,p_watched_seconds integer default 0
) returns void language plpgsql security invoker set search_path='' as $$
declare v_user_id uuid:=auth.uid(); v_name text:=btrim(coalesce(p_student_name,''));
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
revoke all on function public.rw_mark_lesson_progress(uuid,text,smallint,boolean,integer) from public,anon;
grant execute on function public.rw_mark_lesson_progress(uuid,text,smallint,boolean,integer) to authenticated;

-- The grading implementation is private; the public RPC wrapper is SECURITY INVOKER.
create or replace function private.rw_submit_exam_core(p_exam_id uuid,p_student_name text,p_student_grade smallint,p_answers jsonb)
returns jsonb language plpgsql security definer set search_path='' as $$
declare
 v_user_id uuid:=auth.uid();v_name text:=btrim(coalesce(p_student_name,''));v_total integer;v_score integer:=0;
 v_index integer;v_selected integer;v_correct integer;v_option_count integer;v_exam_title text;v_exam_grade smallint;v_attempt_id uuid;
begin
 if v_user_id is null then raise exception 'A student session is required.'; end if;
 if char_length(v_name)<1 or char_length(v_name)>40 then raise exception 'Student name must be 1 to 40 characters.'; end if;
 if p_student_grade<1 or p_student_grade>6 then raise exception 'Invalid student grade.'; end if;
 if jsonb_typeof(p_answers)<>'array' then raise exception 'Answers must be an array.'; end if;
 select e.title,count(q.id)::integer,e.grade into v_exam_title,v_total,v_exam_grade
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
end; $$;
revoke all on function private.rw_submit_exam_core(uuid,text,smallint,jsonb) from public,anon;
grant execute on function private.rw_submit_exam_core(uuid,text,smallint,jsonb) to authenticated;
create or replace function public.rw_submit_exam(p_exam_id uuid,p_student_name text,p_student_grade smallint,p_answers jsonb)
returns jsonb language sql security invoker set search_path='' as $$
 select private.rw_submit_exam_core($1,$2,$3,$4);
$$;
revoke all on function public.rw_submit_exam(uuid,text,smallint,jsonb) from public,anon;
grant execute on function public.rw_submit_exam(uuid,text,smallint,jsonb) to authenticated;

-- Views use invoker permissions and expose no answer keys.
alter view public.rw_public_exams set (security_invoker=true);
alter view public.rw_student_questions set (security_invoker=true);

drop policy if exists rw_public_read_published_exams on public.rw_exams;
drop policy if exists rw_teacher_select_exams on public.rw_exams;
create policy rw_exams_select_published_or_teacher on public.rw_exams for select to authenticated
using (is_published=true or public.rw_is_teacher());
create policy rw_exams_anon_select_published on public.rw_exams for select to anon using (is_published=true);
drop policy if exists rw_public_read_published_questions on public.rw_questions;
drop policy if exists rw_teacher_manage_questions on public.rw_questions;
create policy rw_questions_select_published_or_teacher on public.rw_questions for select to authenticated using (
 public.rw_is_teacher() or exists(select 1 from public.rw_exams e where e.id=rw_questions.exam_id and e.is_published=true)
);
create policy rw_questions_anon_select_published on public.rw_questions for select to anon using (
 exists(select 1 from public.rw_exams e where e.id=rw_questions.exam_id and e.is_published=true)
);
create policy rw_teacher_insert_questions on public.rw_questions for insert to authenticated with check(public.rw_is_teacher());
create policy rw_teacher_update_questions on public.rw_questions for update to authenticated using(public.rw_is_teacher()) with check(public.rw_is_teacher());
create policy rw_teacher_delete_questions on public.rw_questions for delete to authenticated using(public.rw_is_teacher());

revoke select on public.rw_questions from anon,authenticated;
grant select(id,exam_id,position,prompt,options) on public.rw_questions to anon,authenticated;
revoke all on public.rw_exams,public.rw_questions,public.rw_attempts from anon,authenticated;
grant select(id,title,topic,description,duration_minutes,is_published,created_at,grade) on public.rw_exams to anon,authenticated;
grant select(id,exam_id,position,prompt,options) on public.rw_questions to anon,authenticated;
grant select on public.rw_public_exams,public.rw_student_questions to anon,authenticated;

-- Keep teacher-only RPCs behind the allowlist and a fixed search_path.
alter function public.rw_save_exam(uuid,jsonb) security definer;
alter function public.rw_save_exam(uuid,jsonb) set search_path=pg_catalog,public,pg_temp;
alter function public.rw_teacher_list_exams() security definer;
alter function public.rw_teacher_list_exams() set search_path=pg_catalog,public,pg_temp;
alter function public.rw_teacher_list_results() security definer;
alter function public.rw_teacher_list_results() set search_path=pg_catalog,public,pg_temp;
alter function public.rw_teacher_get_exam(uuid) security definer;
alter function public.rw_teacher_get_exam(uuid) set search_path=pg_catalog,public,pg_temp;
alter function public.rw_teacher_set_exam_published(uuid,boolean) security definer;
alter function public.rw_teacher_set_exam_published(uuid,boolean) set search_path=pg_catalog,public,pg_temp;
alter function public.rw_teacher_delete_exam(uuid) security definer;
alter function public.rw_teacher_delete_exam(uuid) set search_path=pg_catalog,public,pg_temp;
revoke all on function public.rw_save_exam(uuid,jsonb) from public,anon;
revoke all on function public.rw_teacher_list_exams() from public,anon;
revoke all on function public.rw_teacher_list_results() from public,anon;
revoke all on function public.rw_teacher_get_exam(uuid) from public,anon;
revoke all on function public.rw_teacher_set_exam_published(uuid,boolean) from public,anon;
revoke all on function public.rw_teacher_delete_exam(uuid) from public,anon;
grant execute on function public.rw_save_exam(uuid,jsonb) to authenticated;
grant execute on function public.rw_teacher_list_exams() to authenticated;
grant execute on function public.rw_teacher_list_results() to authenticated;
grant execute on function public.rw_teacher_get_exam(uuid) to authenticated;
grant execute on function public.rw_teacher_set_exam_published(uuid,boolean) to authenticated;
grant execute on function public.rw_teacher_delete_exam(uuid) to authenticated;

-- Editable text content for lessons, plus a starter Grade 4 Science course.
alter table public.rw_lessons add column if not exists content text not null default '';
alter table public.rw_lessons drop constraint if exists rw_lessons_content_length;
alter table public.rw_lessons add constraint rw_lessons_content_length check (char_length(content)<=12000);

insert into public.rw_courses(id,grade,title,subject,description,sort_order,is_published)
values('4c000000-0000-4000-8000-000000000001',4,'مراجعة العلوم - الصف الرابع','العلوم','دروس مبسطة في الكائنات الحية واحتياجاتها والتكيف والحواس.',1,true)
on conflict(id) do update set title=excluded.title,subject=excluded.subject,description=excluded.description,is_published=true;

insert into public.rw_lessons(id,course_id,title,description,content,video_url,resource_url,duration_minutes,position,is_published)
values
('4c000000-0000-4000-8000-000000000011','4c000000-0000-4000-8000-000000000001','الكائنات الحية واحتياجاتها','كيف نميز الكائن الحي؟ وما الذي يحتاج إليه ليعيش؟',
E'الكائنات الحية تشمل الإنسان والحيوان والنبات. وهي تنمو وتحتاج إلى الطاقة وتستجيب لما يحدث حولها.\n\nتحتاج معظم الكائنات الحية إلى الماء والهواء ومصدر للطاقة أو الغذاء. يحتاج النبات إلى الماء والهواء وضوء الشمس ليصنع غذاءه، بينما تحصل الحيوانات على غذائها من النباتات أو من حيوانات أخرى.\n\nالأشياء غير الحية مثل الصخور والأكواب لا تنمو ولا تتغذى ولا تقوم بعمليات الحياة. عند مقارنة أي شيئين، اسأل: هل ينمو؟ هل يحتاج إلى الغذاء أو الماء؟ هل يستجيب للبيئة؟ هذه الأسئلة تساعدك على التمييز.',
'','',12,1,true),
('4c000000-0000-4000-8000-000000000012','4c000000-0000-4000-8000-000000000001','التكيف والبقاء','صفات تساعد الكائن الحي على العيش في بيئته.',
E'التكيف صفة في تركيب الكائن الحي أو سلوكه تساعده على البقاء في بيئته. تختلف التكيفات باختلاف المكان الذي يعيش فيه الكائن.\n\nقد يمتلك الحيوان فروًا كثيفًا يساعده على الاحتفاظ بالحرارة في المناطق الباردة. وقد تكون أقدام بعض الطيور مكففة لتساعدها على دفع الماء والسباحة. وتساعد الرموش الطويلة الجمل على حماية عينيه من الرمال.\n\nتتكيف النباتات أيضًا؛ فالأشواك قد تحمي النبات، والأوراق الصغيرة تقلل فقد الماء في البيئات الجافة. تذكر أن التكيف صفة تساعد أفراد النوع على العيش والتكاثر.',
'','',15,2,true),
('4c000000-0000-4000-8000-000000000013','4c000000-0000-4000-8000-000000000001','الحواس والاستجابة','كيف تستقبل الكائنات المعلومات من البيئة؟',
E'تساعد الحواس الكائن الحي على جمع المعلومات من البيئة والاستجابة لها. لدى الإنسان خمس حواس أساسية: البصر والسمع والشم والتذوق واللمس.\n\nتستقبل العين الضوء، وتستقبل الأذن الأصوات، ويساعد الأنف على تمييز الروائح، ويساعد اللسان على تمييز المذاقات، ويحتوي الجلد على مستقبلات للإحساس باللمس والحرارة والبرودة.\n\nتساعد الحواس على تجنب الأخطار والعثور على الغذاء والتواصل. فعندما تسمع صوت جرس، تستقبل الأذن الصوت ثم يستجيب الجسم له.',
'','',12,3,true),
('4c000000-0000-4000-8000-000000000014','4c000000-0000-4000-8000-000000000001','البيئة والموطن','العلاقة بين الكائن الحي والمكان الذي يعيش فيه.',
E'الموطن هو المكان الذي يعيش فيه الكائن الحي ويجد فيه احتياجاته الأساسية مثل الماء والغذاء والهواء والمأوى. قد يكون الموطن صحراء أو غابة أو نهرًا أو بحرًا.\n\nتعيش الأسماك في الماء وتستخدم الخياشيم للحصول على الأكسجين الذائب فيه. وتعيش بعض الحيوانات في الصحراء ولديها تكيفات تساعدها على تحمل الحرارة وقلة الماء. أما النباتات فتختلف جذورها وأوراقها بحسب البيئة التي تنمو فيها.\n\nتؤثر التغيرات في الموطن على الكائنات التي تعيش فيه. لذلك يساعد الحفاظ على الماء والهواء والتربة والموائل الطبيعية على حماية الكائنات الحية والتنوع الحيوي.',
'','',14,4,true)
on conflict(id) do update set title=excluded.title,description=excluded.description,content=excluded.content,video_url=excluded.video_url,resource_url=excluded.resource_url,duration_minutes=excluded.duration_minutes,is_published=true;
