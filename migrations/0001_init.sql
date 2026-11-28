-- warp-hub-ctrl 账本（平台级，单库；不跟客户走）。
--
-- 三张表对应设计稿 §6：run（一次分发）/ target（每个云一行）/ blob（逐层进度）。
-- 状态是闭集字符串：pending / running / ok / failed / skipped。
--
-- 为什么 blob 行也要留：web 上要能回答「卡在哪一层」，而不是只看到 target=failed。
-- 它不是断点续传的事实来源（那是目标端 HEAD）。

create table if not exists hub_run (
  id            bigserial   primary key,
  component     text        not null,
  version       text        not null,
  source_ref    text        not null,
  source_digest text        not null,
  state         text        not null,
  actor         text        not null default '',
  error_code    text,
  message       text,
  started_at    timestamptz not null default now(),
  finished_at   timestamptz
);

-- 「这个组件这个版本上一次是什么 digest」：「源 tag 被移动」的判据。
create index if not exists hub_run_component_version
  on hub_run (component, version, started_at desc, id desc);

create table if not exists hub_target (
  run_id        bigint      not null references hub_run(id) on delete cascade,
  target        text        not null,
  state         text        not null,
  target_digest text,
  blobs_total   integer     not null default 0,
  blobs_done    integer     not null default 0,
  bytes_total   bigint      not null default 0,
  bytes_done    bigint      not null default 0,
  error         text,
  updated_at    timestamptz not null default now(),
  primary key (run_id, target)
);

create table if not exists hub_blob (
  run_id     bigint      not null references hub_run(id) on delete cascade,
  target     text        not null,
  digest     text        not null,
  size       bigint      not null default 0,
  state      text        not null,
  attempts   integer     not null default 0,
  updated_at timestamptz not null default now(),
  primary key (run_id, target, digest)
);
