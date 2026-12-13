-- P1：Release 包 → 对象存储的审计行（只写不读；正确性靠目标端 HEAD）。
create table if not exists hub_object (
    component  text        not null,
    version    text        not null,
    storage    text        not null,
    key        text        not null,
    size       bigint      not null,
    sha256     text,
    state      text        not null,
    updated_at timestamptz not null default now(),
    primary key (component, version, storage, key)
);
