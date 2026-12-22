#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual MIT/GPL";

// Wartości z poniższych wyliczeń odczytuje też agent, więc ich kolejność jest częścią formatu.
enum { FORK = 1, EXEC, EXIT, OPEN, CONNECT };
enum { READ_ERROR = 1, TRUNCATED = 2, NO_OBJECT = 4, NO_SOCKET = 8 };
enum { FILTERED, EMITTED, RING_LOST, MAP_FULL, UNMATCHED, READ_FAILED, COUNTERS };

struct object {
    __u64 inode, dev;
    __u32 mount_id, pad;
};

// Pola 64-bitowe są przed 32-bitowymi, żeby kompilator nie dodał wyrównania.
struct event {
    __u64 time, start, thread_start, cgroup, parent_start, entered, flags, sequence, mntns;
    __s64 result;
    struct object object, executable;
    __u32 version, size, type, quality, pid, tid, parent_pid, uid;
    __u32 cpu, old_tid, family, port, socket_type, protocol;
    __s32 dirfd;
    __u32 syscall;
    __u8 address[16], requested_address[16];
    __u32 requested_family, requested_port;
    char path[256], comm[16];
};
_Static_assert(sizeof(struct event) == 504, "Rozmiar musi odpowiadać strukturze Wire w agencie");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 22);
} events SEC(".maps");

// Identyfikatory cgroup obserwowanych kontenerów; wpisuje je agent.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 64);
    __type(key, __u64);
    __type(value, __u32);
} targets SEC(".maps");

// Start wątku w kluczu chroni przed pomyleniem go z następnym, który dostał ten sam TID.
struct pending_key {
    __u64 pid_tid, start;
};

// Rekordy rozpoczętych wywołań. Czekają na wynik, który jest znany dopiero przy wyjściu.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, struct pending_key);
    __type(value, struct event);
} pending SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, COUNTERS);
    __type(key, __u32);
    __type(value, __u64);
} stats SEC(".maps");

// Rekord ma 504 bajty, a stos programu eBPF tylko 512, dlatego powstaje w mapie.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct event);
} scratch SEC(".maps");

static __always_inline __u64 count(__u32 key)
{
    __u64 *value = bpf_map_lookup_elem(&stats, &key);
    return value ? ++*value : 0;
}

static __always_inline bool selected(void)
{
    __u64 id = bpf_get_current_cgroup_id();
    if (bpf_map_lookup_elem(&targets, &id))
        return true;
    count(FILTERED);
    return false;
}

static __always_inline struct pending_key thread_key(void)
{
    struct task_struct *t = (void *)bpf_get_current_task_btf();
    return (struct pending_key){ bpf_get_current_pid_tgid(), BPF_CORE_READ(t, start_boottime) };
}

static __always_inline void identity(struct file *f, struct object *o)
{
    if (!f)
        return;
    o->inode = BPF_CORE_READ(f, f_inode, i_ino);
    o->dev = BPF_CORE_READ(f, f_inode, i_sb, s_dev);
    // mnt_id leży w strukturze mount, w której vfsmount jest polem mnt.
    struct vfsmount *v = BPF_CORE_READ(f, f_path.mnt);
    struct mount *m = (void *)v - bpf_core_field_offset(struct mount, mnt);
    o->mount_id = BPF_CORE_READ(m, mnt_id);
}

static __always_inline struct event *new_event(__u32 type, struct task_struct *t)
{
    if (!selected())
        return 0;
    __u32 zero = 0;
    struct event *e = bpf_map_lookup_elem(&scratch, &zero);
    if (!e)
        return 0;
    __builtin_memset(e, 0, sizeof(*e));
    e->version = 1;
    e->size = sizeof(*e);
    e->type = type;
    e->time = bpf_ktime_get_ns();
    e->entered = e->time;
    e->start = BPF_CORE_READ(t, group_leader, start_boottime);
    e->thread_start = BPF_CORE_READ(t, start_boottime);
    e->pid = BPF_CORE_READ(t, tgid);
    e->tid = BPF_CORE_READ(t, pid);
    e->uid = bpf_get_current_uid_gid();
    e->cgroup = bpf_get_current_cgroup_id();
    e->mntns = BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum);
    bpf_core_read_str(e->comm, sizeof(e->comm), &t->comm);
    identity(BPF_CORE_READ(t, mm, exe_file), &e->executable);
    return e;
}

// Numer zostaje zużyty także przy pełnym buforze, więc agent widzi stratę jako lukę.
static __always_inline void emit(struct event *e)
{
    e->cpu = bpf_get_smp_processor_id();
    e->sequence = count(EMITTED);
    if (bpf_ringbuf_output(&events, e, sizeof(*e), 0))
        count(RING_LOST);
}

// n to wynik odczytu ścieżki: długość razem z bajtem zerowym albo kod błędu.
static __always_inline void check_path(struct event *e, long n)
{
    if (n < 0) {
        e->quality |= READ_ERROR;
        count(READ_FAILED);
    }
    if (n == sizeof(e->path))
        e->quality |= TRUNCATED;
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(on_fork, struct task_struct *parent, struct task_struct *child)
{
    struct event *e = new_event(FORK, child);
    if (!e)
        return 0;
    e->parent_pid = BPF_CORE_READ(parent, tgid);
    e->parent_start = BPF_CORE_READ(parent, group_leader, start_boottime);
    emit(e);
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(on_exec, struct task_struct *t, pid_t old_pid, struct linux_binprm *bprm)
{
    struct event *e = new_event(EXEC, t);
    if (!e)
        return 0;
    e->old_tid = old_pid;
    identity(BPF_CORE_READ(bprm, file), &e->executable);
    long n = bpf_probe_read_kernel_str(e->path, sizeof(e->path), BPF_CORE_READ(bprm, filename));
    check_path(e, n);
    emit(e);
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(on_exit, struct task_struct *t)
{
    // Wątek może zakończyć się w trakcie wywołania, bez zdarzenia wyjścia.
    struct pending_key key = thread_key();
    bpf_map_delete_elem(&pending, &key);
    struct event *e = new_event(EXIT, t);
    if (e)
        emit(e);
    return 0;
}

static __always_inline void save_pending(struct event *e)
{
    struct pending_key key = thread_key();
    if (bpf_map_update_elem(&pending, &key, e, BPF_ANY))
        count(MAP_FULL);
}

// Zablokowane wywołanie zajmuje miejsce w mapie do powrotu albo zakończenia wątku.
static __always_inline int finish(struct trace_event_raw_sys_exit *ctx)
{
    struct pending_key key = thread_key();
    struct event *e = bpf_map_lookup_elem(&pending, &key);
    if (!e) {
        if (selected())
            count(UNMATCHED);
        return 0;
    }
    e->time = bpf_ktime_get_ns();
    e->result = ctx->ret;
    emit(e);
    bpf_map_delete_elem(&pending, &key);
    return 0;
}

static __always_inline struct event *start_open(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = new_event(OPEN, (void *)bpf_get_current_task_btf());
    if (!e)
        return 0;
    e->syscall = ctx->id;
    e->dirfd = ctx->args[0];
    e->quality = NO_OBJECT; // usuwa je dopiero sonda file_open
    check_path(e, bpf_probe_read_user_str(e->path, sizeof(e->path), (void *)ctx->args[1]));
    return e;
}

SEC("tracepoint/syscalls/sys_enter_openat")
int enter_openat(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = start_open(ctx);
    if (!e)
        return 0;
    e->flags = ctx->args[2];
    save_pending(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat")
int exit_openat(struct trace_event_raw_sys_exit *ctx)
{
    return finish(ctx);
}

SEC("tracepoint/syscalls/sys_enter_openat2")
int enter_openat2(struct trace_event_raw_sys_enter *ctx)
{
    struct event *e = start_open(ctx);
    if (!e)
        return 0;
    // Flagi są pierwszym polem struktury open_how przekazanej przez aplikację.
    if (ctx->args[3] < sizeof(struct open_how) ||
        bpf_probe_read_user(&e->flags, sizeof(e->flags), (void *)ctx->args[2])) {
        e->quality |= READ_ERROR;
        count(READ_FAILED);
    }
    save_pending(e);
    return 0;
}

SEC("tracepoint/syscalls/sys_exit_openat2")
int exit_openat2(struct trace_event_raw_sys_exit *ctx)
{
    return finish(ctx);
}

// Między wejściem a wyjściem jądro rozpoznało już plik, więc można zapisać jego tożsamość.
SEC("fentry/security_file_open")
int BPF_PROG(file_open, struct file *file)
{
    struct pending_key key = thread_key();
    struct event *e = bpf_map_lookup_elem(&pending, &key);
    if (!e || e->type != OPEN)
        return 0;
    identity(file, &e->object);
    if (e->object.inode)
        e->quality &= ~NO_OBJECT;
    return 0;
}
