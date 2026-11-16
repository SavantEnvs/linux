/* Second BPF object for the linker known-answer probe: linked with prog.bpf.c, it adds its own map,
 * a .data variable and a program. */
#include <linux/bpf.h>

#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u64);
} drops SEC(".maps");

int threshold = 128;

SEC("tc")
int tc_len_check(struct __sk_buff *skb)
{
	return skb->len > threshold ? 2 : 0;
}
