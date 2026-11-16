/*
 * Known-answer probe for btf__dedup: build BTF holding the same struct (and its member types)
 * twice, plus a FWD that the full definition resolves, dedup it, and print the type table and C dump.
 */
#include <stdarg.h>
#include <stdio.h>

#include "btf.h"

static void out(void *ctx, const char *fmt, va_list ap)
{
	vprintf(fmt, ap);
}

static int add_copy(struct btf *btf)
{
	int u32 = btf__add_int(btf, "unsigned int", 4, 0);
	int st = btf__add_struct(btf, "node", 16);

	btf__add_field(btf, "val", u32, 0, 0);
	btf__add_field(btf, "next", st + 1, 64, 0); /* the pointer added next: struct node * */
	if (btf__add_ptr(btf, st) != st + 1)
		return -1;
	return st;
}

int main(void)
{
	struct btf *btf = btf__new_empty();
	struct btf_dump *d;
	__u32 i, n;
	int st1, st2, fwd, td, err;

	if (!btf)
		return 1;
	st1 = add_copy(btf);
	st2 = add_copy(btf);
	fwd = btf__add_fwd(btf, "node", BTF_FWD_STRUCT);
	td = btf__add_typedef(btf, "node_fwd_t", fwd);
	btf__add_typedef(btf, "node_t", st2);
	if (st1 < 0 || st2 < 0 || fwd < 0 || td < 0)
		return 1;
	printf("before %u\n", btf__type_cnt(btf) - 1);
	err = btf__dedup(btf, NULL);
	if (err)
		return 1;
	n = btf__type_cnt(btf);
	printf("after %u\n", n - 1);
	for (i = 1; i < n; i++) {
		const struct btf_type *t = btf__type_by_id(btf, i);

		printf("type %u kind %u name '%s' ref %u\n", i, btf_kind(t),
		       btf__name_by_offset(btf, t->name_off),
		       (btf_is_ptr(t) || btf_is_typedef(t)) ? t->type : 0);
	}
	d = btf_dump__new(btf, out, NULL, NULL);
	if (!d)
		return 1;
	for (i = 1; i < n; i++)
		btf_dump__dump_type(d, i);
	btf_dump__free(d);
	btf__free(btf);
	return 0;
}
