/*
 * Known-answer probe for the libfdt read-write and overlay APIs.
 *   kat_fdt_edit edit <in.dtb> <out.dtb>             fdt_open_into, setprop/appendprop/delprop,
 *                                                    add_subnode, del_node, fdt_pack
 *   kat_fdt_edit overlay <base.dtb> <ov.dtbo> <out>  fdt_overlay_apply
 * test.sh decompiles <out> with dtc and diffs it against a golden.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libfdt.h"

static void *load(const char *p, int extra)
{
	FILE *f = fopen(p, "rb");
	long sz;
	void *buf;

	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	sz = ftell(f);
	rewind(f);
	buf = malloc(sz + extra);
	if (!buf || fread(buf, 1, sz, f) != (size_t)sz)
		return NULL;
	fclose(f);
	if (fdt_check_header(buf) || fdt_totalsize(buf) > (unsigned long)sz)
		return NULL;
	return buf;
}

static int save(const char *p, void *fdt)
{
	FILE *f = fopen(p, "wb");

	if (!f || fwrite(fdt, 1, fdt_totalsize(fdt), f) != fdt_totalsize(fdt))
		return 1;
	return fclose(f) ? 1 : 0;
}

#define CK(x) do { int _e = (x); if (_e < 0) { fprintf(stderr, "%s: %s\n", #x, fdt_strerror(_e)); return 1; } } while (0)

static int edit(const char *in, const char *outp)
{
	void *src = load(in, 0), *fdt;
	int bufsz, soc, node, uart;

	if (!src)
		return 2;
	bufsz = fdt_totalsize(src) + 4096;
	fdt = malloc(bufsz);
	CK(fdt_open_into(src, fdt, bufsz));
	CK(fdt_setprop_string(fdt, 0, "model", "mayhem-kat-board-rev2"));
	CK(fdt_appendprop_string(fdt, 0, "compatible", "mayhem,kat-rev2"));
	CK(soc = fdt_path_offset(fdt, "/soc"));
	CK(node = fdt_add_subnode(fdt, soc, "i2c@4802a000"));
	CK(fdt_setprop_string(fdt, node, "compatible", "ti,omap4-i2c"));
	CK(fdt_appendprop_u32(fdt, node, "reg", 0x4802a000));
	CK(fdt_appendprop_u32(fdt, node, "reg", 0x1000));
	CK(fdt_setprop_u32(fdt, node, "clock-frequency", 400000));
	CK(fdt_setprop_empty(fdt, node, "wakeup-source"));
	CK(uart = fdt_path_offset(fdt, "/soc/serial@44e09000"));
	CK(fdt_delprop(fdt, uart, "rts-gpios"));
	CK(fdt_setprop_inplace_u32(fdt, uart, "interrupts", 73));
	CK(fdt_del_node(fdt, fdt_path_offset(fdt, "/chosen")));
	CK(fdt_pack(fdt));
	printf("packed %u\n", fdt_totalsize(fdt));
	return save(outp, fdt);
}

static int overlay(const char *b, const char *o, const char *outp)
{
	void *src = load(b, 0), *ov = load(o, 0), *fdt;
	int bufsz;

	if (!src || !ov)
		return 2;
	bufsz = fdt_totalsize(src) + fdt_totalsize(ov) + 4096;
	fdt = malloc(bufsz);
	CK(fdt_open_into(src, fdt, bufsz));
	CK(fdt_overlay_apply(fdt, ov));
	CK(fdt_pack(fdt));
	return save(outp, fdt);
}

int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "edit"))
		return edit(argv[2], argv[3]);
	if (argc == 5 && !strcmp(argv[1], "overlay"))
		return overlay(argv[2], argv[3], argv[4]);
	return 2;
}
