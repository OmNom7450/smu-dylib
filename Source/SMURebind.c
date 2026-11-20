// SMURebind.c - minimal fishhook-style rebinding, arm64 only. Inspired by facebook/fishhook (BSD).
#include "SMURebind.h"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mman.h>

#ifndef SEG_DATA_CONST
#define SEG_DATA_CONST "__DATA_CONST"
#endif

#define SMU_MAX_REBINDINGS 16

static struct smu_rebinding g_list[SMU_MAX_REBINDINGS];
static int  g_count;
static bool g_registered;

static vm_prot_t current_protection(void *addr) {
    mach_port_t task = mach_task_self();
    mach_vm_size_t size = 0;
    mach_vm_address_t address = (mach_vm_address_t)addr;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object;
    kern_return_t kr = mach_vm_region(task, &address, &size, VM_REGION_BASIC_INFO_64,
                                      (vm_region_info_t)&info, &cnt, &object);
    return kr == KERN_SUCCESS ? info.protection : (VM_PROT_READ);
}

static void rebind_section(const struct section_64 *sec, intptr_t slide,
                           const struct nlist_64 *symtab, const char *strtab,
                           const uint32_t *indirect_symtab) {
    bool is_const = strcmp(sec->segname, SEG_DATA_CONST) == 0;
    const uint32_t *indices = indirect_symtab + sec->reserved1;
    void **bindings = (void **)((uintptr_t)slide + sec->addr);
    size_t n = sec->size / sizeof(void *);

    vm_prot_t old_prot = VM_PROT_READ;
    if (is_const) {
        old_prot = current_protection(bindings);
        if (mprotect(bindings, sec->size, PROT_READ | PROT_WRITE) != 0) return;
    }
    for (size_t i = 0; i < n; i++) {
        uint32_t si = indices[i];
        if (si == INDIRECT_SYMBOL_ABS || si == INDIRECT_SYMBOL_LOCAL ||
            si == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS))
            continue;
        const char *name = strtab + symtab[si].n_un.n_strx;
        if (name[0] != '_' || name[1] == 0) continue;
        for (int k = 0; k < g_count; k++) {
            if (strcmp(name + 1, g_list[k].name) == 0) {
                bindings[i] = g_list[k].replacement;
                break;
            }
        }
    }
    if (is_const) mprotect(bindings, sec->size, old_prot);
}

static void rebind_image(const struct mach_header *mh, intptr_t slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;
    const struct mach_header_64 *h = (const struct mach_header_64 *)mh;

    const struct segment_command_64 *linkedit = NULL;
    const struct symtab_command *symcmd = NULL;
    const struct dysymtab_command *dysym = NULL;

    const struct load_command *lc = (const struct load_command *)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const void *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            symcmd = (const void *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysym = (const void *)lc;
        }
    }
    if (!linkedit || !symcmd || !dysym || dysym->nindirectsyms == 0) return;

    uintptr_t base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    const struct nlist_64 *symtab = (const void *)(base + symcmd->symoff);
    const char *strtab = (const char *)(base + symcmd->stroff);
    const uint32_t *indirect = (const void *)(base + dysym->indirectsymoff);

    lc = (const struct load_command *)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++, lc = (const struct load_command *)((const char *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const void *)lc;
        if (strcmp(seg->segname, SEG_DATA) != 0 && strcmp(seg->segname, SEG_DATA_CONST) != 0) continue;
        const struct section_64 *sec = (const struct section_64 *)((const char *)seg + sizeof *seg);
        for (uint32_t j = 0; j < seg->nsects; j++) {
            uint32_t type = sec[j].flags & SECTION_TYPE;
            if (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS)
                rebind_section(&sec[j], slide, symtab, strtab, indirect);
        }
    }
}

// Only touch the main executable and images shipped inside the .app (never system libs).
static bool is_app_image(const struct mach_header *mh) {
    if (mh->filetype == MH_EXECUTE) return true;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return false;
    return strstr(info.dli_fname, ".app/") != NULL;
}

static void on_add_image(const struct mach_header *mh, intptr_t slide) {
    if (is_app_image(mh)) rebind_image(mh, slide);
}

void smu_rebind_symbols(const struct smu_rebinding *list, int count) {
    if (!list || count <= 0) return;
    if (count > SMU_MAX_REBINDINGS) count = SMU_MAX_REBINDINGS;
    memcpy(g_list, list, sizeof(struct smu_rebinding) * (size_t)count);
    g_count = count;
    if (!g_registered) {
        g_registered = true;
        _dyld_register_func_for_add_image(on_add_image);   // also fires for already-loaded images
    }
}
