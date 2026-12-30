# The userspace harness of the kernel driver.
#
# The portable part of the driver (../sfs_*.c without VFS) is compiled here with
# an OpenSSL backend, and works on container files. The Rust engine writes the
# containers it reads, and reads the ones it writes.
#
#   make                 all programs
#   make verify          fixtures of the Rust engine, and the single tests
#   make roundtrip       scripted changes, checked by both sides
#   make fuzz            random changes against a model, checked by both sides
#   make fuzz-soak       the same for hours (nightly)
#
#   OUT=<dir>            where programs and objects go (default: here)
#   GOLDEN=<dir>         where the fixtures go (default: golden/ there)
#   BINS=<dir>           programs of the Rust engine (sfs-mkgolden, sfs-fsck, ...)
#   BINS_READY=1         they are built; do not call cargo
#   FUZZ_KINDS=<kinds>   only these containers for fuzz and fuzz-soak
#   SAN=1                with AddressSanitizer and UndefinedBehaviorSanitizer

KDIR := ..
REPO := $(KDIR)/..
CARGO_TARGET_DIR ?= $(REPO)/target
BINS ?= $(CARGO_TARGET_DIR)/release
OUT ?= $(if $(filter 1,$(SAN)),san,.)
GOLDEN ?= $(OUT)/golden

OPENSSL_PREFIX := $(shell brew --prefix openssl 2>/dev/null)
ifneq ($(OPENSSL_PREFIX),)
  SSL_CFLAGS := -I$(OPENSSL_PREFIX)/include
  SSL_LDFLAGS := -L$(OPENSSL_PREFIX)/lib
endif
ifeq ($(SAN),1)
  SAN_FLAGS := -fsanitize=address,undefined -fno-sanitize-recover=undefined \
	-fno-omit-frame-pointer
endif

CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra
ALL_CFLAGS := $(CFLAGS) $(SAN_FLAGS) -std=gnu11 -D_GNU_SOURCE $(SSL_CFLAGS)
LIBS := $(SSL_LDFLAGS) -lcrypto

# What the module has as well (../Kbuild).
CORE := util crypto header keyring trie catcow record sign ed25519 attr meta \
	binding ns nscommit tail encode falloc space cow wal evict defrag
HEADERS := $(wildcard $(KDIR)/*.h) $(wildcard *.h)
LIB := $(OUT)/libsfs.a
LIB_OBJS := $(CORE:%=$(OUT)/k_%.o) \
	$(OUT)/sfs_backend_openssl.o $(OUT)/sfs_ct.o $(OUT)/sfs_mut.o

PROGS := sfs_mkfs sfs_mut sfs_verify sfs_fuzz sfs_evil sfsctl sfs_committest \
	sfs_alloctest sfs_bigrec sfs_cowtest sfs_triecow sfs_waltest \
	sfs_evicttest sfs_defragtest sfs_trimtest sfs_edtest sfs_xattrtest
TOOLS := $(PROGS:%=$(OUT)/%)

.PHONY: all verify roundtrip fuzz fuzz-soak golden clean
.DELETE_ON_ERROR:

all: $(TOOLS)

$(OUT):
	mkdir -p $@

$(OUT)/k_%.o: $(KDIR)/sfs_%.c $(HEADERS) | $(OUT)
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

$(OUT)/%.o: %.c $(HEADERS) | $(OUT)
	$(CC) $(ALL_CFLAGS) -DSFS_MUT_NO_MAIN -c -o $@ $<

$(LIB): $(LIB_OBJS)
	rm -f $@
	$(AR) rcs $@ $(LIB_OBJS)

$(filter-out $(OUT)/sfsctl,$(TOOLS)): $(OUT)/%: %.c $(LIB) $(HEADERS)
	$(CC) $(ALL_CFLAGS) -o $@ $< $(LIB) $(LIBS)

# Only the ioctls: packaging/install.sh builds it, without OpenSSL.
$(OUT)/sfsctl: sfsctl.c $(HEADERS) | $(OUT)
	$(CC) $(ALL_CFLAGS) -o $@ $<

golden: | $(OUT)
ifneq ($(BINS_READY),1)
	cd $(REPO) && cargo build --release -p zero-sfs-tools
endif
	mkdir -p $(GOLDEN)
	$(BINS)/sfs-mkgolden $(GOLDEN) $(REPO)/crates/sfs-core/tests/fixtures

# Ed25519 seeds of golden-signed-* and golden-writerset.
SIGNED := 5151515151515151515151515151515151515151515151515151515151515151
WRITER := 7171717171717171717171717171717171717171717171717171717171717171
# Root key of golden-lifted-v13.
LIFTED := 1313131313131313131313131313131313131313131313131313131313131313

# $(call on_copy,<fixture>,<name>,<test and its arguments>): run a test on a copy
# of a fixture ($$img), which Rust must find in order afterwards.
define on_copy
	@echo "== $(2)"
	@img=$(GOLDEN)/t-$(2).sfs; cp $(GOLDEN)/golden-$(1).sfs $$img && \
	$(OUT)/$(3) && $(BINS)/sfs-fsck $$img > $$img.fsck || \
	{ cat $$img.fsck 2>/dev/null; echo "  FAIL $(2)"; exit 1; }
endef
# The same, and what Rust reads there is what the test wrote to $$img.expect.
define on_copy_read
	$(call on_copy,$(1),$(2),$(3))
	@./sfs_cowcheck.sh $(GOLDEN)/t-$(2).sfs $(BINS) > $(GOLDEN)/t-$(2).log || \
	{ grep -v '^  ok' $(GOLDEN)/t-$(2).log; exit 1; }
endef

# Rust still finds the concurrent versions in the copy.
define both_versions
	@for f in /f /len4096; do \
		$(BINS)/sfs-conflicts $(GOLDEN)/t-$(1).sfs | \
			grep -qF "  $$f (2 strains)" || \
		{ echo "  FAIL $(1): the concurrent version of $$f is gone"; \
		  exit 1; }; done
endef

verify: $(TOOLS) golden
	$(OUT)/sfs_edtest $(GOLDEN)
	$(OUT)/sfs_xattrtest $(GOLDEN)
	$(OUT)/sfs_trimtest
	$(OUT)/sfs_verify $(GOLDEN)
	$(call on_copy,gcm,commit-gcm,sfs_committest $$img)
	$(call on_copy,writerset,commit-writerset,sfs_committest $$img)
	$(call on_copy,history,alloc,sfs_alloctest $$img $(GOLDEN)/golden-history.manifest)
	$(call on_copy,gcm,bigrec,sfs_bigrec $$img)
	$(call on_copy_read,history,cow-history,sfs_cowtest $$img content /hist.bin)
	$(call on_copy_read,none,cow-none,sfs_cowtest $$img content /big.bin)
	$(call on_copy_read,xts,cow-xts,sfs_cowtest $$img content /big.bin)
	$(call on_copy_read,signed-gcm,cow-signed,sfs_cowtest $$img content /big.bin --sign-seed $(SIGNED))
	$(call on_copy_read,writerset,cow-writerset,sfs_cowtest $$img content /big.bin --sign-seed $(WRITER))
	$(call on_copy_read,strain,cow-strain,sfs_cowtest $$img content /f)
	$(call both_versions,cow-strain)
	$(call on_copy_read,pinned,cow-pinned,sfs_cowtest $$img pinned)
	$(call on_copy_read,gcm,cow-names,sfs_cowtest $$img names)
	$(call on_copy_read,signed-gcm,cow-names-signed,sfs_cowtest $$img names --sign-seed $(SIGNED))
	$(call on_copy_read,gcm,cow-rechunk,sfs_cowtest $$img rechunk /big.bin)
	$(call on_copy_read,xts,cow-rechunk-xts,sfs_cowtest $$img rechunk /len4096)
	$(call on_copy_read,gcm,cow-nospace,sfs_cowtest $$img nospace /big.bin)
	$(call on_copy_read,xts,cow-nospace-xts,sfs_cowtest $$img nospace /big.bin)
	$(call on_copy,gcm,cow-missing,sfs_cowtest $$img missing /big.bin)
	$(call on_copy,gcm,cow-huge,sfs_cowtest $$img huge)
	$(call on_copy,gcm,triecow,sfs_triecow $$img)
	$(call on_copy_read,wal,wal,sfs_waltest $$img $(GOLDEN)/golden-wal.manifest)
	$(call on_copy_read,gcm,evict,sfs_evicttest $$img $(BINS))
	$(call on_copy_read,signed-gcm,evict-signed,sfs_evicttest $$img $(BINS) $(SIGNED))
	$(call on_copy_read,gcm,defrag,sfs_defragtest $$img)
	$(call on_copy_read,signed-gcm,defrag-signed,sfs_defragtest $$img $(SIGNED))
	$(call on_copy_read,strain,defrag-strain,sfs_defragtest $$img)
	$(call both_versions,defrag-strain)
	$(call on_copy_read,strain,evict-strain,sfs_evicttest $$img $(BINS))
	$(call both_versions,evict-strain)
	$(call on_copy_read,resolved,defrag-resolved,sfs_defragtest $$img)
	$(call on_copy_read,resolved,evict-resolved,sfs_evicttest $$img $(BINS))
	$(call on_copy_read,writerset,defrag-writerset,sfs_defragtest $$img $(WRITER))
	$(OUT)/sfs_evil check $(GOLDEN)
	set -e; for v in gcm signed-gcm history merged; do \
		$(OUT)/sfs_evil mutate $(GOLDEN)/golden-$$v.sfs 20000; done
	SFS_CT_KEY=$(LIFTED) $(OUT)/sfs_evil mutate $(GOLDEN)/golden-lifted-v13.sfs 20000
	rm -f $(GOLDEN)/t-*
	@echo "== verify: PASS =="

roundtrip: $(TOOLS) golden
	OUT=$(OUT) ./roundtrip.sh $(GOLDEN) $(BINS)

# $(call fuzz_run,<operations>,<seeds>,<MiB of room>)
define fuzz_run
	@set -e; for v in $(FUZZ_KINDS); do for s in $(2); do \
		img=$(GOLDEN)/f-$$v-$$s.sfs; key=; \
		[ $$v = signed-gcm ] && key="--sign-seed $(SIGNED)"; \
		echo "== fuzz $$v seed $$s"; \
		cp $(GOLDEN)/golden-$$v.sfs $$img; \
		$(OUT)/sfs_fuzz $$img $$s $(1) $$key --grow $(3) \
			--manifest $$img.manifest --expect $$img.expect; \
		$(OUT)/sfs_verify --image $$img $$img.manifest; \
		./sfs_cowcheck.sh $$img $(BINS) > $$img.log || \
			{ grep -v '^  ok' $$img.log; exit 1; }; \
		rm -f $$img $$img.*; \
	done; done
	@echo "== fuzz: PASS =="
endef

FUZZ_KINDS ?= none xts gcm merged resolved signed-gcm
FUZZ_OPS ?= 800
FUZZ_SEEDS ?= 1 2
SOAK_OPS ?= 20000
SOAK_SEEDS ?= 1 2 3 4 5 6 7 8

fuzz: $(TOOLS) golden
	$(call fuzz_run,$(FUZZ_OPS),$(FUZZ_SEEDS),96)

fuzz-soak: $(TOOLS) golden
	$(call fuzz_run,$(SOAK_OPS),$(SOAK_SEEDS),512)

clean:
	rm -f $(TOOLS) $(LIB) $(LIB_OBJS)
	rm -rf $(OUT)/golden $(TOOLS:%=%.dSYM)
