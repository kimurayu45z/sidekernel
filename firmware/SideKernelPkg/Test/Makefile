CC ?= cc
CFLAGS := -std=c11 -Wall -Wextra -Werror -DSIDEKERNEL_HOST_TEST=1 -I../Include
SANFLAGS := -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer
OUT_DIR := ../../../target/sidekernelpkg-test

.PHONY: all test clean

all: test

test:
	mkdir -p $(OUT_DIR)
	$(CC) $(CFLAGS) -ffreestanding -m64 -fsyntax-only test_abi.c
	$(CC) $(CFLAGS) -ffreestanding -m32 -fsyntax-only test_abi.c
	$(CC) $(CFLAGS) $(SANFLAGS) ../Library/WorkspaceSelectionLib/WorkspaceSelectionLib.c test_workspace_parity.c -o $(OUT_DIR)/test_workspace_parity
	$(OUT_DIR)/test_workspace_parity
	$(CC) $(CFLAGS) $(SANFLAGS) ../PrivateTimeRuntimeDxe/PrivateTimeRuntimeDxe.c test_clock_runtime.c -o $(OUT_DIR)/test_clock_runtime
	$(OUT_DIR)/test_clock_runtime
	$(CC) $(CFLAGS) $(SANFLAGS) ../Library/PrivateResetSystemLib/PrivateResetSystemLib.c test_reset_lib.c -o $(OUT_DIR)/test_reset_lib
	$(OUT_DIR)/test_reset_lib
	$(CC) $(CFLAGS) $(SANFLAGS) test_pci_rom.c -o $(OUT_DIR)/test_pci_rom
	$(OUT_DIR)/test_pci_rom

clean:
	rm -rf $(OUT_DIR)
