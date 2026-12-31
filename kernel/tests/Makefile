CC ?= gcc
CFLAGS_COMMON := -std=c11 -Wall -Wextra -Werror -I../include/uapi

.PHONY: all test abi-64 abi-32 state clean

all: test

abi-64:
	$(CC) $(CFLAGS_COMMON) -m64 -fsyntax-only test_uapi_abi.c

abi-32:
	$(CC) $(CFLAGS_COMMON) -m32 -fsyntax-only test_uapi_abi.c

state: ../sidekernel_state.c test_state.c
	$(CC) $(CFLAGS_COMMON) -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer \
		../sidekernel_state.c test_state.c -o test_state
	./test_state

test: abi-64 abi-32 state

clean:
	rm -f test_state replay
