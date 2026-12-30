CLANG ?= clang
ARCH  ?= x86

all: bt_lsm.bpf.o

bt_lsm.bpf.o: bt_lsm.bpf.c ../include/bt_driver_abi.h
	$(CLANG) -O2 -g -target bpf -D__TARGET_ARCH_$(ARCH) -I../include -c bt_lsm.bpf.c -o bt_lsm.bpf.o

clean:
	rm -f bt_lsm.bpf.o
