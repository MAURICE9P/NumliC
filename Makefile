PYTHON ?= python3
CC = clang
CFLAGS ?= -O2 -std=c11 -Wall -Wextra
LDFLAGS ?=
CURL_CFLAGS ?= $(shell pkg-config --cflags libcurl)
CURL_LIBS ?= $(shell pkg-config --libs libcurl)
NUMLIC_OBJECTS ?=
NUMLIC_LIBS ?=
CFLAGS += $(CURL_CFLAGS)
LDFLAGS += $(CURL_LIBS) $(NUMLIC_LIBS)
DRIVER = compiler/numlic_cc.py
RUNTIME = runtime/libnumlic_rt.c
SRC ?= examples/hello_state.nmc
LL_OUT = $(SRC:.nmc=.ll)
OUT ?= numlic_app

.PHONY: all test build clean

all: test

test:
	$(PYTHON) $(DRIVER) --self-test
	$(CC) $(CFLAGS) -c $(RUNTIME) -o build_rt.o
	rm -f build_rt.o
	$(PYTHON) $(DRIVER) examples/hello_state.nmc
	$(CC) $(CFLAGS) $(LL_OUT) $(RUNTIME) $(NUMLIC_OBJECTS) $(LDFLAGS) $$(sed -n 's/^; nmc-link-lib: /-l/p' $(LL_OUT)) -o numlic_app
	./numlic_app > test_output.txt
	printf 'Hello, Numlic!\n42\nThe compiler said: "ready"\nDone\nHello, Numlic!\n42\n' | cmp - test_output.txt
	$(PYTHON) $(DRIVER) examples/builtins.nmc
	$(CC) $(CFLAGS) examples/builtins.ll $(RUNTIME) $(NUMLIC_OBJECTS) $(LDFLAGS) $$(sed -n 's/^; nmc-link-lib: /-l/p' examples/builtins.ll) -o numlic_builtins
	./numlic_builtins > test_output.txt
	printf '13\nfallback\n-2\n3.25\n3.14159\nready\n5aec999f08d55d66d123d5ca4cad02b6ad49c87747a4e727d543120a487fa3b4\n' | cmp - test_output.txt
	rm -f numlic_builtins
	$(PYTHON) $(DRIVER) examples/c_import.nmc
	$(CC) $(CFLAGS) examples/c_import.ll $(RUNTIME) $(NUMLIC_OBJECTS) $(LDFLAGS) $$(sed -n 's/^; nmc-link-lib: /-l/p' examples/c_import.ll) -o numlic_c_import
	./numlic_c_import > test_output.txt
	printf '9\n' | cmp - test_output.txt
	rm -f numlic_c_import
	$(PYTHON) $(DRIVER) examples/asset_import.nmc
	$(CC) $(CFLAGS) -c test/asset_probe.c -o asset_probe.o
	$(CC) $(CFLAGS) examples/asset_import.ll $(RUNTIME) asset_probe.o $(NUMLIC_OBJECTS) $(LDFLAGS) -o numlic_asset_import
	./numlic_asset_import > test_output.txt
	printf '%s\n255\n' "$$(wc -c < assets/numlic-logo.jpg)" | cmp - test_output.txt
	rm -f numlic_asset_import
	rm -f test_output.txt

build:
	$(PYTHON) $(DRIVER) $(SRC)
	$(CC) $(CFLAGS) $(LL_OUT) $(RUNTIME) $(NUMLIC_OBJECTS) $(LDFLAGS) $$(sed -n 's/^; nmc-link-lib: /-l/p' $(LL_OUT)) -o $(OUT)

clean:
	rm -f *.ll *.o $(OUT) numlic_builtins numlic_c_import numlic_asset_import examples/*.ll
