CC      ?= cc
PYTHON  ?= python3
BUILD   ?= build
BIN     := $(BUILD)/heifd

CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Wno-unused-parameter
CFLAGS  += -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS += -Wl,-z,relro,-z,now

ifeq ($(PATCHED),1)
CFLAGS += -DPATCHED
endif

ifeq ($(ASAN),1)
CFLAGS  += -fsanitize=address,undefined -fno-omit-frame-pointer -O1
LDFLAGS += -fsanitize=address,undefined
else
CFLAGS  += -fno-pie
LDFLAGS += -no-pie
endif

SRC := src/mhif.c src/overlay.c src/decoder.c src/postprocess.c src/server.c src/main.c
OBJ := $(patsubst src/%.c,$(BUILD)/%.o,$(SRC))
DEP := $(OBJ:.o=.d)

all: $(BIN) $(BUILD)/offsets.json

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude -MMD -MP -c $< -o $@

$(BIN): $(OBJ)
	$(CC) $(OBJ) $(LDFLAGS) -o $@

$(BUILD)/offsets.json: $(BIN) tools/gen_offsets.py
	$(PYTHON) tools/gen_offsets.py $(BIN) -o $@

patched:
	$(MAKE) BUILD=$(BUILD)/patched PATCHED=1

asan:
	$(MAKE) BUILD=$(BUILD)/asan ASAN=1

test: all patched asan
	BUILD=$(BUILD) bash tests/run.sh

e2e: all
	bash tests/e2e.sh

solve: all
	$(PYTHON) exploit/exploit.py --local --verbose

# Player-facing archive: the binary, the format header and a benign sample.
dist: all
	mkdir -p dist
	cp $(BIN) dist/heifd
	cp include/mhif.h dist/mhif.h
	cp packaging/README.md dist/README.md
	$(PYTHON) tools/mhifgen.py sample dist/sample.mhif
	@echo "dist/ ready"

clean:
	rm -rf build dist

.PHONY: all patched asan test e2e solve dist clean

-include $(DEP)
