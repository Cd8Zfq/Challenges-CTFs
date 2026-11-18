CC      ?= cc
PYTHON  ?= python3
BUILD   ?= build
BIN     := $(BUILD)/ret2kart

# Deliberate challenge build:
#   -fno-pie -no-pie     -> win() has a fixed address (ret2win without leak)
#   -fstack-protector-strong -> a real glibc canary in custom()/race()
#   -fcf-protection=none -> no shadow stack / IBT, so `ret` into win() works
#   -Wl,-z,relro,-z,now  -> Full RELRO, like the reference challenge
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Wno-format-security
CFLAGS  += -fstack-protector-strong -fno-pie -fcf-protection=none
ASFLAGS += -fno-pie -fcf-protection=none
LDFLAGS += -no-pie -fcf-protection=none -Wl,-z,relro,-z,now

SRC := src/main.c src/vuln.S
OBJ := $(BUILD)/main.o $(BUILD)/vuln.o
DEP := $(BUILD)/main.d

all: $(BIN) $(BUILD)/offsets.json

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) -Iinclude -MMD -MP -c $< -o $@

$(BUILD)/%.o: src/%.S | $(BUILD)
	$(CC) $(ASFLAGS) -Iinclude -c $< -o $@

$(BIN): $(OBJ)
	$(CC) $(OBJ) $(LDFLAGS) -o $@

$(BUILD)/offsets.json: $(BIN) tools/gen_offsets.py
	$(PYTHON) tools/gen_offsets.py $(BIN) -o $@

test: all
	bash tests/run.sh

e2e: all
	bash tests/e2e.sh

solve: all
	$(PYTHON) exploit/exploit.py --local --verbose

# Player-facing archive: binary, a short README and the address list is NOT
# included (players should run nm themselves, it is part of the exercise).
dist: all
	mkdir -p dist
	cp $(BIN) dist/ret2kart
	cp packaging/README.md dist/README.md
	@echo "dist/ ready"

clean:
	rm -rf build dist

.PHONY: all test e2e solve dist clean

-include $(DEP)
