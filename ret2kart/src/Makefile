# ret2kart - build du binaire vulnerable
#
# Protections (volontaires) :
#   -fno-pie -no-pie          -> win() a une adresse fixe (ret2win sans fuite)
#   -fstack-protector-strong  -> vrai canary glibc dans custom()/race()
#   -fcf-protection=none      -> pas de shadow stack / IBT (un ret vers win OK)
#   -Wl,-z,relro,-z,now       -> Full RELRO
#
# La frame vulnerable est ecrite en assembleur (vuln.S) pour que son layout
# ne depende ni du compilateur ni du niveau d'optimisation.

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -Wall -Wextra -Wno-format-security
CFLAGS  += -fstack-protector-strong -fno-pie -fcf-protection=none
ASFLAGS += -fno-pie -fcf-protection=none
LDFLAGS += -no-pie -fcf-protection=none -Wl,-z,relro,-z,now
TARGET  := ret2kart

all: $(TARGET)

$(TARGET): main.o vuln.o
	$(CC) main.o vuln.o $(LDFLAGS) -o $(TARGET)
	@echo "---"
	-@checksec --file=$(TARGET) 2>/dev/null || true

main.o: main.c kart.h
	$(CC) $(CFLAGS) -I. -c main.c -o main.o

vuln.o: vuln.S
	$(CC) $(ASFLAGS) -I. -c vuln.S -o vuln.o

clean:
	rm -f $(TARGET) main.o vuln.o

.PHONY: all clean
